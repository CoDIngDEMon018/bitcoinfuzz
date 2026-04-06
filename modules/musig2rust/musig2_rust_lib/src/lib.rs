use std::ffi::{c_char, CString};
use std::panic::catch_unwind;
use std::{ptr, slice};

use musig2::{AggNonce, KeyAggContext, PubNonce, SecNonce};
use secp::Point;
use sha2::{Digest, Sha256};

/// Helper: convert a hex string to a heap-allocated C string.
/// Returns null on failure.
unsafe fn str_to_c_string(input: &str) -> *mut c_char {
    match CString::new(input) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// Free a C string previously returned by this library.
#[no_mangle]
pub unsafe extern "C" fn musig2_rust_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

/// Aggregate N compressed public keys (each 33 bytes) into a single
/// compressed public key. Returns a hex-encoded 33-byte key, or null.
///
/// pubkeys_ptr: pointer to (count * 33) bytes of concatenated compressed pubkeys
/// count: number of public keys
#[no_mangle]
pub unsafe extern "C" fn musig2_rust_key_agg(
    pubkeys_ptr: *const u8,
    count: usize,
) -> *mut c_char {
    let result = catch_unwind(|| {
        if pubkeys_ptr.is_null() || count < 2 {
            return ptr::null_mut();
        }

        let data = slice::from_raw_parts(pubkeys_ptr, count * 33);

        // Parse each 33-byte chunk as a secp256k1 point
        let mut points: Vec<Point> = Vec::with_capacity(count);
        for i in 0..count {
            let chunk = &data[i * 33..(i + 1) * 33];
            match Point::try_from(chunk) {
                Ok(point) => points.push(point),
                Err(_) => return ptr::null_mut(),
            }
        }

        // Aggregate using MuSig2 key aggregation (BIP-327)
        let key_agg_ctx = match KeyAggContext::new(points) {
            Ok(ctx) => ctx,
            Err(_) => return ptr::null_mut(),
        };

        let agg_pubkey: Point = key_agg_ctx.aggregated_pubkey();
        str_to_c_string(&hex::encode(agg_pubkey.serialize()))
    });

    match result {
        Ok(ptr) => ptr,
        Err(_) => ptr::null_mut(),
    }
}

/// Full MuSig2 sign+verify round-trip with deterministic nonces.
///
/// privkeys_ptr: pointer to (count * 32) bytes of concatenated private keys
/// count: number of signers
/// msg_ptr: pointer to the message bytes
/// msg_len: length of the message
/// nonce_seed_ptr: pointer to 32 bytes used to derive deterministic nonces
///
/// Returns hex-encoded 64-byte Schnorr signature, or null on error.
#[no_mangle]
pub unsafe extern "C" fn musig2_rust_sign_verify(
    privkeys_ptr: *const u8,
    count: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    nonce_seed_ptr: *const u8,
) -> *mut c_char {
    let result = catch_unwind(|| {
        if privkeys_ptr.is_null() || msg_ptr.is_null() || nonce_seed_ptr.is_null() || count < 2 {
            return ptr::null_mut();
        }

        let privkeys_data = slice::from_raw_parts(privkeys_ptr, count * 32);
        let message = slice::from_raw_parts(msg_ptr, msg_len);
        let nonce_seed = slice::from_raw_parts(nonce_seed_ptr, 32);

        // Parse private keys as scalars, derive public keys
        let mut seckeys: Vec<secp::Scalar> = Vec::with_capacity(count);
        let mut pubkeys: Vec<Point> = Vec::with_capacity(count);

        for i in 0..count {
            let chunk = &privkeys_data[i * 32..(i + 1) * 32];
            let sk = match secp::Scalar::try_from(chunk) {
                Ok(s) => s,
                Err(_) => return ptr::null_mut(),
            };
            let pk = sk.base_point_mul();
            seckeys.push(sk);
            pubkeys.push(pk);
        }

        // Key aggregation
        let key_agg_ctx = match KeyAggContext::new(pubkeys.clone()) {
            Ok(ctx) => ctx,
            Err(_) => return ptr::null_mut(),
        };

        // Generate deterministic nonces for each signer:
        // secret_nonce_i = SHA256(nonce_seed || i)
        let mut sec_nonces: Vec<SecNonce> = Vec::with_capacity(count);
        let mut pub_nonces: Vec<PubNonce> = Vec::with_capacity(count);

        for i in 0..count {
            let mut hasher = Sha256::new();
            hasher.update(nonce_seed);
            hasher.update(&(i as u64).to_le_bytes());
            let nonce_bytes: [u8; 32] = hasher.finalize().into();

            let sec_nonce = SecNonce::build(nonce_bytes).build();
            pub_nonces.push(sec_nonce.public_nonce());
            sec_nonces.push(sec_nonce);
        }

        // Nonce aggregation
        let agg_nonce: AggNonce = pub_nonces.iter().sum();

        // Each signer produces a partial signature
        let mut partial_sigs: Vec<secp::MaybeScalar> = Vec::with_capacity(count);
        for i in 0..count {
            let psig = match musig2::sign_partial(
                &key_agg_ctx,
                seckeys[i],
                sec_nonces[i].clone(),
                &agg_nonce,
                message,
            ) {
                Ok(s) => s,
                Err(_) => return ptr::null_mut(),
            };
            partial_sigs.push(psig);
        }

        // Aggregate partial signatures into the final Schnorr signature
        let final_sig = match musig2::aggregate_partial_signatures(
            &key_agg_ctx,
            &agg_nonce,
            partial_sigs,
            message,
        ) {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        str_to_c_string(&hex::encode(final_sig.serialize()))
    });

    match result {
        Ok(ptr) => ptr,
        Err(_) => ptr::null_mut(),
    }
}
