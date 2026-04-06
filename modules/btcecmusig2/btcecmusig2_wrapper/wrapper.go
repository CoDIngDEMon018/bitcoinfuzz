package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"
import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"unsafe"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcec/v2/schnorr/musig2"
)

//export BtcecMusig2KeyAgg
func BtcecMusig2KeyAgg(pubkeysPtr *C.uint8_t, count C.size_t) *C.char {
	n := int(count)
	if n < 2 || pubkeysPtr == nil {
		return nil
	}

	data := C.GoBytes(unsafe.Pointer(pubkeysPtr), C.int(n*33))
	keys := make([]*btcec.PublicKey, 0, n)
	for i := 0; i < n; i++ {
		chunk := data[i*33 : (i+1)*33]
		pk, err := btcec.ParsePubKey(chunk)
		if err != nil {
			return nil
		}
		keys = append(keys, pk)
	}

	combinedKey, _, _, err := musig2.AggregateKeys(keys, false)
	if err != nil {
		return nil
	}

	serialized := combinedKey.FinalKey.SerializeCompressed()
	hexStr := hex.EncodeToString(serialized)
	return C.CString(hexStr)
}

//export BtcecMusig2SignVerify
func BtcecMusig2SignVerify(
	privkeysPtr *C.uint8_t, count C.size_t,
	msgPtr *C.uint8_t, msgLen C.size_t,
	nonceSeedPtr *C.uint8_t,
) *C.char {
	n := int(count)
	if n < 2 || privkeysPtr == nil || msgPtr == nil || nonceSeedPtr == nil {
		return nil
	}

	privData := C.GoBytes(unsafe.Pointer(privkeysPtr), C.int(n*32))
	message := C.GoBytes(unsafe.Pointer(msgPtr), C.int(msgLen))
	nonceSeed := C.GoBytes(unsafe.Pointer(nonceSeedPtr), 32)

	// Parse private keys and derive public keys
	secKeys := make([]*btcec.PrivateKey, 0, n)
	pubKeys := make([]*btcec.PublicKey, 0, n)
	for i := 0; i < n; i++ {
		chunk := privData[i*32 : (i+1)*32]
		sk, pk := btcec.PrivKeyFromBytes(chunk)
		if sk == nil {
			return nil
		}
		secKeys = append(secKeys, sk)
		pubKeys = append(pubKeys, pk)
	}

	// Key aggregation
	combinedKey, _, _, err := musig2.AggregateKeys(pubKeys, false)
	if err != nil {
		return nil
	}

	// Generate deterministic nonces for each signer:
	// secret_nonce_i = SHA256(nonce_seed || i)
	// We use this as the session ID for nonce generation.
	signers := make([]*musig2.Session, 0, n)
	pubNonces := make([][musig2.PubNonceSize]byte, 0, n)

	for i := 0; i < n; i++ {
		// Derive a deterministic session ID from the nonce seed
		h := sha256.New()
		h.Write(nonceSeed)
		idxBytes := make([]byte, 8)
		binary.LittleEndian.PutUint64(idxBytes, uint64(i))
		h.Write(idxBytes)
		sessionID := h.Sum(nil)

		var sessID [32]byte
		copy(sessID[:], sessionID)

		session, err := musig2.NewSession(
			musig2.NewSessionOptions{},
			sessID,
			pubKeys,
			secKeys[i],
		)
		if err != nil {
			return nil
		}

		pubNonce := session.PublicNonce()
		pubNonces = append(pubNonces, pubNonce)
		signers = append(signers, session)
	}

	// Register all public nonces with each signer and produce partial sigs
	partialSigs := make([]*musig2.PartialSignature, 0, n)
	for i := 0; i < n; i++ {
		// Register all *other* signers' nonces
		haveAll, err := signers[i].RegisterPubNonce(pubNonces[(i+1)%n])
		if err != nil {
			return nil
		}
		// For >2 signers, register remaining nonces
		for j := 0; j < n; j++ {
			if j == i || j == (i+1)%n {
				continue
			}
			haveAll, err = signers[i].RegisterPubNonce(pubNonces[j])
			if err != nil {
				return nil
			}
			_ = haveAll
		}

		if !haveAll {
			return nil
		}

		psig, err := signers[i].Sign(message)
		if err != nil {
			return nil
		}
		partialSigs = append(partialSigs, psig)
	}

	// Combine partial signatures into the final Schnorr signature
	haveAll := false
	for i, psig := range partialSigs {
		if i == 0 {
			// The combiner starts from the first signer's session
			continue
		}
		haveAll, err = signers[0].CombineSig(psig)
		if err != nil {
			return nil
		}
	}

	if !haveAll {
		return nil
	}

	finalSig := signers[0].FinalSig()

	// Verify the signature against the aggregated public key
	aggPubKey := combinedKey.FinalKey
	if !finalSig.Verify(message, aggPubKey) {
		return nil
	}

	hexStr := hex.EncodeToString(schnorr.SerializeSignature(finalSig))
	return C.CString(hexStr)
}

//export BtcecMusig2FreeString
func BtcecMusig2FreeString(ptr *C.char) {
	if ptr != nil {
		C.free(unsafe.Pointer(ptr))
	}
}

func main() {} // Required for c-archive build mode
