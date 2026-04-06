#include <cstdint>

extern "C" char *musig2_rust_key_agg(const uint8_t *pubkeys, size_t count);
extern "C" char *musig2_rust_sign_verify(const uint8_t *privkeys, size_t count,
                                         const uint8_t *msg, size_t msg_len,
                                         const uint8_t *nonce_seed);
extern "C" void musig2_rust_free_string(void *ptr);
