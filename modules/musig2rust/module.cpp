#include "module.h"
#include "musig2_rust_lib/musig2_rust_lib.h"
#include <span>

namespace bitcoinfuzz {
namespace module {
Musig2Rust::Musig2Rust(void) : BaseModule("Musig2Rust") {}

std::optional<std::string> Musig2Rust::musig2_key_agg(
    const std::vector<std::vector<uint8_t>> &pubkeys) const {
  if (pubkeys.size() < 2)
    return std::nullopt;

  // Flatten pubkeys into a contiguous buffer (each key must be 33 bytes)
  std::vector<uint8_t> flat;
  flat.reserve(pubkeys.size() * 33);
  for (const auto &key : pubkeys) {
    if (key.size() != 33)
      return std::nullopt;
    flat.insert(flat.end(), key.begin(), key.end());
  }

  char *p = musig2_rust_key_agg(flat.data(), pubkeys.size());
  if (!p)
    return std::nullopt;
  std::string s(p);
  musig2_rust_free_string(p);
  return s;
}

std::optional<std::string> Musig2Rust::musig2_sign_verify(
    const std::vector<std::vector<uint8_t>> &privkeys,
    std::span<const uint8_t> message,
    std::span<const uint8_t> nonce_seed) const {
  if (privkeys.size() < 2 || nonce_seed.size() != 32)
    return std::nullopt;

  // Flatten privkeys into a contiguous buffer (each key must be 32 bytes)
  std::vector<uint8_t> flat;
  flat.reserve(privkeys.size() * 32);
  for (const auto &key : privkeys) {
    if (key.size() != 32)
      return std::nullopt;
    flat.insert(flat.end(), key.begin(), key.end());
  }

  char *p = musig2_rust_sign_verify(flat.data(), privkeys.size(), message.data(),
                                    message.size(), nonce_seed.data());
  if (!p)
    return std::nullopt;
  std::string s(p);
  musig2_rust_free_string(p);
  return s;
}

} // namespace module
} // namespace bitcoinfuzz
