#include "module.h"
#include "btcecmusig2_wrapper/libbtcecmusig2_wrapper.h"
#include <span>

namespace bitcoinfuzz {
namespace module {
BtcecMusig2::BtcecMusig2(void) : BaseModule("BtcecMusig2") {}

std::optional<std::string> BtcecMusig2::musig2_key_agg(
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

  char *p = BtcecMusig2KeyAgg(flat.data(), pubkeys.size());
  if (!p)
    return std::nullopt;
  std::string s(p);
  BtcecMusig2FreeString(p);
  return s;
}

std::optional<std::string> BtcecMusig2::musig2_sign_verify(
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

  char *p = BtcecMusig2SignVerify(flat.data(), privkeys.size(), message.data(),
                                  message.size(), nonce_seed.data());
  if (!p)
    return std::nullopt;
  std::string s(p);
  BtcecMusig2FreeString(p);
  return s;
}

} // namespace module
} // namespace bitcoinfuzz
