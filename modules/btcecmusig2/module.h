#include <bitcoinfuzz/basemodule.h>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace bitcoinfuzz {
namespace module {
class BtcecMusig2 : public BaseModule {
public:
  BtcecMusig2(void);
  std::optional<std::string>
  musig2_key_agg(
      const std::vector<std::vector<uint8_t>> &pubkeys) const override;
  std::optional<std::string>
  musig2_sign_verify(const std::vector<std::vector<uint8_t>> &privkeys,
                     std::span<const uint8_t> message,
                     std::span<const uint8_t> nonce_seed) const override;
  ~BtcecMusig2() noexcept override = default;
};

} // namespace module
} // namespace bitcoinfuzz
