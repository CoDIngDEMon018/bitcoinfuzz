#include <bitcoinfuzz/basemodule.h>
#include <optional>
#include <span>

namespace bitcoinfuzz {
namespace module {
class Musig2Rust : public BaseModule {
public:
  Musig2Rust(void);
  std::optional<std::string>
  musig2_key_agg(const std::vector<std::vector<uint8_t>> &pubkeys) const override;
  std::optional<std::string>
  musig2_sign_verify(const std::vector<std::vector<uint8_t>> &privkeys,
                     std::span<const uint8_t> message,
                     std::span<const uint8_t> nonce_seed) const override;
  ~Musig2Rust() noexcept override = default;
};
} // namespace module
} // namespace bitcoinfuzz
