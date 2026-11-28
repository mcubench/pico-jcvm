#pragma once

#include "mbedtls/platform_util.h"

#include <cstddef>
#include <type_traits>

namespace jcvm {

// Clear a temporary buffer holding key material, secrets or decrypted data on
// every exit path, including Java Card exceptions (CRY-12). Buffer is a byte
// container (std::vector, std::array) or a container of such containers.
template <typename Buffer> class SensitiveBufferGuard {
 public:
  explicit SensitiveBufferGuard(Buffer &buffer) : buffer_(buffer) {}
  SensitiveBufferGuard(const SensitiveBufferGuard &) = delete;
  SensitiveBufferGuard &operator=(const SensitiveBufferGuard &) = delete;
  ~SensitiveBufferGuard() {
    using Element = typename Buffer::value_type;
    if constexpr (std::is_same_v<Element, unsigned char>) {
      if (!buffer_.empty())
        mbedtls_platform_zeroize(buffer_.data(), buffer_.size());
    } else {
      for (auto &element : buffer_)
        if (!element.empty())
          mbedtls_platform_zeroize(element.data(), element.size());
    }
  }

 private:
  Buffer &buffer_;
};

// Same for a raw buffer (C array or pointer and length).
class SensitiveBytesGuard {
 public:
  SensitiveBytesGuard(void *bytes, size_t length)
      : bytes_(bytes), length_(length) {}
  SensitiveBytesGuard(const SensitiveBytesGuard &) = delete;
  SensitiveBytesGuard &operator=(const SensitiveBytesGuard &) = delete;
  ~SensitiveBytesGuard() { mbedtls_platform_zeroize(bytes_, length_); }

 private:
  void *bytes_;
  size_t length_;
};

} // namespace jcvm
