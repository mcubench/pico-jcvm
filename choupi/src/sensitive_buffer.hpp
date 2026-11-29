#pragma once

#include <cstddef>
#include <type_traits>

namespace jcvm {

// Volatile byte stores, so the compiler cannot drop the wipe. Self-contained
// (no mbedtls link dependency) because unit tests link VM files without it.
inline void wipe_memory(void *bytes, std::size_t length) noexcept {
  volatile unsigned char *cursor = static_cast<volatile unsigned char *>(bytes);
  while (length--) *cursor++ = 0;
}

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
        wipe_memory(buffer_.data(), buffer_.size());
    } else {
      for (auto &element : buffer_)
        if (!element.empty())
          wipe_memory(element.data(), element.size());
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
  ~SensitiveBytesGuard() { wipe_memory(bytes_, length_); }

 private:
  void *bytes_;
  size_t length_;
};

} // namespace jcvm
