// G5 (CRY-12): SensitiveBufferGuard wipes key buffers on every exit path.
#include "sensitive_buffer.hpp"

#include <array>
#include <cstdio>
#include <cstdint>
#include <stdexcept>
#include <vector>

namespace {
int failures = 0;

void check(bool ok, const char *name) {
  std::printf("TEST:%s %s\n", ok ? "PASS" : "FAIL", name);
  failures += ok ? 0 : 1;
}

template <typename Buffer> bool allZero(const Buffer &buffer) {
  for (auto byte : buffer)
    if (byte != 0) return false;
  return true;
}
} // namespace

int main() {
  // The guard references the buffer; check its contents after the scope.
  std::vector<uint8_t> key(32, 0xA5);
  { jcvm::SensitiveBufferGuard<decltype(key)> wipe(key); }
  check(key.size() == 32 && allZero(key), "vector wiped on normal exit");

  std::array<uint8_t, 64> chunk{};
  chunk.fill(0x5A);
  try {
    jcvm::SensitiveBufferGuard<decltype(chunk)> wipe(chunk);
    throw std::runtime_error("Java Card exception path");
  } catch (const std::runtime_error &) {
  }
  check(allZero(chunk), "array wiped when an exception unwinds");

  std::vector<std::vector<uint8_t>> parts{{1, 2, 3}, {}, {4, 5}};
  { jcvm::SensitiveBufferGuard<decltype(parts)> wipe(parts); }
  check(allZero(parts[0]) && parts[1].empty() && allZero(parts[2]),
        "nested buffers wiped");

  uint8_t subkey[16];
  for (auto &byte : subkey) byte = 0xC3;
  try {
    jcvm::SensitiveBytesGuard wipe(subkey, sizeof(subkey));
    throw std::runtime_error("raw buffer exception path");
  } catch (const std::runtime_error &) {
  }
  check(allZero(subkey), "raw buffer wiped when an exception unwinds");

  std::printf("TEST:SUMMARY pass=%d fail=%d\n", 4 - failures, failures);
  return failures == 0 ? 0 : 1;
}
