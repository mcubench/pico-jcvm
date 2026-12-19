#pragma once
// REV6-B10 / DR-09-KAT: boot known-answer test results and the one checked
// entropy entry point. Kept apart from the KAT vectors so low-level headers
// (EC group, RSA math) can gate without an include cycle.
#include "native_crypto_exception.hpp"

#include <cstddef>
#include <cstdint>

#ifdef PC_VERSION
#include <random>
#else
#include "pico/rand.h"
#endif

namespace jcvm::selftest {

enum class Alg : uint8_t { Aes, Sha256, Rng, Rsa, Ec, FnDsa, Count };

inline const char *name(Alg alg) {
  static constexpr const char *kNames[] = {"aes", "sha256", "rng", "rsa", "ec", "fndsa"};
  return kNames[static_cast<uint8_t>(alg)];
}

inline uint8_t &failedMask() {
  static uint8_t mask = 0;
  return mask;
}
// Families whose KAT is not compiled into this profile: not a boot failure,
// but never usable (CLIB-01; daily review 2026-12-11 #4).
inline uint8_t &untestedMask() {
  static uint8_t mask = 0;
  return mask;
}
inline bool enabled(Alg alg) {
  return ((failedMask() | untestedMask()) & (1U << static_cast<uint8_t>(alg))) == 0;
}
inline void record(Alg alg, bool passed) {
  if (!passed) failedMask() |= static_cast<uint8_t>(1U << static_cast<uint8_t>(alg));
}
inline void require(Alg alg) {
  if (!enabled(alg)) throwCryptoException(CryptoExceptionReason::NoSuchAlgorithm);
}

// Unchecked platform source. Only the RNG health check and the KATs read it.
inline uint32_t platformWord() {
#ifdef PC_VERSION
  static std::random_device source;
  return source();
#else
  return get_rand_32();
#endif
}
inline void platformBytes(unsigned char *output, size_t length) {
  uint32_t word = 0;
  for (size_t i = 0; i < length; ++i) {
    if ((i & 3U) == 0) word = platformWord();
    output[i] = static_cast<unsigned char>(word >> ((i & 3U) * 8));
  }
}
inline int platformRandomBytes(void *, unsigned char *output, size_t length) {
  platformBytes(output, length);
  return 0;
}

// Every entropy consumer draws here, so a failed RNG health check stops them
// all. This is an mbedTLS f_rng callback: it reports an error instead of
// throwing through C frames.
inline int randomBytes(void *, unsigned char *output, size_t length) {
  if (!enabled(Alg::Rng)) return -1;
  platformBytes(output, length);
  return 0;
}
inline void fillRandom(unsigned char *output, size_t length) {
  require(Alg::Rng);
  platformBytes(output, length);
}

} // namespace jcvm::selftest
