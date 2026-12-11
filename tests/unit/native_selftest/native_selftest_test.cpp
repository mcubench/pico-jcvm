// REV6-B10: boot known-answer tests pass on the real vectors, fail on a
// corrupted vector, and a failed algorithm is disabled (require() throws).
#include <cstdio>
#include <vector>

// Stand-in for native_crypto_exception.hpp, which needs the whole VM context.
#define CHOUPI_NATIVE_CRYPTO_EXCEPTION_HPP
namespace jcvm {
enum class CryptoExceptionReason { IllegalValue = 1, NoSuchAlgorithm = 3, IllegalUse = 5 };
struct TestCryptoException { CryptoExceptionReason reason; };
[[noreturn]] inline void throwCryptoException(CryptoExceptionReason reason) {
  throw TestCryptoException{reason};
}
} // namespace jcvm

#include "native_selftest.hpp"
// No algorithm file is linked, so every boot hook is missing (daily review
// 2026-12-11 #4).
#include "native_selftest.cpp"

namespace {
using namespace jcvm::selftest;
int failures = 0;
void expect(bool ok, const char *name) {
  std::printf("TEST:%s %s\n", ok ? "PASS" : "FAIL", name);
  failures += ok ? 0 : 1;
}
template <size_t N> std::vector<uint8_t> flipped(const uint8_t (&v)[N]) {
  std::vector<uint8_t> copy(v, v + N);
  copy[N / 2] ^= 0x01;
  return copy;
}
bool required(Alg alg) {
  try { require(alg); return true; }
  catch (const jcvm::TestCryptoException &e) {
    return e.reason != jcvm::CryptoExceptionReason::NoSuchAlgorithm ? true : false;
  }
}
uint32_t counter = 0;
uint32_t increasing() { return counter += 0x9e3779b9U; }
uint32_t stuckWord() { return 0x12345678U; }
uint32_t repeatingBlock() { return (counter++ % 4) + 1; }
} // namespace

int main() {
  expect(aesKat(), "real_aes_vector_passes");
  expect(sha256Kat(), "real_sha256_vector_passes");
  expect(rsaKat(), "real_rsa_vector_passes");
  expect(ecKat(), "real_ec_vector_passes");
  expect(rngKat(increasing), "healthy_rng_passes");
  expect(!aesKat(flipped(vectors::kAesCipher).data()), "corrupted_aes_vector_fails");
  expect(!sha256Kat(flipped(vectors::kSha256Abc).data()), "corrupted_sha256_vector_fails");
  expect(!rsaKat(flipped(vectors::kRsaExpected).data()), "corrupted_rsa_vector_fails");
  expect(!ecKat(flipped(vectors::kEcPublicX).data()), "corrupted_ec_vector_fails");
  expect(!rngKat(stuckWord), "stuck_rng_fails");
  counter = 0;
  expect(!rngKat(repeatingBlock), "repeating_rng_block_fails");

  expect(enabled(Alg::Aes) && required(Alg::Aes), "all_enabled_by_default");
  record(Alg::Sha256, false);
  bool threw = false;
  try { require(Alg::Sha256); } catch (const jcvm::TestCryptoException &) { threw = true; }
  expect(threw && !enabled(Alg::Sha256), "failed_algorithm_is_disabled");
  expect(enabled(Alg::Aes) && enabled(Alg::Rsa) && enabled(Alg::Ec) && enabled(Alg::Rng),
         "other_algorithms_stay_enabled");

  // DR-09-KAT: the checked entropy entry point serves no bytes once RNG failed.
  unsigned char bytes[8] = {};
  expect(randomBytes(nullptr, bytes, sizeof(bytes)) == 0, "rng_entry_serves_while_enabled");
  record(Alg::Rng, false);
  expect(randomBytes(nullptr, bytes, sizeof(bytes)) != 0, "rng_entry_refuses_after_failure");
  threw = false;
  try { fillRandom(bytes, sizeof(bytes)); }
  catch (const jcvm::TestCryptoException &e) {
    threw = e.reason == jcvm::CryptoExceptionReason::NoSuchAlgorithm;
  }
  expect(threw, "fill_random_throws_no_such_algorithm_after_failure");
  expect(!rsaKat(), "rsa_blinding_refuses_without_rng");
  // Daily review 2026-12-11 #4: a family whose KAT is not compiled in is not a
  // boot failure, but it must not be usable.
  expect(runAll() == 0, "missing_kat_hooks_are_not_reported_as_failures");
  bool none_usable = true;
  for (uint8_t bit = 0; bit < static_cast<uint8_t>(Alg::Count); ++bit)
    none_usable = none_usable && !enabled(static_cast<Alg>(bit)) &&
                  !required(static_cast<Alg>(bit));
  expect(none_usable, "family_without_kat_fails_closed");
  std::printf("TEST:SUMMARY fail=%d\n", failures);
  return failures == 0 ? 0 : 1;
}
