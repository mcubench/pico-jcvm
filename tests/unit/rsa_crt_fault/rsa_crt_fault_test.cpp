// REV6-B1: a fault in either CRT exponentiation or in the recombination must
// not leave rsaCrtModExp() with a wrong private-key result (Bellcore attack).
// The fault hook is compiled only into this test.
#include <cstdio>
#include <stdexcept>
#include <vector>

// Stand-in for native_crypto_exception.hpp, which needs the whole VM context.
#define CHOUPI_NATIVE_CRYPTO_EXCEPTION_HPP
namespace jcvm {
enum class CryptoExceptionReason { IllegalValue = 1, NoSuchAlgorithm = 3, IllegalUse = 5 };
struct TestCryptoException {};
[[noreturn]] inline void throwCryptoException(CryptoExceptionReason) {
  throw TestCryptoException{};
}
} // namespace jcvm

#include "native_rsa_math.hpp"

#include "rsa_crt_key.inc"

namespace {
int failures = 0;
void expect(bool ok, const char *name) {
  std::printf("TEST:%s %s\n", ok ? "PASS" : "FAIL", name);
  failures += ok ? 0 : 1;
}

// 0 = returned the correct value, 1 = threw, 2 = returned a wrong value.
int run(int stage) {
  jcvm::rsaCrtFaultStage = stage;
  try {
    const auto out = jcvm::rsaCrtModExp(
        kN, {kP, kQ, kDp, kDq, kQInv}, kInput);
    return out == kExpected ? 0 : 2;
  } catch (const jcvm::TestCryptoException &) {
    return 1;
  }
}
} // namespace

int main() {
  expect(run(0) == 0, "no_fault_returns_correct_signature");
  expect(run(1) == 1, "fault_in_p_exponentiation_fails_closed");
  expect(run(2) == 1, "fault_in_q_exponentiation_fails_closed");
  expect(run(3) == 1, "fault_in_recombination_fails_closed");
  expect(run(0) == 0, "next_operation_after_fault_succeeds");
  // DR-09-RSA-CRT: all four exponentiations (two CRT halves, two fault
  // checks) use a blinded exponent re-imported at one public width.
  jcvm::rsaCrtExponentUses.clear();
  const bool ok = run(0) == 0;
  const auto &uses = jcvm::rsaCrtExponentUses;
  bool blinded = ok && uses.size() == 4;
  for (const auto &use : uses)
    blinded = blinded && !use.raw && use.limbs == uses[0].limbs;
  expect(blinded, "crt_and_check_exponents_are_blinded_at_fixed_width");
  std::printf("TEST:SUMMARY fail=%d\n", failures);
  return failures == 0 ? 0 : 1;
}
