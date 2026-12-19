#include "native_selftest.hpp"

#if defined(PC_VERSION) && defined(CHOUPI_ENABLE_TEST_HOOKS)
#include <cstdlib>
#endif

// Each hook is defined by the native file that implements the algorithm. A
// family without a hook is disabled (untestedMask), so code of that family
// compiled in without its KAT fails closed instead of running untested.
namespace jcvm::selftest {
bool runAesSelfTest() __attribute__((weak));
bool runSha256SelfTest() __attribute__((weak));
bool runRngSelfTest() __attribute__((weak));
bool runRsaSelfTest() __attribute__((weak));
bool runEcSelfTest() __attribute__((weak));
bool runFnDsaSelfTest() __attribute__((weak));

uint8_t runAll() {
  failedMask() = 0;
  untestedMask() = 0;
  struct Entry { Alg alg; bool (*hook)(); };
  const Entry entries[] = {
      {Alg::Aes, runAesSelfTest},   {Alg::Sha256, runSha256SelfTest},
      {Alg::Rng, runRngSelfTest},   {Alg::Rsa, runRsaSelfTest},
      {Alg::Ec, runEcSelfTest},     {Alg::FnDsa, runFnDsaSelfTest},
  };
  for (const Entry &entry : entries)
    if (entry.hook != nullptr) record(entry.alg, entry.hook());
    else untestedMask() |= static_cast<uint8_t>(1U << static_cast<uint8_t>(entry.alg));
#ifdef CHOUPI_ENABLE_TEST_HOOKS
  unsigned long forced_mask = 0;
#if defined(PC_VERSION)
  if (const char *forced = std::getenv("CHOUPI_SELFTEST_FAIL_MASK"))
    forced_mask = std::strtoul(forced, nullptr, 0);
#elif defined(CHOUPI_SELFTEST_FAIL_MASK)
  forced_mask = CHOUPI_SELFTEST_FAIL_MASK;
#endif
  for (uint8_t bit = 0; bit < static_cast<uint8_t>(Alg::Count); ++bit)
    if ((forced_mask >> bit) & 1U)
      record(static_cast<Alg>(bit), false);
#endif
  return failedMask();
}
} // namespace jcvm::selftest

extern "C" uint8_t choupi_vm_run_selftests(void) {
  return jcvm::selftest::runAll();
}
