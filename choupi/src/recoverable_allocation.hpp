// Opt-in recoverable C++ allocation (see src/recoverable_allocation.cpp).
//
// On the RP2350 firmware a failed allocation panics unless it happens inside
// a RecoverableAllocationScope, where operator new throws std::bad_alloc.
// Only code that fails closed on std::bad_alloc may open a scope. On the host
// build operator new already throws, so the scope does nothing.

#ifndef CHOUPI_RECOVERABLE_ALLOCATION_HPP
#define CHOUPI_RECOVERABLE_ALLOCATION_HPP

#include <cstdint>

#ifndef PC_VERSION
extern "C" void choupi_recoverable_allocation_enter(bool allow_reclaim_injection);
extern "C" void choupi_recoverable_allocation_exit(void);
extern "C" uint32_t choupi_recoverable_allocation_failures(void);
#ifdef CHOUPI_ENABLE_TEST_HOOKS
extern "C" uint32_t choupi_recoverable_exception_selftests(void);
extern "C" uint32_t choupi_recoverable_exception_selftest_slots(void);
#endif
#endif

namespace jcvm {

class RecoverableAllocationScope {
public:
#ifndef PC_VERSION
  // Diagnostic fault injection only in scopes that retry (the main.cpp reclaim
  // scopes pass true); elsewhere it turns valid LOAD/INSTALL into 6A80.
  explicit RecoverableAllocationScope(bool allow_reclaim_injection = false) {
    choupi_recoverable_allocation_enter(allow_reclaim_injection);
  }
  ~RecoverableAllocationScope() { choupi_recoverable_allocation_exit(); }
#elif defined(CHOUPI_ENABLE_TEST_HOOKS)
  // Diagnostic PC builds track the depth so fault hooks can model the ARM
  // rule: a failure outside a scope is a panic.
  explicit RecoverableAllocationScope(bool = false) { ++depth(); }
  ~RecoverableAllocationScope() { --depth(); }
  static int &depth() {
    static int value = 0;
    return value;
  }
#else
  explicit RecoverableAllocationScope(bool = false) {}
#endif
  RecoverableAllocationScope(const RecoverableAllocationScope &) = delete;
  RecoverableAllocationScope &
  operator=(const RecoverableAllocationScope &) = delete;
};

} // namespace jcvm

#endif // CHOUPI_RECOVERABLE_ALLOCATION_HPP
