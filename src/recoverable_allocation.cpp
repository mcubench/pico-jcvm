// Firmware replacement for the global C++ operator new.
//
// The Pico SDK wraps malloc (pico_malloc) and, with PICO_MALLOC_PANIC (the
// default, kept), turns every failed allocation into panic("Out of memory").
// That stays the policy for all firmware code: a panic resets the card like a
// tear, and the persistent store is tear-safe.
//
// Code that is written to survive std::bad_alloc can opt in with
// jcvm::RecoverableAllocationScope (choupi/src/recoverable_allocation.hpp).
// Inside such a scope, operator new allocates from the unwrapped allocator and
// throws std::bad_alloc on failure instead of panicking. The object-deletion
// pass uses it: its scans fail closed (an allocation failure marks the trace
// incomplete or keeps the candidate), so running out of RAM while looking for
// garbage defers the request instead of resetting the card.
//
// C allocations (Mbed TLS, newlib) keep the wrapped, panicking malloc.
// Exception objects do not (see __wrap___cxa_allocate_exception below).

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cxxabi.h>
#include <new>

#include "pico/malloc.h"

#if PICO_USE_MALLOC_MUTEX
#error "recoverable allocation bypasses the pico_malloc mutex"
#endif

extern "C" void *__real_malloc(std::size_t size);
extern "C" void *__real___cxa_allocate_exception(std::size_t size) noexcept;
extern "C" void __real___cxa_free_exception(void *object) noexcept;
extern "C" __cxxabiv1::__cxa_dependent_exception *
__real___cxa_allocate_dependent_exception() noexcept;
extern "C" void __real___cxa_free_dependent_exception(
    __cxxabiv1::__cxa_dependent_exception *object) noexcept;
extern "C" char __StackLimit;

namespace {
uint32_t recoverable_allocation_depth = 0;
uint32_t recoverable_allocation_failures = 0;
// Heap the bad_alloc handler can use after the throw (RV17-OOM): held while a
// scope is open, freed just before the throw. The throw itself does not depend
// on it; the exception slots below cover a scope opened without it.
constexpr std::size_t kThrowReserveBytes = 1024;
void *throw_reserve = nullptr;

void release_throw_reserve() {
  std::free(throw_reserve);
  throw_reserve = nullptr;
}

// Unwrapped allocation that fails instead of panicking or reaching the stack.
void *guarded_malloc(std::size_t size) {
  void *memory = __real_malloc(size);
  if (memory != nullptr &&
      static_cast<char *>(memory) + size > &__StackLimit) {
    std::free(memory);
    memory = nullptr;
  }
  return memory;
}

// DR-12-THROW-RESERVE: libsupc++ allocates exception objects with the wrapped
// malloc, which panics before its emergency pool is tried. They come instead
// from the unwrapped heap and, once it is exhausted, from these static slots.
// A slot holds either ABI header and a small primary object (std::bad_alloc,
// the VM's Exceptions). Sixteen slots cover nested translations that retain
// primary and dependent exceptions together.
constexpr std::size_t kExceptionSlots = 16;
constexpr std::size_t kExceptionSlotBytes = 192;
alignas(8) unsigned char exception_slots[kExceptionSlots][kExceptionSlotBytes];
bool exception_slot_used[kExceptionSlots] = {};
#ifdef CHOUPI_ENABLE_TEST_HOOKS
bool exception_header_probe_valid = false;
#endif

void *claim_exception_slot() {
  for (std::size_t slot = 0; slot < kExceptionSlots; ++slot) {
    if (!exception_slot_used[slot]) {
      exception_slot_used[slot] = true;
      return exception_slots[slot];
    }
  }
  return nullptr;
}

// The libsupc++ header in front of each object (128 bytes on ARM EABI),
// measured on the first throw, before any slot is in use, without allocating:
// __cxa_init_primary_exception writes only the header below the object.
std::size_t exception_header_bytes() {
  static std::size_t bytes = 0;
  if (bytes == 0) {
    // Probe at the slot end so the header cannot overwrite the preceding slot.
#ifdef CHOUPI_ENABLE_TEST_HOOKS
    std::memset(exception_slots[kExceptionSlots - 2], 0xa5,
                kExceptionSlotBytes);
#endif
    unsigned char *object =
        exception_slots[kExceptionSlots - 1] + kExceptionSlotBytes;
    const auto *header = reinterpret_cast<unsigned char *>(
        __cxxabiv1::__cxa_init_primary_exception(object, nullptr, nullptr));
    bytes = static_cast<std::size_t>(object - header);
#ifdef CHOUPI_ENABLE_TEST_HOOKS
    exception_header_probe_valid = true;
    for (unsigned char byte : exception_slots[kExceptionSlots - 2]) {
      if (byte != 0xa5) {
        exception_header_probe_valid = false;
        break;
      }
    }
#endif
  }
  return bytes;
}
} // namespace

extern "C" void *__wrap___cxa_allocate_exception(std::size_t size) noexcept {
  const std::size_t header = exception_header_bytes();
  auto *memory = static_cast<unsigned char *>(guarded_malloc(header + size));
  if (memory == nullptr && header + size <= kExceptionSlotBytes) {
    memory = static_cast<unsigned char *>(claim_exception_slot());
  }
  // Heap and slots exhausted: the original allocator panics, as before.
  if (memory == nullptr) return __real___cxa_allocate_exception(size);
  std::memset(memory, 0, header);
  return memory + header;
}

extern "C" void __wrap___cxa_free_exception(void *object) noexcept {
  for (std::size_t slot = 0; slot < kExceptionSlots; ++slot) {
    if (object == exception_slots[slot] + exception_header_bytes()) {
      exception_slot_used[slot] = false;
      return;
    }
  }
  __real___cxa_free_exception(object);
}

extern "C" __cxxabiv1::__cxa_dependent_exception *
__wrap___cxa_allocate_dependent_exception() noexcept {
  auto *memory = static_cast<unsigned char *>(
      guarded_malloc(kExceptionSlotBytes));
  if (memory == nullptr) {
    memory = static_cast<unsigned char *>(claim_exception_slot());
  }
  if (memory == nullptr) return __real___cxa_allocate_dependent_exception();
  std::memset(memory, 0, kExceptionSlotBytes);
  return reinterpret_cast<__cxxabiv1::__cxa_dependent_exception *>(memory);
}

extern "C" void __wrap___cxa_free_dependent_exception(
    __cxxabiv1::__cxa_dependent_exception *object) noexcept {
  auto *memory = reinterpret_cast<unsigned char *>(object);
  for (std::size_t slot = 0; slot < kExceptionSlots; ++slot) {
    if (memory == exception_slots[slot]) {
      exception_slot_used[slot] = false;
      return;
    }
  }
  __real___cxa_free_dependent_exception(object);
}

#ifdef CHOUPI_ENABLE_TEST_HOOKS
#include <exception>
// Diagnostic build only (mode=diagnostic): the first allocation of every
// fourth outermost scope fails, so the deferral path runs on hardware.
static uint32_t recoverable_scope_entries = 0;
static bool inject_recoverable_failure = false;
// DR-12-THROW-RESERVE: an injected scope models entry on an exhausted heap. It
// opens without the throw reserve, and its failing allocation first takes every
// heap block large enough for an exception object, so the throw meets an
// exhausted heap. Link the retained blocks through their own storage so heap
// fragmentation cannot exhaust a fixed tracking array and end the test early.
static void *exhausted_heap_blocks = nullptr;
static uint32_t exception_selftests = 0;
static uint32_t exception_selftest_slots = 0;

static std::size_t used_exception_slots() {
  std::size_t count = 0;
  for (bool used : exception_slot_used) count += used ? 1u : 0u;
  return count;
}

// Each recursive catch keeps its dependent exception active while creating the
// next one. current_exception() would instead retain another primary reference.
static void exercise_dependent_cascade(
    const std::exception_ptr *primary, std::size_t count, std::size_t index) {
  if (index == count) {
    void *heap = guarded_malloc(kExceptionSlotBytes);
    if (heap != nullptr) std::free(heap);
    exception_selftest_slots = static_cast<uint32_t>(used_exception_slots());
    const bool covered = heap == nullptr && exception_header_probe_valid &&
                         exception_selftest_slots >= 2u * count;
    if (!covered) return;
    throw;  // Rethrow the sixth active dependent through all five outer catches.
  }
  try {
    std::rethrow_exception(primary[index]);
  } catch (...) {
    exercise_dependent_cascade(primary, count, index + 1);
  }
}

// Regression for DR-12-THROW-RESERVE: keep six primary and six dependent
// exceptions alive simultaneously with no exception-sized heap block available.
static void exercise_exception_fallback() {
  exception_selftests = 0;
  exception_selftest_slots = 0;
  constexpr std::size_t count = 6;
  std::exception_ptr primary[count];
  for (std::size_t i = 0; i < count; ++i) {
    primary[i] = std::make_exception_ptr(std::bad_alloc());
    if (!primary[i]) return;
  }
  try {
    exercise_dependent_cascade(primary, count, 0);
  } catch (const std::bad_alloc &) {
    ++exception_selftests;
  }
}

static void retain_exhausted_heap_block(void *block) {
  *static_cast<void **>(block) = exhausted_heap_blocks;
  exhausted_heap_blocks = block;
}

static void exhaust_heap_for_injection() {
  for (std::size_t size = 256u * 1024u; size >= 128u; size /= 2u) {
    while (true) {
      void *block = __real_malloc(size);
      if (block == nullptr) break;
      retain_exhausted_heap_block(block);
    }
  }
  while (true) {
    void *block = __real_malloc(kExceptionSlotBytes);
    if (block == nullptr) break;
    retain_exhausted_heap_block(block);
  }
}

static void release_exhausted_heap() {
  while (exhausted_heap_blocks != nullptr) {
    void *next = *static_cast<void **>(exhausted_heap_blocks);
    std::free(exhausted_heap_blocks);
    exhausted_heap_blocks = next;
  }
}
#endif

extern "C" void choupi_recoverable_allocation_enter(
    [[maybe_unused]] bool allow_reclaim_injection) {
#ifdef CHOUPI_ENABLE_TEST_HOOKS
  if (allow_reclaim_injection && recoverable_allocation_depth == 0 &&
      (++recoverable_scope_entries % 4u) == 0) {
    inject_recoverable_failure = true;
  }
#endif
  bool take_reserve = true;
#ifdef CHOUPI_ENABLE_TEST_HOOKS
  take_reserve = !inject_recoverable_failure;
#endif
  if (take_reserve && recoverable_allocation_depth == 0 &&
      throw_reserve == nullptr) {
    throw_reserve = __real_malloc(kThrowReserveBytes);
  }
  ++recoverable_allocation_depth;
}

extern "C" void choupi_recoverable_allocation_exit(void) {
  if (recoverable_allocation_depth != 0) --recoverable_allocation_depth;
  if (recoverable_allocation_depth == 0) release_throw_reserve();
#ifdef CHOUPI_ENABLE_TEST_HOOKS
  if (recoverable_allocation_depth == 0) {
    inject_recoverable_failure = false;
    release_exhausted_heap();
  }
#endif
}

extern "C" uint32_t choupi_recoverable_allocation_failures(void) {
  return recoverable_allocation_failures;
}

#ifdef CHOUPI_ENABLE_TEST_HOOKS
extern "C" uint32_t choupi_recoverable_exception_selftests(void) {
  return exception_selftests;
}
extern "C" uint32_t choupi_recoverable_exception_selftest_slots(void) {
  return exception_selftest_slots;
}
#endif

void *operator new(std::size_t size) {
  if (size == 0) size = 1;
  if (recoverable_allocation_depth == 0) {
    // Wrapped malloc: panics on failure, as for the rest of the firmware.
    return std::malloc(size);
  }
#ifdef CHOUPI_ENABLE_TEST_HOOKS
  if (inject_recoverable_failure) {
    inject_recoverable_failure = false;
    ++recoverable_allocation_failures;
    release_throw_reserve();
    exhaust_heap_for_injection();
    exercise_exception_fallback();
    throw std::bad_alloc();
  }
#endif
  void *memory = guarded_malloc(size);
  if (memory == nullptr) {
    ++recoverable_allocation_failures;
    release_throw_reserve();
    throw std::bad_alloc();
  }
  return memory;
}

void *operator new[](std::size_t size) { return ::operator new(size); }
