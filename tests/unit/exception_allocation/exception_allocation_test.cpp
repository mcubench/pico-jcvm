#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static bool fail_exception_heap = false;
extern "C" void *__real_malloc(std::size_t size) {
  return fail_exception_heap ? nullptr : std::malloc(size);
}

#include "../../../src/recoverable_allocation.cpp"

// Model the 128-byte ARM EABI header with an ASan-instrumented write. The
// production source supplies the probe object; its header must not overwrite a
// different slot.
namespace __cxxabiv1 {
extern "C" __cxa_refcounted_exception *__cxa_init_primary_exception(
    void *object, std::type_info *, void (*)(void *)) noexcept {
  auto *header = static_cast<unsigned char *>(object) - 128;
  std::memset(header, 0x5A, 128);
  return reinterpret_cast<__cxa_refcounted_exception *>(header);
}
} // namespace __cxxabiv1

#define CHECK(condition) do { \
  if (!(condition)) { \
    std::fprintf(stderr, "TEST:FAIL %s:%d %s\n", __FILE__, __LINE__, #condition); \
    return 1; \
  } \
} while (false)

int main() {
  constexpr std::size_t header_bytes = 128;
  std::memset(exception_slots, 0xA5, sizeof(exception_slots));
  fail_exception_heap = true;

  void *first = __wrap___cxa_allocate_exception(8);
  CHECK(first == exception_slots[0] + header_bytes);
  CHECK(exception_slot_used[0]);
  CHECK(exception_slots[0][0] == 0);
  CHECK(exception_slots[0][header_bytes - 1] == 0);
  CHECK(exception_slots[0][header_bytes + 8] == 0xA5);
  CHECK(exception_slots[kExceptionSlots - 2][kExceptionSlotBytes - 128] == 0xA5);
  CHECK(exception_slots[kExceptionSlots - 1][kExceptionSlotBytes - 129] == 0xA5);
  CHECK(exception_slots[kExceptionSlots - 1][kExceptionSlotBytes - 128] == 0x5A);
  CHECK(exception_slots[kExceptionSlots - 1][kExceptionSlotBytes - 1] == 0x5A);
  std::puts("TEST:PASS first_throw_header_inside_static_slots");

  __wrap___cxa_free_exception(first);
  CHECK(!exception_slot_used[0]);
  void *objects[kExceptionSlots] = {};
  for (std::size_t slot = 0; slot < kExceptionSlots; ++slot) {
    objects[slot] = __wrap___cxa_allocate_exception(8);
    CHECK(objects[slot] == exception_slots[slot] + header_bytes);
    CHECK(exception_slot_used[slot]);
  }
  for (std::size_t slot = kExceptionSlots; slot-- != 0;) {
    __wrap___cxa_free_exception(objects[slot]);
    CHECK(!exception_slot_used[slot]);
  }
  void *reused = __wrap___cxa_allocate_exception(8);
  CHECK(reused == first);
  __wrap___cxa_free_exception(reused);
  CHECK(!exception_slot_used[0]);
  std::puts("TEST:PASS static_slot_free_reuse");
  std::puts("TEST:SUMMARY pass=2 fail=0");
  return 0;
}
