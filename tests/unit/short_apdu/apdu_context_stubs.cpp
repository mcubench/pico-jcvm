#include "jc_handlers/flashmemory.hpp"
#include "jc_types/jc_instance.hpp"

#include <cstdint>

extern "C" int fs_length(const uint8_t *, uint8_t, uint32_t *) { return 0; }

extern "C" uint8_t fs_read_1b_at(const uint8_t *, uint8_t, uint32_t,
                                 uint8_t *) {
  return 1;
}

extern "C" uint8_t fs_exists(const uint8_t *, uint8_t) { return 0; }
extern "C" uint8_t fs_read_inplace(const uint8_t *, uint8_t,
                                    const uint8_t **data, uint32_t *length) {
  if (data != nullptr) *data = nullptr;
  if (length != nullptr) *length = 0;
  return 1;
}
// The real scope needs the Pico allocator, which this PC unit test does not use.
extern "C" void choupi_recoverable_allocation_enter(bool) {}
extern "C" void choupi_recoverable_allocation_exit(void) {}

namespace jcvm {
uint32_t FlashMemory_Handler::persistentWriteRollbackGeneration() noexcept {
  return 0;
}

uint16_t FlashMemory_Handler::readPersistentArrayLength(
    const fs::Tag &, FieldType, uint16_t, uint16_t, uint8_t) {
  throw Exceptions::IOException;
}

void FlashMemory_Handler::setPersistentField_Array(
    const fs::Tag &, JC_Array &, Heap &) {
  throw Exceptions::IOException;
}

const uint8_t *FlashMemory_Handler::borrowPersistentArrayData(
    const fs::Tag &, FieldType, uint16_t, uint8_t) {
  throw Exceptions::IOException;
}

void FlashMemory_Handler::setPersistentField_Array_Byte(
    const fs::Tag &, const uint16_t, const jbyte_t, Heap &) {}
// Applet-transaction RAM undo is not exercised by this unit test.
std::vector<uint8_t> *FlashMemory_Handler::findVolatileUndo(const void *) noexcept {
  return nullptr;
}
bool FlashMemory_Handler::needsVolatileUndo(const void *) noexcept { return false; }
void FlashMemory_Handler::addVolatileUndo(void *, VolatileRestore,
                                          std::vector<uint8_t>) {}
void FlashMemory_Handler::forgetVolatileUndo(const void *) noexcept {}
void FlashMemory_Handler::setAppletTransactionEndHook(void (*)(bool)) noexcept {}
// No JC_Instance is constructed here, so the abort sweep never reaches one.
void JC_Instance::nullReferenceFromOwner(jpackage_ID_t, jref_t) noexcept {}
} // namespace jcvm
