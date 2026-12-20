// Native OwnerPIN state (RV-20261106-04, FLASH-03).
//
// Java Card keeps OwnerPIN's try counter, validated flag and blocking state
// out of transactions, and the try counter must be decremented durably before
// the PIN comparison result can be observed. Ordinary persistent field writes
// reach flash only when the APDU completes and are rolled back by
// abortTransaction, so a timed power cut after the comparison would restore
// the counter. These natives:
//   - write the try counter outside the transaction and commit that single
//     record to flash before returning;
//   - keep each PIN's validated flag in its native-session fields, so it is
//     RAM-only, nontransactional and clears on card reset;
//   - compare PIN bytes in constant time.

#include "context.hpp"
#include "deselect_transient_access.hpp"
#include "exceptions.hpp"
#include "heap.hpp"
#include "javacard-rom-metadata.h"
#include "javacard-support.h"
#include "jc_handlers/flashmemory.hpp"
#include "jc_types/jc_array.hpp"
#include "jc_types/jc_instance.hpp"
#include "jc_handlers/jc_export.hpp"
#include "jc_handlers/package.hpp"
#include "jc_utils.hpp"
#include "native_reentry.hpp"
#include "recoverable_allocation.hpp"

#include <cstdint>
#include <memory>
#include <new>

#if defined(PC_VERSION) && defined(CHOUPI_ENABLE_TEST_HOOKS)
#include <cstdlib>
#endif

namespace jcvm {
namespace {

constexpr auto kValidatedFlag =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_FLAG;

std::shared_ptr<JC_Instance> owner_pin_instance(const jref_t reference) {
  if (reference.isNullPointer() || reference.isArray()) {
    throw Exceptions::NullPointerException;
  }
  auto instance = Context::getActiveContext().getHeap().getInstance(reference);
  if (!instance) throw Exceptions::NullPointerException;
  return instance;
}

} // namespace

void runtime_RuntimeBridge_ownerPinSetTries(
    const jref_t pin, const jbyte_t tries) {
  constexpr auto kTriesLeftField =
      ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_TRIESLEFT;
  const auto instance = owner_pin_instance(pin);
  try {
#if defined(PC_VERSION) && defined(CHOUPI_ENABLE_TEST_HOOKS)
    // Test hook: fail one restoring write (a value above the current count)
    // the way a failed durable commit does.
    const char *hook = std::getenv("CHOUPI_TEST_FAIL_OWNERPIN_RESTORE_ONCE");
    if (hook != nullptr && hook[0] == '1' && hook[1] == '\0' &&
        tries > instance->getField_Byte(kTriesLeftField)) {
      unsetenv("CHOUPI_TEST_FAIL_OWNERPIN_RESTORE_ONCE");
      Context::getActiveContext().setPendingSystemExceptionReason(5);
      throw Exceptions::SystemException;
    }
    // Daily review 2026-12-11 #1: fail the restoring write at the real
    // durable-commit boundary instead (consumed in flashmemory.cpp).
    const char *commit_hook = std::getenv("CHOUPI_TEST_FAIL_OWNERPIN_RESTORE_COMMIT_ONCE");
    if (commit_hook != nullptr && commit_hook[0] == '1' && commit_hook[1] == '\0' &&
        tries > instance->getField_Byte(kTriesLeftField)) {
      unsetenv("CHOUPI_TEST_FAIL_OWNERPIN_RESTORE_COMMIT_ONCE");
      setenv("CHOUPI_TEST_FAIL_DURABLE_COMMIT_ONCE", "1", 1);
    }
    // DR-12-OWNERPIN-RAM: inject a synthetic bad_alloc before reservation.
    // The real snapshot allocator failure is covered by the persistent unit.
    const char *alloc_hook =
        std::getenv("CHOUPI_TEST_FAIL_OWNERPIN_DECREMENT_ALLOC_ONCE");
    if (alloc_hook != nullptr && alloc_hook[0] == '1' && alloc_hook[1] == '\0' &&
        tries < instance->getField_Byte(kTriesLeftField)) {
      unsetenv("CHOUPI_TEST_FAIL_OWNERPIN_DECREMENT_ALLOC_ONCE");
      setenv("CHOUPI_TEST_FAIL_DURABLE_ALLOC_ONCE", "1", 1);
    }
#endif
    instance->setField_ByteDurable(kTriesLeftField, tries);
  } catch (...) {
    // SP-PIN-RESTORE-FAILURE: classic checkPIN sets the validated flag before
    // restoring the count, so a failed write must not leave the PIN validated.
    if (instance->getNativeSessionField_Byte(kValidatedFlag) != 0) {
      instance->setNativeSessionField_Byte(kValidatedFlag, 0);
    }
    throw;
  }
}

jbool_t runtime_RuntimeBridge_ownerPinGetValidated(
    const jref_t pin) {
  return byte2bool(owner_pin_instance(pin)->getNativeSessionField_Byte(
      kValidatedFlag));
}

// OwnerPIN getters. getValidatedFlag is the ROM default of the protected
// hook; isValidated (below) calls the receiver's getValidatedFlag, which a
// subclass may override (INV-03 batch 2, probe case 209).
jbool_t javacard_framework_OwnerPIN_getValidatedFlag(const jref_t pin) {
  return runtime_RuntimeBridge_ownerPinGetValidated(pin);
}
jbyte_t javacard_framework_OwnerPIN_getTriesRemaining(const jref_t pin) {
  return static_cast<jbyte_t>(owner_pin_instance(pin)->getField_Byte(
      ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_TRIESLEFT));
}
jbyte_t javacard_framework_OwnerPIN_getTryLimitForSubclass(const jref_t pin) {
  return static_cast<jbyte_t>(owner_pin_instance(pin)->getField_Byte(
      ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_TRYLIMIT));
}

void runtime_RuntimeBridge_ownerPinSetValidated(
    const jref_t pin, const jbool_t value) {
  const auto instance = owner_pin_instance(pin);
  const jbyte_t validated = value == FALSE ? 0 : 1;
  if (instance->getNativeSessionField_Byte(kValidatedFlag) == validated) return;
  try {
    RecoverableAllocationScope scope;
#if defined(PC_VERSION) && defined(CHOUPI_ENABLE_TEST_HOOKS)
    const char *hook = std::getenv("CHOUPI_TEST_FAIL_OWNERPIN_SESSION_ALLOC_ONCE");
    if (hook != nullptr && hook[0] == '1' && hook[1] == '\0') {
      unsetenv("CHOUPI_TEST_FAIL_OWNERPIN_SESSION_ALLOC_ONCE");
      throw std::bad_alloc();
    }
#endif
    // Native-session fields are RAM-only, nontransactional, tied to this PIN
    // object and cleared with the rest of its heap on card reset.
    instance->setNativeSessionField_Byte(kValidatedFlag, validated);
  } catch (const std::bad_alloc &) {
    // The PIN stays unvalidated: the applet asks for it again.
    Context::getActiveContext().setPendingSystemExceptionReason(
        5); // SystemException.NO_RESOURCE
    throw Exceptions::SystemException;
  }
}

jbool_t runtime_RuntimeBridge_ownerPinCompare(
    const std::shared_ptr<JC_Array> pin, const jshort_t offset,
    const std::shared_ptr<JC_Array> value, const jbyte_t length) {
  if (!pin || !value) throw Exceptions::NullPointerException;
  if (offset < 0 || length < 0 ||
      static_cast<uint32_t>(offset) + static_cast<uint8_t>(length) >
          pin->size() ||
      static_cast<uint8_t>(length) > value->size()) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  // Constant time in the PIN contents: always visit every byte.
  uint8_t difference = 0;
  for (uint16_t index = 0; index < static_cast<uint8_t>(length); ++index) {
    difference |= static_cast<uint8_t>(
        pin->getByteEntry(static_cast<uint16_t>(offset + index)) ^
        value->getByteEntry(index));
  }
  return difference == 0 ? TRUE : FALSE;
}

// INV-03: the former OwnerPIN, OwnerPINxBase and OwnerPINBuilder Java bodies.
// Behaviour and call order follow those bodies. Calls they made through
// `this` to an overridable method (getValidatedFlag, setValidatedFlag,
// getTriesRemaining, checkPIN, isValidated) resolve on the receiver: the ROM
// default runs directly, an applet override runs in a nested interpreter
// (native_reentry). The retry decrement is durable before the comparison
// result is observable; the validated flag stays RAM-only; the PIN value is
// written with Util.arrayCopy semantics (one atomic block).
jshort_t javacard_framework_Util_arrayCopy(std::shared_ptr<JC_Array> source,
                                           jshort_t source_offset,
                                           std::shared_ptr<JC_Array> destination,
                                           jshort_t destination_offset,
                                           jshort_t length);

namespace owner_pin_api {
constexpr auto kPinValue = ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_PINVALUE;
constexpr auto kTryLimit = ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_TRYLIMIT;
constexpr auto kMaxPinSize = ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_MAXPINSIZE;
constexpr auto kPinSize = ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_PINSIZE;
constexpr auto kTriesLeft = ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_TRIESLEFT;

[[noreturn]] void throwPinIllegalValue() {
  Context::getActiveContext().setPendingPINExceptionReason(1); // ILLEGAL_VALUE
  throw Exceptions::PINException;
}

jclass_index_t romClassIndex(const uint8_t export_token) {
  return static_cast<jclass_index_t>(HTONS(
      Export_Handler(Package(ROM_PACKAGE_INDEX_JAVACARD_FRAMEWORK))
          .getExportedClassOffset(export_token)));
}

RomVirtualTarget ownerPinMethod(const jref_t pin, const uint8_t token) {
  return resolveRomVirtual(
      Context::getActiveContext(), pin, ROM_PACKAGE_INDEX_JAVACARD_FRAMEWORK,
      romClassIndex(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_OWNERPIN), token);
}

bool callBoolean(const jref_t pin, const RomVirtualTarget &target,
                 const InterpretorInitialLocal *arguments, const uint8_t count) {
  return invokeRomVirtual(Context::getActiveContext(), pin, target, arguments,
                          count, Stack::ReturnKind::Short) != 0;
}

// this.setValidatedFlag(value)
void setValidated(const jref_t pin, const bool value) {
  const auto target = ownerPinMethod(
      pin, ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_SETVALIDATEDFLAG_Z_V);
  if (target.rom_default) {
    runtime_RuntimeBridge_ownerPinSetValidated(pin, value ? TRUE : FALSE);
    return;
  }
  const InterpretorInitialLocal argument{InterpretorLocalType::Byte,
                                         static_cast<uint16_t>(value ? 1 : 0)};
  (void)invokeRomVirtual(Context::getActiveContext(), pin, target, &argument, 1,
                         Stack::ReturnKind::Void);
}

// this.getValidatedFlag()
bool getValidated(const jref_t pin) {
  const auto target = ownerPinMethod(
      pin, ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_GETVALIDATEDFLAG__Z);
  if (target.rom_default) {
    return runtime_RuntimeBridge_ownerPinGetValidated(pin) != FALSE;
  }
  return callBoolean(pin, target, nullptr, 0);
}

// this.getTriesRemaining()
jbyte_t getTries(const jref_t pin) {
  const auto target = ownerPinMethod(
      pin, ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_GETTRIESREMAINING__B);
  if (target.rom_default) {
    return static_cast<jbyte_t>(owner_pin_instance(pin)->getField_Byte(kTriesLeft));
  }
  return static_cast<jbyte_t>(invokeRomVirtual(
      Context::getActiveContext(), pin, target, nullptr, 0,
      Stack::ReturnKind::Short));
}

// The caller-supplied PIN array, checked as the dispatcher checks a static
// native's array argument.
std::shared_ptr<JC_Array> byteArgument(const jref_t input) {
  if (input.isNullPointer()) throw Exceptions::NullPointerException;
  if (!input.isArray()) throw Exceptions::SecurityException;
  Context &context = Context::getActiveContext();
  auto array = context.getHeap().getArray(input);
  checkDeselectTransientAccess(context, *array);
  if (array->getType() != JAVA_ARRAY_T_BYTE) throw Exceptions::SecurityException;
  return array;
}
} // namespace owner_pin_api

void javacard_framework_OwnerPIN_init(jref_t pin, jbyte_t try_limit,
                                      jbyte_t max_pin_size) {
  using namespace owner_pin_api;
  if (try_limit < 1 || max_pin_size < 1) throwPinIllegalValue();
  Context &context = Context::getActiveContext();
  auto instance = owner_pin_instance(pin);
  // `pinValue = new byte[maxPINSize]`: an array created in an aborted
  // transaction becomes null, as for newarray (JCRE 7.6.3).
  const jref_t value = context.getHeap().addArray(
      static_cast<uint16_t>(max_pin_size), JAVA_ARRAY_T_BYTE);
  context.noteTransactionAllocation(value);
  instance->setField_Reference(kPinValue, value);
  instance->setField_Byte(kPinSize, max_pin_size);
  instance->setField_Byte(kMaxPinSize, max_pin_size);
  instance->setField_Byte(kTryLimit, try_limit);
  instance->setField_Byte(kTriesLeft, try_limit);
  // `this.flag = false`: the validated flag lives in the RAM-only session
  // field and starts cleared; the persistent field keeps its default.
}

jbool_t javacard_framework_OwnerPIN_checkPIN(jref_t pin, jref_t input,
                                             jshort_t offset, jbyte_t length) {
  using namespace owner_pin_api;
  setValidated(pin, false);
  if (getTries(pin) == 0) return FALSE;
  auto instance = owner_pin_instance(pin);
  // Durable before any comparison result is observable (INV-14, FLASH-03).
  runtime_RuntimeBridge_ownerPinSetTries(
      pin, static_cast<jbyte_t>(instance->getField_Byte(kTriesLeft) - 1));
  if (length != static_cast<jbyte_t>(instance->getField_Byte(kPinSize))) {
    return FALSE;
  }
  auto supplied = byteArgument(input);
  auto value = Context::getActiveContext().getHeap().getArray(
      instance->getField_Reference(kPinValue));
  if (runtime_RuntimeBridge_ownerPinCompare(supplied, offset, value, length) ==
      FALSE) {
    return FALSE;
  }
  setValidated(pin, true);
  runtime_RuntimeBridge_ownerPinSetTries(
      pin, static_cast<jbyte_t>(instance->getField_Byte(kTryLimit)));
  return TRUE;
}

// check(): return this.checkPIN(pin, offset, length)
jbool_t javacard_framework_OwnerPIN_check(jref_t pin, jref_t input,
                                          jshort_t offset, jbyte_t length) {
  using namespace owner_pin_api;
  const auto target = ownerPinMethod(
      pin, ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_CHECKPIN__BSB_Z);
  if (target.rom_default) {
    return javacard_framework_OwnerPIN_checkPIN(pin, input, offset, length);
  }
  const InterpretorInitialLocal arguments[] = {
      {InterpretorLocalType::Reference, input.compact()},
      {InterpretorLocalType::Short, static_cast<uint16_t>(offset)},
      {InterpretorLocalType::Byte, static_cast<uint16_t>(static_cast<uint8_t>(length))}};
  return callBoolean(pin, target, arguments, 3) ? TRUE : FALSE;
}

// isValidated(): return this.getValidatedFlag()
jbool_t javacard_framework_OwnerPIN_isValidated(jref_t pin) {
  return owner_pin_api::getValidated(pin) ? TRUE : FALSE;
}

void javacard_framework_OwnerPIN_reset(jref_t pin) {
  using namespace owner_pin_api;
  const auto target = ownerPinMethod(
      pin, ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_ISVALIDATED__Z);
  const bool validated = target.rom_default ? getValidated(pin)
                                            : callBoolean(pin, target, nullptr, 0);
  if (!validated) return;
  runtime_RuntimeBridge_ownerPinSetTries(
      pin, static_cast<jbyte_t>(owner_pin_instance(pin)->getField_Byte(kTryLimit)));
  setValidated(pin, false);
}

void javacard_framework_OwnerPIN_update(jref_t pin, jref_t input,
                                        jshort_t offset, jbyte_t length) {
  using namespace owner_pin_api;
  auto instance = owner_pin_instance(pin);
  if (length > static_cast<jbyte_t>(instance->getField_Byte(kMaxPinSize))) {
    throwPinIllegalValue();
  }
  auto value = Context::getActiveContext().getHeap().getArray(
      instance->getField_Reference(kPinValue));
  (void)javacard_framework_Util_arrayCopy(byteArgument(input), offset, value, 0,
                                          length);
  instance->setField_Byte(kPinSize, length);
  instance->setField_Byte(kTriesLeft, instance->getField_Byte(kTryLimit));
  setValidated(pin, false);
}

void javacard_framework_OwnerPIN_resetAndUnblock(jref_t pin) {
  using namespace owner_pin_api;
  runtime_RuntimeBridge_ownerPinSetTries(
      pin, static_cast<jbyte_t>(owner_pin_instance(pin)->getField_Byte(kTryLimit)));
  setValidated(pin, false);
}

void javacard_framework_OwnerPIN_setValidatedFlag(jref_t pin, jbool_t value) {
  runtime_RuntimeBridge_ownerPinSetValidated(pin, value);
}

void javacard_framework_OwnerPIN_setTryLimitForSubclass(jref_t pin, jbyte_t limit) {
  using namespace owner_pin_api;
  auto instance = owner_pin_instance(pin);
  instance->setField_Byte(kTryLimit, limit);
  instance->setField_Byte(kTriesLeft, limit);
  setValidated(pin, false);
}

void javacard_framework_OwnerPIN_setTriesRemainingForSubclass(jref_t pin,
                                                              jbyte_t remaining) {
  using namespace owner_pin_api;
  owner_pin_instance(pin)->setField_Byte(kTriesLeft, remaining);
  setValidated(pin, false);
}

#if defined(ROM_CLASS_INDEX_JAVACARD_FRAMEWORK_OWNERPINXBASE)
// OwnerPINxBase is package-private to construct and its implementations are
// final ROM classes, but getTryLimitForSubclass and setTry*ForSubclass are
// OwnerPIN hooks, so they are still called through the receiver.
void javacard_framework_OwnerPINxBase_init(jref_t pin, jbyte_t try_limit,
                                           jbyte_t max_pin_size) {
  javacard_framework_OwnerPIN_init(pin, try_limit, max_pin_size);
}

jbyte_t javacard_framework_OwnerPINxBase_getTryLimit(jref_t pin) {
  using namespace owner_pin_api;
  const auto target = ownerPinMethod(
      pin, ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_GETTRYLIMITFORSUBCLASS__B);
  if (target.rom_default) {
    return static_cast<jbyte_t>(owner_pin_instance(pin)->getField_Byte(kTryLimit));
  }
  return static_cast<jbyte_t>(invokeRomVirtual(
      Context::getActiveContext(), pin, target, nullptr, 0,
      Stack::ReturnKind::Short));
}

void javacard_framework_OwnerPINxBase_setTryLimit(jref_t pin, jbyte_t limit) {
  using namespace owner_pin_api;
  if (limit < 1) throwPinIllegalValue();
  const auto target = ownerPinMethod(
      pin, ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_SETTRYLIMITFORSUBCLASS_B_V);
  if (target.rom_default) {
    javacard_framework_OwnerPIN_setTryLimitForSubclass(pin, limit);
    return;
  }
  const InterpretorInitialLocal argument{
      InterpretorLocalType::Byte, static_cast<uint16_t>(static_cast<uint8_t>(limit))};
  (void)invokeRomVirtual(Context::getActiveContext(), pin, target, &argument, 1,
                         Stack::ReturnKind::Void);
}

void javacard_framework_OwnerPINxBase_setTriesRemaining(jref_t pin,
                                                        jbyte_t remaining) {
  using namespace owner_pin_api;
  if (remaining < 0 || remaining > javacard_framework_OwnerPINxBase_getTryLimit(pin)) {
    throwPinIllegalValue();
  }
  const auto target = ownerPinMethod(
      pin,
      ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_SETTRIESREMAININGFORSUBCLASS_B_V);
  if (target.rom_default) {
    javacard_framework_OwnerPIN_setTriesRemainingForSubclass(pin, remaining);
    return;
  }
  const InterpretorInitialLocal argument{
      InterpretorLocalType::Byte,
      static_cast<uint16_t>(static_cast<uint8_t>(remaining))};
  (void)invokeRomVirtual(Context::getActiveContext(), pin, target, &argument, 1,
                         Stack::ReturnKind::Void);
}
#endif

#if defined(ROM_CLASS_INDEX_JAVACARD_FRAMEWORK_OWNERPINXIMPL)
void javacard_framework_OwnerPINxImpl_init(jref_t pin, jbyte_t try_limit,
                                           jbyte_t max_pin_size) {
  javacard_framework_OwnerPIN_init(pin, try_limit, max_pin_size);
}
#endif

#if defined(ROM_CLASS_INDEX_JAVACARD_FRAMEWORK_OWNERPINXWITHPREDECREMENTIMPL)
void javacard_framework_OwnerPINxWithPredecrementImpl_init(jref_t pin,
                                                           jbyte_t try_limit,
                                                           jbyte_t max_pin_size);
#endif

namespace owner_pin_api {
// `new <ROM PIN class>(tryLimit, maxPINSize)` from the builder.
jref_t newRomPin(const uint8_t export_token) {
  Context &context = Context::getActiveContext();
  const jref_t pin = context.getHeap().addInstance(
      ROM_PACKAGE_INDEX_JAVACARD_FRAMEWORK, romClassIndex(export_token));
  context.noteTransactionAllocation(pin);
  return pin;
}

[[noreturn]] void throwSystemIllegalUse() {
  Context::getActiveContext().setPendingSystemExceptionReason(1); // ILLEGAL_USE
  throw Exceptions::SystemException;
}
} // namespace owner_pin_api

// OwnerPINBuilderProvider.build: a type the support profile disables keeps
// the former generated body, SystemException.ILLEGAL_USE.
jref_t javacard_framework_OwnerPINBuilderProvider_build(jbyte_t try_limit,
                                                        jbyte_t max_pin_size,
                                                        jbyte_t type) {
  using namespace owner_pin_api;
  switch (type) {
  case 1: // OWNER_PIN
#if JC_SUPPORT_OWNER_PIN
  {
    const jref_t pin = newRomPin(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_OWNERPIN);
    javacard_framework_OwnerPIN_init(pin, try_limit, max_pin_size);
    return pin;
  }
#else
    throwSystemIllegalUse();
#endif
  case 2: // OWNER_PIN_X
#if JC_SUPPORT_OWNER_PIN_X && defined(ROM_CLASS_INDEX_JAVACARD_FRAMEWORK_OWNERPINXIMPL)
  {
    const jref_t pin = newRomPin(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_OWNERPINXIMPL);
    javacard_framework_OwnerPINxImpl_init(pin, try_limit, max_pin_size);
    return pin;
  }
#else
    throwSystemIllegalUse();
#endif
  case 3: // OWNER_PIN_X_WITH_PREDECREMENT
#if JC_SUPPORT_OWNER_PIN_X_WITH_PREDECREMENT && \
    defined(ROM_CLASS_INDEX_JAVACARD_FRAMEWORK_OWNERPINXWITHPREDECREMENTIMPL)
  {
    const jref_t pin = newRomPin(
        ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_OWNERPINXWITHPREDECREMENTIMPL);
    javacard_framework_OwnerPINxWithPredecrementImpl_init(pin, try_limit,
                                                          max_pin_size);
    return pin;
  }
#else
    throwSystemIllegalUse();
#endif
  default:
    throwPinIllegalValue();
  }
}

// OwnerPINBuilder.buildOwnerPIN: return OwnerPINBuilderProvider.build(...)
jref_t javacard_framework_OwnerPINBuilder_buildOwnerPIN(jbyte_t try_limit,
                                                       jbyte_t max_pin_size,
                                                       jbyte_t type) {
  return javacard_framework_OwnerPINBuilderProvider_build(try_limit, max_pin_size,
                                                          type);
}

#if defined(ROM_CLASS_INDEX_JAVACARD_FRAMEWORK_OWNERPINXWITHPREDECREMENTIMPL)
jshort_t runtime_RuntimeBridge_copyPrimitiveArrayRangeAtomic(
    jref_t source, jshort_t source_offset, jshort_t length, jref_t destination,
    jshort_t destination_offset);

namespace {
constexpr auto kPinValue = ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_PINVALUE;
constexpr auto kTryLimit = ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_TRYLIMIT;
constexpr auto kMaxPinSize = ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_MAXPINSIZE;
constexpr auto kPinSize = ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_PINSIZE;
constexpr auto kTriesLeft = ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPIN_OWNERPIN_TRIESLEFT;
// OwnerPINxBase has no fields. Predecremented follows OwnerPIN's six fields.
constexpr auto kPredecremented = kTriesLeft + 1 +
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_OWNERPINXWITHPREDECREMENTIMPL_OWNERPINXWITHPREDECREMENTIMPL_PREDECREMENTED;

[[noreturn]] void throwPinException(uint16_t reason) {
  Context::getActiveContext().setPendingPINExceptionReason(reason);
  throw Exceptions::PINException;
}

std::shared_ptr<JC_Array> predecrementFlag(JC_Instance &instance) {
  return Context::getActiveContext().getHeap().getArray(
      instance.getField_Reference(kPredecremented));
}

void clearValidated(jref_t pin) {
  runtime_RuntimeBridge_ownerPinSetValidated(pin, FALSE);
}
} // namespace

void javacard_framework_OwnerPINxWithPredecrementImpl_init(
    jref_t pin, jbyte_t try_limit, jbyte_t max_pin_size) {
  if (try_limit < 1 || max_pin_size < 1) throwPinException(1);
  auto instance = owner_pin_instance(pin);
  auto &heap = Context::getActiveContext().getHeap();
  instance->setField_Reference(kPinValue,
      heap.addArray(max_pin_size, JAVA_ARRAY_T_BYTE));
  instance->setField_Byte(kPinSize, max_pin_size);
  instance->setField_Byte(kMaxPinSize, max_pin_size);
  instance->setField_Byte(kTryLimit, try_limit);
  instance->setField_Byte(kTriesLeft, try_limit);
  instance->setField_Reference(kPredecremented, heap.addTransientArray(
      1, JAVA_ARRAY_T_BYTE, ClearEvent::CLEAR_ON_RESET));
}

jbyte_t javacard_framework_OwnerPINxWithPredecrementImpl_decrementTriesRemaining(
    jref_t pin) {
  auto instance = owner_pin_instance(pin);
  clearValidated(pin);
  auto remaining = instance->getField_Byte(kTriesLeft);
  if (remaining > 0) instance->setField_ByteDurable(kTriesLeft, --remaining);
  predecrementFlag(*instance)->setByteEntry(0, 1);
  return remaining;
}

jbool_t javacard_framework_OwnerPINxWithPredecrementImpl_check(
    jref_t pin, jref_t input, jshort_t offset, jbyte_t length) {
  // FW-25: refuse a CLEAR_ON_DESELECT PIN array outside its selected context
  // before any PIN state changes (raw arrays bypass the dispatcher check).
  if (!input.isNullPointer() && input.isArray()) {
    checkDeselectTransientAccess(
        Context::getActiveContext(),
        *Context::getActiveContext().getHeap().getArray(input));
  }
  auto instance = owner_pin_instance(pin);
  auto flag = predecrementFlag(*instance);
  if (flag->getByteEntry(0) == 0) throwPinException(2);
  flag->setByteEntry(0, 0);
  clearValidated(pin);

  auto &heap = Context::getActiveContext().getHeap();
  auto supplied = heap.getArray(input);
  if (supplied->getType() != JAVA_ARRAY_T_BYTE) throw Exceptions::SecurityException;
  if (offset < 0 || length < 0 || static_cast<size_t>(offset + length) > supplied->size()) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  if (instance->getField_Byte(kTriesLeft) == 0 ||
      length != instance->getField_Byte(kPinSize)) {
    return FALSE;
  }

  auto value = heap.getArray(instance->getField_Reference(kPinValue));
  if (runtime_RuntimeBridge_ownerPinCompare(
          supplied, offset, value, length) == FALSE) {
    return FALSE;
  }
  // The predecrement was already durable. Only a successful comparison
  // restores the counter, so a tear cannot refund a failed presentation.
  instance->setField_ByteDurable(kTriesLeft, instance->getField_Byte(kTryLimit));
  runtime_RuntimeBridge_ownerPinSetValidated(pin, TRUE);
  return TRUE;
}

void javacard_framework_OwnerPINxWithPredecrementImpl_update(
    jref_t pin, jref_t input, jshort_t offset, jbyte_t length) {
  if (!input.isNullPointer() && input.isArray()) {
    checkDeselectTransientAccess(
        Context::getActiveContext(),
        *Context::getActiveContext().getHeap().getArray(input));
  }
  auto instance = owner_pin_instance(pin);
  predecrementFlag(*instance)->setByteEntry(0, 0);
  if (length > instance->getField_Byte(kMaxPinSize)) throwPinException(1);
  auto supplied = Context::getActiveContext().getHeap().getArray(input);
  if (supplied->getType() != JAVA_ARRAY_T_BYTE) throw Exceptions::SecurityException;
  (void)runtime_RuntimeBridge_copyPrimitiveArrayRangeAtomic(
      input, offset, length, instance->getField_Reference(kPinValue), 0);
  instance->setField_Byte(kPinSize, length);
  instance->setField_Byte(kTriesLeft, instance->getField_Byte(kTryLimit));
  clearValidated(pin);
}

void javacard_framework_OwnerPINxWithPredecrementImpl_setTryLimit(
    jref_t pin, jbyte_t limit) {
  auto instance = owner_pin_instance(pin);
  predecrementFlag(*instance)->setByteEntry(0, 0);
  if (limit < 1) throwPinException(1);
  instance->setField_Byte(kTryLimit, limit);
  instance->setField_Byte(kTriesLeft, limit);
  clearValidated(pin);
}

void javacard_framework_OwnerPINxWithPredecrementImpl_setTriesRemaining(
    jref_t pin, jbyte_t remaining) {
  auto instance = owner_pin_instance(pin);
  predecrementFlag(*instance)->setByteEntry(0, 0);
  if (remaining < 0 || remaining > instance->getField_Byte(kTryLimit)) {
    throwPinException(1);
  }
  instance->setField_Byte(kTriesLeft, remaining);
  clearValidated(pin);
}

void javacard_framework_OwnerPINxWithPredecrementImpl_resetAndUnblock(jref_t pin) {
  auto instance = owner_pin_instance(pin);
  predecrementFlag(*instance)->setByteEntry(0, 0);
  instance->setField_ByteDurable(kTriesLeft, instance->getField_Byte(kTryLimit));
  clearValidated(pin);
}

void javacard_framework_OwnerPINxWithPredecrementImpl_reset(jref_t pin) {
  predecrementFlag(*owner_pin_instance(pin))->setByteEntry(0, 0);
  if (runtime_RuntimeBridge_ownerPinGetValidated(pin) == TRUE) {
    javacard_framework_OwnerPINxWithPredecrementImpl_resetAndUnblock(pin);
  }
}
#endif

} // namespace jcvm
