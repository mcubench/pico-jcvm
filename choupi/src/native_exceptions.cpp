// INV-03 native `throwIt` factories for the built-in exception classes.
//
// Each factory throws the runtime-owned (JCRE temporary entry point) instance
// of its class, as the former ROM Java `throwIt` did: its `new` was redirected
// to Heap::addRuntimeException / addRuntimeCryptoException by
// bc_new (isRuntime*ExceptionFactoryAllocation). The reason is stored in the
// inherited `reason` field and the object is thrown from the calling ROM
// method's frame through NativeJavaThrow.

#include "context.hpp"
#include "exceptions.hpp"
#include "heap.hpp"
#include "jc_handlers/jc_export.hpp"
#include "jc_handlers/package.hpp"
#include "jc_types/jc_instance.hpp"
#include "jc_utils.hpp"
#include "native_throw.hpp"
#include "types.hpp"
#include "javacard-rom-metadata.h"

namespace jcvm {
namespace {

enum class RuntimeRoot { Shared, Crypto };

[[noreturn]] void throwRuntimeOwned(const jpackage_ID_t package_id,
                                    const uint8_t class_token,
                                    const uint8_t reason_field,
                                    const jshort_t reason,
                                    const RuntimeRoot root = RuntimeRoot::Shared) {
  Context &context = Context::getActiveContext();
  Heap &heap = context.getHeap();
  const auto class_index = static_cast<jclass_index_t>(
      HTONS(Export_Handler(Package(package_id)).getExportedClassOffset(class_token)));
  const jref_t reference = root == RuntimeRoot::Crypto
      ? heap.addRuntimeCryptoException(package_id, class_index)
      : heap.addRuntimeException(package_id, class_index);
  heap.getInstance(reference)->setField_Short(reason_field, reason);
  throw NativeJavaThrow{reference};
}

constexpr uint8_t kRuntimeReason =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION_CARDRUNTIMEEXCEPTION_REASON;
constexpr uint8_t kCheckedReason =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_CARDEXCEPTION_CARDEXCEPTION_REASON;

[[noreturn]] void throwFramework(const uint8_t class_token, const uint8_t field,
                                 const jshort_t reason) {
  throwRuntimeOwned(ROM_PACKAGE_INDEX_JAVACARD_FRAMEWORK, class_token, field, reason);
}

} // namespace

void javacard_framework_CardException_throwIt(jshort_t reason) {
  throwFramework(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_CARDEXCEPTION,
                 kCheckedReason, reason);
}

void javacard_framework_UserException_throwIt(jshort_t reason) {
  throwFramework(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_USEREXCEPTION,
                 kCheckedReason, reason);
}

void javacard_framework_CardRuntimeException_throwIt(jshort_t reason) {
  throwFramework(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION,
                 kRuntimeReason, reason);
}

void javacard_framework_APDUException_throwIt(jshort_t reason) {
  throwFramework(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_APDUEXCEPTION,
                 kRuntimeReason, reason);
}

void javacard_framework_ISOException_throwIt(jshort_t reason) {
  throwFramework(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_ISOEXCEPTION,
                 kRuntimeReason, reason);
}

void javacard_framework_PINException_throwIt(jshort_t reason) {
  throwFramework(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_PINEXCEPTION,
                 kRuntimeReason, reason);
}

void javacard_framework_SystemException_throwIt(jshort_t reason) {
  throwFramework(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_SYSTEMEXCEPTION,
                 kRuntimeReason, reason);
}

void javacard_framework_TransactionException_throwIt(jshort_t reason) {
  throwFramework(ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_TRANSACTIONEXCEPTION,
                 kRuntimeReason, reason);
}

void javacard_framework_service_ServiceException_throwIt(jshort_t reason) {
  throwRuntimeOwned(ROM_PACKAGE_INDEX_JAVACARD_FRAMEWORK_SERVICE,
                    ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_SERVICE_SERVICEEXCEPTION,
                    kRuntimeReason, reason);
}

// javacardx.framework.util is a ROM-export-only package (INV03 decision
// 2026-12-21); its factory throws the runtime-owned instance like the others.
void javacardx_framework_util_UtilException_throwIt(jshort_t reason) {
  throwRuntimeOwned(ROM_PACKAGE_INDEX_JAVACARDX_FRAMEWORK_UTIL,
                    ROM_CLASS_EXPORT_TOKEN_JAVACARDX_FRAMEWORK_UTIL_UTILEXCEPTION,
                    kRuntimeReason, reason);
}

void javacard_security_CryptoException_throwIt(jshort_t reason) {
  throwRuntimeOwned(ROM_PACKAGE_INDEX_JAVACARD_SECURITY,
                    ROM_CLASS_EXPORT_TOKEN_JAVACARD_SECURITY_CRYPTOEXCEPTION,
                    kRuntimeReason, reason, RuntimeRoot::Crypto);
}

// INV-03: the default Applet.install refuses the installation exactly as the
// former Java body did, through the runtime-owned ISOException instance.
void javacard_framework_Applet_install(jref_t, jshort_t, jbyte_t) {
  javacard_framework_ISOException_throwIt(
      static_cast<jshort_t>(0x6A81)); // ISO7816.SW_FUNC_NOT_SUPPORTED
}

} // namespace jcvm
