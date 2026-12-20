// JCRE-owned temporary OneShot instances (Java Card 3.0.5, javacardx.crypto
// Cipher.OneShot and javacard.security Signature/MessageDigest/RandomData
// .OneShot).
//
// Specification points implemented here:
//   - open() returns a JCRE-owned temporary Entry Point Object; references to
//     it cannot be stored in fields, statics or array components (enforced by
//     Heap::isTemporaryGlobalInstance at every store).
//   - The instance is bound to the context that opened it; calls from another
//     context throw SecurityException.
//   - close(), the return of any applet entry point (end of the APDU), a card
//     reset or a tear release it back to the JCRE; afterwards its methods
//     throw CryptoException.ILLEGAL_USE.
//   - Nothing is ever written to persistent memory: the OneShot objects live
//     in the runtime-wide RAM heap, the per-open delegate (an ordinary native
//     Cipher/Signature/MessageDigest object holding the algorithm state) is a
//     volatile object referenced only from this table, and its transient work
//     buffers are zeroed and freed on release. A power loss therefore loses
//     all OneShot state, as required.
// Each kind has kSlotsPerKind instances (the platform must support at least
// one); opening more at the same time raises SystemException.NO_RESOURCE.

#include "native_oneshot.hpp"

#include "context.hpp"
#include "exceptions.hpp"
#include "heap.hpp"
#include "javacard-rom-metadata.h"
#include "javacard-support.h"
#include "jc_handlers/flashmemory.hpp"
#include "jc_handlers/jc_export.hpp"
#include "native_crypto_exception.hpp"
#include "native_random.hpp"

#include <array>
#include <cstdint>

namespace jcvm {

// Native factories of the ordinary API classes (generated JNI bindings).
jref_t javacardx_crypto_Cipher_getInstance(jbyte_t cipherAlgorithm,
                                            jbyte_t paddingAlgorithm,
                                            jbool_t externalAccess);
jref_t javacard_security_Signature_getInstance(jbyte_t digest, jbyte_t cipher,
                                               jbyte_t padding,
                                               jbool_t externalAccess);
jref_t javacard_security_MessageDigest_getInstance(jbyte_t algorithm,
                                                   jbool_t externalAccess);
jref_t javacard_security_MessageDigest_getInitializedMessageDigestInstance(
    jbyte_t algorithm, jbool_t externalAccess);


namespace {

enum Kind : uint8_t {
  kCipher = 1,
  kSignature = 2,
  kMessageDigest = 3,
  kRandomData = 4,
  kInitializedMessageDigest = 5,
};
constexpr uint8_t kKinds = 5;
constexpr size_t kSlotsPerKind = 2;

struct Slot {
  jref_t instance;  // runtime-wide temporary global instance, created once
  jref_t delegate;  // volatile object in the owner's heap, null when closed
  Context *owner = nullptr;
  // Java Card firewall context of the opener: the applet package of the
  // nearest applet frame. A shareable-interface call may run the server in
  // the same VM Context, so the Context pointer alone is not enough.
  jpackage_ID_t owner_package = 0xff;
  bool open = false;
};

std::array<Slot, kKinds * kSlotsPerKind> slots{};

bool isAppletPackage(const jpackage_ID_t package) {
  return FlashMemory_Handler::isDynamicPackageID(package);
}

jpackage_ID_t callerPackage(Context &context) {
  jpackage_ID_t package = 0xff;
  if (!context.getStack().getNearestPackageID(isAppletPackage, package)) {
    package = 0xff; // runtime-only call chain
  }
  return package;
}

bool ownedByCaller(const Slot &slot) {
  Context &context = Context::getActiveContext();
  return slot.owner == &context && slot.owner_package == callerPackage(context);
}

uint16_t classOffset(const jpackage_ID_t package, const uint8_t token) {
  const uint16_t offset =
      Export_Handler(Package(package)).getExportedClassOffset(token);
  return HTONS(offset);
}

jref_t newOneShotInstance(const uint8_t kind) {
  jpackage_ID_t package = 0;
  uint16_t class_index = 0;
  switch (kind) {
  case kCipher:
    package = ROM_PACKAGE_INDEX_JAVACARDX_CRYPTO;
    class_index = classOffset(
        package, ROM_CLASS_EXPORT_TOKEN_JAVACARDX_CRYPTO_CIPHER_ONESHOT);
    break;
  case kSignature:
    package = ROM_PACKAGE_INDEX_JAVACARD_SECURITY;
    class_index = classOffset(
        package, ROM_CLASS_EXPORT_TOKEN_JAVACARD_SECURITY_SIGNATURE_ONESHOT);
    break;
  case kMessageDigest:
    package = ROM_PACKAGE_INDEX_JAVACARD_SECURITY;
    class_index = classOffset(
        package,
        ROM_CLASS_EXPORT_TOKEN_JAVACARD_SECURITY_MESSAGEDIGEST_ONESHOT);
    break;
  case kInitializedMessageDigest:
    package = ROM_PACKAGE_INDEX_JAVACARD_SECURITY;
    class_index = classOffset(
        package,
        ROM_CLASS_EXPORT_TOKEN_JAVACARD_SECURITY_INITIALIZEDMESSAGEDIGEST_ONESHOT);
    break;
  default:
    package = ROM_PACKAGE_INDEX_JAVACARD_SECURITY;
    class_index = classOffset(
        package, ROM_CLASS_EXPORT_TOKEN_JAVACARD_SECURITY_RANDOMDATA_ONESHOT);
    break;
  }
  const jref_t reference = Heap::addGlobalInstance(package, class_index);
  Heap::markTemporaryGlobalInstance(reference);
  return reference;
}

void releaseSlot(Slot &slot) noexcept {
  if (slot.owner != nullptr && !slot.delegate.isNullPointer()) {
    slot.owner->getHeap().releaseRuntimeDelegate(slot.delegate);
  }
  slot.delegate = jref_t();
  slot.owner = nullptr;
  slot.owner_package = 0xff;
  slot.open = false;
}

Slot &slotFor(const jref_t reference) {
  if (reference.isNullPointer()) throw Exceptions::NullPointerException;
  for (auto &slot : slots) {
    if (!slot.instance.isNullPointer() &&
        slot.instance.compact() == reference.compact()) {
      return slot;
    }
  }
  // Not a OneShot created by open(): no usable state.
  throwCryptoException(CryptoExceptionReason::IllegalUse);
}

Slot &checkedOpenSlot(const jref_t reference) {
  Slot &slot = slotFor(reference);
  if (!slot.open) throwCryptoException(CryptoExceptionReason::IllegalUse);
  if (!ownedByCaller(slot)) throw Exceptions::SecurityException;
  return slot;
}

[[noreturn]] void throwNoResource() {
  Context::getActiveContext().setPendingSystemExceptionReason(
      5); // SystemException.NO_RESOURCE
  throw Exceptions::SystemException;
}

} // namespace

void OneShotNative::releaseAll() noexcept {
  for (auto &slot : slots) {
    if (slot.open) releaseSlot(slot);
  }
}

jref_t runtime_RuntimeBridge_oneShotOpen(
    const jbyte_t kind_value, const jbyte_t first, const jbyte_t second,
    const jbyte_t third) {
  const uint8_t kind = static_cast<uint8_t>(kind_value);
  if (kind < kCipher || kind > kInitializedMessageDigest) {
    throw Exceptions::SecurityException;
  }
  Context &context = Context::getActiveContext();
  // The algorithm check comes first: an unsupported algorithm is reported as
  // NO_SUCH_ALGORITHM even when every instance is in use. The delegate is
  // created by the same factory as getInstance(), so OneShot support is
  // exactly the getInstance() support of the build profile (INV-08).
  jref_t delegate;
  switch (kind) {
  case kCipher:
    if (static_cast<uint8_t>(first) == 0xF1 ||
        static_cast<uint8_t>(first) == 0xF2)
      throwCryptoException(CryptoExceptionReason::NoSuchAlgorithm);
    delegate = javacardx_crypto_Cipher_getInstance(first, second, FALSE);
    break;
  case kSignature:
    delegate =
        javacard_security_Signature_getInstance(first, second, third, FALSE);
    break;
  case kMessageDigest:
    delegate = javacard_security_MessageDigest_getInstance(first, FALSE);
    break;
  case kInitializedMessageDigest:
    delegate = javacard_security_MessageDigest_getInitializedMessageDigestInstance(
        first, FALSE);
    break;
  default:
    delegate = javacard_security_RandomData_getInstance(first);
    break;
  }

  Slot *free_slot = nullptr;
  const size_t base = static_cast<size_t>(kind - 1) * kSlotsPerKind;
  for (size_t index = base; index < base + kSlotsPerKind; ++index) {
    if (!slots[index].open) {
      free_slot = &slots[index];
      break;
    }
  }
  try {
    if (free_slot == nullptr) throwNoResource();
    if (free_slot->instance.isNullPointer()) {
      free_slot->instance = newOneShotInstance(kind);
    }
  } catch (...) {
    context.getHeap().releaseRuntimeDelegate(delegate);
    throw;
  }
  free_slot->delegate = delegate;
  free_slot->owner = &context;
  free_slot->owner_package = callerPackage(context);
  free_slot->open = true;
  return free_slot->instance;
}

jref_t runtime_RuntimeBridge_oneShotDelegate(
    const jref_t oneShot) {
  return checkedOpenSlot(oneShot).delegate;
}

void runtime_RuntimeBridge_oneShotClose(
    const jref_t oneShot) {
  Slot &slot = slotFor(oneShot);
  if (!slot.open) return; // closing again does nothing
  if (!ownedByCaller(slot)) throw Exceptions::SecurityException;
  releaseSlot(slot);
}

void runtime_RuntimeBridge_oneShotRandom(
    const jref_t oneShot, std::shared_ptr<JC_Array> buffer,
    const jshort_t offset, const jshort_t length) {
  const auto &slot = checkedOpenSlot(oneShot);
  (void)javacard_security_RandomData_nextBytes(
      slot.delegate, std::move(buffer), offset, length);
}

// Both forward to the bridge native above (a listed producer), as the Java
// bodies did; nextBytes then returns offset + length.
void javacard_security_RandomData$OneShot_generateData(jref_t receiver,
    std::shared_ptr<JC_Array> buffer, jshort_t offset, jshort_t length) {
  runtime_RuntimeBridge_oneShotRandom(receiver, std::move(buffer), offset, length);
}
jshort_t javacard_security_RandomData$OneShot_nextBytes(jref_t receiver,
    std::shared_ptr<JC_Array> buffer, jshort_t offset, jshort_t length) {
  runtime_RuntimeBridge_oneShotRandom(receiver, std::move(buffer), offset, length);
  return static_cast<jshort_t>(offset + length);
}

jbyte_t javacard_security_RandomData$OneShot_getAlgorithm(jref_t receiver) {
  return javacard_security_RandomData_getAlgorithm(checkedOpenSlot(receiver).delegate);
}

// The delegates' own natives; each OneShot getter forwards to its open delegate.
jbyte_t javacard_security_MessageDigest_getAlgorithm(jref_t receiver);
jbyte_t javacard_security_MessageDigest_getLength(jref_t receiver);
jshort_t javacard_security_MessageDigest_doFinal(jref_t receiver,
    std::shared_ptr<JC_Array> input, jshort_t inputOffset, jshort_t inputLength,
    std::shared_ptr<JC_Array> output, jshort_t outputOffset);
void javacard_security_MessageDigest_reset(jref_t receiver);
jbyte_t javacard_security_Signature_getAlgorithm(jref_t receiver);
jshort_t javacard_security_Signature_getLength(jref_t receiver);
jbyte_t javacard_security_Signature_getMessageDigestAlgorithm(jref_t receiver);
jbyte_t javacard_security_Signature_getCipherAlgorithm(jref_t receiver);
jbyte_t javacard_security_Signature_getPaddingAlgorithm(jref_t receiver);
void javacardx_crypto_Cipher_init(jref_t receiver, jref_t key, jbyte_t mode);
void javacardx_crypto_Cipher_init(jref_t receiver, jref_t key, jbyte_t mode,
    std::shared_ptr<JC_Array> parameters, jshort_t offset, jshort_t length);
jshort_t javacardx_crypto_Cipher_doFinal(jref_t receiver,
    std::shared_ptr<JC_Array> input, jshort_t inputOffset, jshort_t inputLength,
    std::shared_ptr<JC_Array> output, jshort_t outputOffset);
void javacard_security_Signature_init(jref_t receiver, jref_t key, jbyte_t mode);
void javacard_security_Signature_init(jref_t receiver, jref_t key, jbyte_t mode,
    std::shared_ptr<JC_Array> parameters, jshort_t offset, jshort_t length);
jshort_t javacard_security_Signature_sign(jref_t receiver,
    std::shared_ptr<JC_Array> input, jshort_t offset, jshort_t length,
    std::shared_ptr<JC_Array> output, jshort_t outputOffset);
jshort_t javacard_security_Signature_signPreComputedHash(jref_t receiver,
    std::shared_ptr<JC_Array> hash, jshort_t offset, jshort_t length,
    std::shared_ptr<JC_Array> output, jshort_t outputOffset);
jbool_t javacard_security_Signature_verify(jref_t receiver,
    std::shared_ptr<JC_Array> input, jshort_t offset, jshort_t length,
    std::shared_ptr<JC_Array> expected, jshort_t expectedOffset, jshort_t expectedLength);
jbool_t javacard_security_Signature_verifyPreComputedHash(jref_t receiver,
    std::shared_ptr<JC_Array> hash, jshort_t hashOffset, jshort_t hashLength,
    std::shared_ptr<JC_Array> expected, jshort_t expectedOffset, jshort_t expectedLength);
jbyte_t javacardx_crypto_Cipher_getAlgorithm(jref_t receiver);
jbyte_t javacardx_crypto_Cipher_getCipherAlgorithm(jref_t receiver);
jbyte_t javacardx_crypto_Cipher_getPaddingAlgorithm(jref_t receiver);

// OneShot private constructors are empty; close() is the bridge call the Java
// body made.
void javacard_security_MessageDigest$OneShot_init(jref_t) {}
void javacard_security_MessageDigest$OneShot_close(jref_t receiver) { runtime_RuntimeBridge_oneShotClose(receiver); }
void javacard_security_InitializedMessageDigest$OneShot_init(jref_t) {}
void javacard_security_InitializedMessageDigest$OneShot_close(jref_t receiver) { runtime_RuntimeBridge_oneShotClose(receiver); }
void javacard_security_RandomData$OneShot_init(jref_t) {}
void javacard_security_RandomData$OneShot_close(jref_t receiver) { runtime_RuntimeBridge_oneShotClose(receiver); }
void javacard_security_Signature$OneShot_init(jref_t) {}
void javacard_security_Signature$OneShot_close(jref_t receiver) { runtime_RuntimeBridge_oneShotClose(receiver); }
void javacardx_crypto_Cipher$OneShot_init(jref_t) {}
void javacardx_crypto_Cipher$OneShot_close(jref_t receiver) { runtime_RuntimeBridge_oneShotClose(receiver); }

jbyte_t javacard_security_MessageDigest$OneShot_getAlgorithm(jref_t receiver) {
  return javacard_security_MessageDigest_getAlgorithm(checkedOpenSlot(receiver).delegate);
}
jbyte_t javacard_security_MessageDigest$OneShot_getLength(jref_t receiver) {
  return javacard_security_MessageDigest_getLength(checkedOpenSlot(receiver).delegate);
}
// digestInstance() accepts InitializedMessageDigest, so the same natives apply.
// Arguments are converted before the open check here; the Java bodies checked
// the open delegate first (shortcut: only differs for a closed OneShot called
// with an unconvertible array).
jshort_t javacard_security_MessageDigest$OneShot_doFinal(jref_t receiver,
    std::shared_ptr<JC_Array> input, jshort_t inputOffset, jshort_t inputLength,
    std::shared_ptr<JC_Array> output, jshort_t outputOffset) {
  return javacard_security_MessageDigest_doFinal(checkedOpenSlot(receiver).delegate,
      std::move(input), inputOffset, inputLength, std::move(output), outputOffset);
}
void javacard_security_MessageDigest$OneShot_reset(jref_t receiver) {
  javacard_security_MessageDigest_reset(checkedOpenSlot(receiver).delegate);
}
jshort_t javacard_security_InitializedMessageDigest$OneShot_doFinal(jref_t receiver,
    std::shared_ptr<JC_Array> input, jshort_t inputOffset, jshort_t inputLength,
    std::shared_ptr<JC_Array> output, jshort_t outputOffset) {
  return javacard_security_MessageDigest_doFinal(checkedOpenSlot(receiver).delegate,
      std::move(input), inputOffset, inputLength, std::move(output), outputOffset);
}
void javacard_security_InitializedMessageDigest$OneShot_reset(jref_t receiver) {
  javacard_security_MessageDigest_reset(checkedOpenSlot(receiver).delegate);
}
jbyte_t javacard_security_InitializedMessageDigest$OneShot_getAlgorithm(jref_t receiver) {
  return javacard_security_MessageDigest_getAlgorithm(checkedOpenSlot(receiver).delegate);
}
jbyte_t javacard_security_InitializedMessageDigest$OneShot_getLength(jref_t receiver) {
  return javacard_security_MessageDigest_getLength(checkedOpenSlot(receiver).delegate);
}
jbyte_t javacard_security_Signature$OneShot_getAlgorithm(jref_t receiver) {
  return javacard_security_Signature_getAlgorithm(checkedOpenSlot(receiver).delegate);
}
jbyte_t javacard_security_Signature$OneShot_getMessageDigestAlgorithm(jref_t receiver) {
  return javacard_security_Signature_getMessageDigestAlgorithm(
      checkedOpenSlot(receiver).delegate);
}
jbyte_t javacard_security_Signature$OneShot_getCipherAlgorithm(jref_t receiver) {
  return javacard_security_Signature_getCipherAlgorithm(checkedOpenSlot(receiver).delegate);
}
jbyte_t javacard_security_Signature$OneShot_getPaddingAlgorithm(jref_t receiver) {
  return javacard_security_Signature_getPaddingAlgorithm(checkedOpenSlot(receiver).delegate);
}
jshort_t javacard_security_Signature$OneShot_getLength(jref_t receiver) {
  return javacard_security_Signature_getLength(checkedOpenSlot(receiver).delegate);
}
// OneShot.open forwards to the bridge native that allocates the slot; the Java
// bodies only added a checkcast to the OneShot class the bridge already returns.
jref_t javacardx_crypto_Cipher$OneShot_open(jbyte_t cipherAlgorithm, jbyte_t paddingAlgorithm) {
  return runtime_RuntimeBridge_oneShotOpen(1, cipherAlgorithm, paddingAlgorithm, 0);
}
jref_t javacard_security_Signature$OneShot_open(jbyte_t messageDigestAlgorithm,
    jbyte_t cipherAlgorithm, jbyte_t paddingAlgorithm) {
  return runtime_RuntimeBridge_oneShotOpen(2, messageDigestAlgorithm, cipherAlgorithm,
                                           paddingAlgorithm);
}
jref_t javacard_security_MessageDigest$OneShot_open(jbyte_t algorithm) {
  return runtime_RuntimeBridge_oneShotOpen(3, algorithm, 0, 0);
}
jref_t javacard_security_RandomData$OneShot_open(jbyte_t algorithm) {
  return runtime_RuntimeBridge_oneShotOpen(4, algorithm, 0, 0);
}
jref_t javacard_security_InitializedMessageDigest$OneShot_open(jbyte_t algorithm) {
  return runtime_RuntimeBridge_oneShotOpen(5, algorithm, 0, 0);
}

// Arguments are converted before the open check (see the digest OneShots).
void javacard_security_Signature$OneShot_init(jref_t receiver, jref_t key, jbyte_t mode) {
  javacard_security_Signature_init(checkedOpenSlot(receiver).delegate, key, mode);
}
void javacard_security_Signature$OneShot_init(jref_t receiver, jref_t key, jbyte_t mode,
    std::shared_ptr<JC_Array> parameters, jshort_t offset, jshort_t length) {
  javacard_security_Signature_init(checkedOpenSlot(receiver).delegate, key, mode,
      std::move(parameters), offset, length);
}
jshort_t javacard_security_Signature$OneShot_sign(jref_t receiver,
    std::shared_ptr<JC_Array> input, jshort_t offset, jshort_t length,
    std::shared_ptr<JC_Array> output, jshort_t outputOffset) {
  return javacard_security_Signature_sign(checkedOpenSlot(receiver).delegate,
      std::move(input), offset, length, std::move(output), outputOffset);
}
jshort_t javacard_security_Signature$OneShot_signPreComputedHash(jref_t receiver,
    std::shared_ptr<JC_Array> hash, jshort_t offset, jshort_t length,
    std::shared_ptr<JC_Array> output, jshort_t outputOffset) {
  return javacard_security_Signature_signPreComputedHash(
      checkedOpenSlot(receiver).delegate, std::move(hash), offset, length,
      std::move(output), outputOffset);
}
jbool_t javacard_security_Signature$OneShot_verify(jref_t receiver,
    std::shared_ptr<JC_Array> input, jshort_t offset, jshort_t length,
    std::shared_ptr<JC_Array> expected, jshort_t expectedOffset, jshort_t expectedLength) {
  return javacard_security_Signature_verify(checkedOpenSlot(receiver).delegate,
      std::move(input), offset, length, std::move(expected), expectedOffset,
      expectedLength);
}
jbool_t javacard_security_Signature$OneShot_verifyPreComputedHash(jref_t receiver,
    std::shared_ptr<JC_Array> hash, jshort_t hashOffset, jshort_t hashLength,
    std::shared_ptr<JC_Array> expected, jshort_t expectedOffset, jshort_t expectedLength) {
  return javacard_security_Signature_verifyPreComputedHash(
      checkedOpenSlot(receiver).delegate, std::move(hash), hashOffset, hashLength,
      std::move(expected), expectedOffset, expectedLength);
}
void javacardx_crypto_Cipher$OneShot_init(jref_t receiver, jref_t key, jbyte_t mode) {
  javacardx_crypto_Cipher_init(checkedOpenSlot(receiver).delegate, key, mode);
}
void javacardx_crypto_Cipher$OneShot_init(jref_t receiver, jref_t key, jbyte_t mode,
    std::shared_ptr<JC_Array> parameters, jshort_t offset, jshort_t length) {
  javacardx_crypto_Cipher_init(checkedOpenSlot(receiver).delegate, key, mode,
      std::move(parameters), offset, length);
}
jshort_t javacardx_crypto_Cipher$OneShot_doFinal(jref_t receiver,
    std::shared_ptr<JC_Array> input, jshort_t inputOffset, jshort_t inputLength,
    std::shared_ptr<JC_Array> output, jshort_t outputOffset) {
  return javacardx_crypto_Cipher_doFinal(checkedOpenSlot(receiver).delegate,
      std::move(input), inputOffset, inputLength, std::move(output), outputOffset);
}
jbyte_t javacardx_crypto_Cipher$OneShot_getAlgorithm(jref_t receiver) {
  return javacardx_crypto_Cipher_getAlgorithm(checkedOpenSlot(receiver).delegate);
}
jbyte_t javacardx_crypto_Cipher$OneShot_getCipherAlgorithm(jref_t receiver) {
  return javacardx_crypto_Cipher_getCipherAlgorithm(checkedOpenSlot(receiver).delegate);
}
jbyte_t javacardx_crypto_Cipher$OneShot_getPaddingAlgorithm(jref_t receiver) {
  return javacardx_crypto_Cipher_getPaddingAlgorithm(checkedOpenSlot(receiver).delegate);
}

void javacard_security_RandomData$OneShot_setSeed(jref_t receiver,
    std::shared_ptr<JC_Array> input, jshort_t offset, jshort_t length) {
  javacard_security_RandomData_setSeed(
      checkedOpenSlot(receiver).delegate, std::move(input), offset, length);
}

// INV-03: the OneShot members the API makes throw ILLEGAL_USE. Their arrays
// stay raw references, so the refusal does not depend on the arguments, as
// in the former Java bodies (CryptoException.throwIt, the runtime-owned
// instance). sign(7) and verify(3) share their names with listed producers,
// so the dispatcher also resets the SensitiveResult first (RV-20261106-25).
void javacard_security_CryptoException_throwIt(jshort_t reason);
namespace {
[[noreturn]] void throwOneShotIllegalUse() {
  javacard_security_CryptoException_throwIt(
      static_cast<jshort_t>(CryptoExceptionReason::IllegalUse));
  throw Exceptions::CryptoException; // not reached: throwIt always throws
}
} // namespace
void javacard_security_MessageDigest$OneShot_update(jref_t, jref_t, jshort_t, jshort_t) {
  throwOneShotIllegalUse();
}
void javacard_security_InitializedMessageDigest$OneShot_update(jref_t, jref_t, jshort_t,
                                                               jshort_t) {
  throwOneShotIllegalUse();
}
void javacard_security_Signature$OneShot_update(jref_t, jref_t, jshort_t, jshort_t) {
  throwOneShotIllegalUse();
}
jshort_t javacard_security_Signature$OneShot_beginVerify(jref_t, jref_t, jshort_t, jshort_t) {
  throwOneShotIllegalUse();
}
jshort_t javacard_security_Signature$OneShot_sign(jref_t, jref_t, jshort_t, jshort_t, jref_t,
                                                  jshort_t, jref_t, jshort_t) {
  throwOneShotIllegalUse();
}
jbool_t javacard_security_Signature$OneShot_verify(jref_t, jref_t, jshort_t, jshort_t) {
  throwOneShotIllegalUse();
}
jshort_t javacardx_crypto_Cipher$OneShot_update(jref_t, jref_t, jshort_t, jshort_t, jref_t,
                                                jshort_t) {
  throwOneShotIllegalUse();
}

// The private delegate() accessors return the open delegate, as the Java
// bodies' RuntimeBridge.oneShotDelegate call did.
jref_t javacard_security_MessageDigest$OneShot_delegate(jref_t receiver) {
  return runtime_RuntimeBridge_oneShotDelegate(receiver);
}
jref_t javacard_security_InitializedMessageDigest$OneShot_delegate(jref_t receiver) {
  return runtime_RuntimeBridge_oneShotDelegate(receiver);
}
jref_t javacard_security_Signature$OneShot_delegate(jref_t receiver) {
  return runtime_RuntimeBridge_oneShotDelegate(receiver);
}
jref_t javacardx_crypto_Cipher$OneShot_delegate(jref_t receiver) {
  return runtime_RuntimeBridge_oneShotDelegate(receiver);
}

// setInitialDigest forwards to the delegate's native. Arguments are converted
// before the open check (see the digest OneShots).
void javacard_security_InitializedMessageDigest_setInitialDigest(
    jref_t receiver, std::shared_ptr<JC_Array> initialDigest,
    jshort_t initialDigestOffset, jshort_t initialDigestLength,
    std::shared_ptr<JC_Array> digestedLength, jshort_t digestedLengthOffset,
    jshort_t digestedLengthLength);
void javacard_security_Signature_setInitialDigest(
    jref_t receiver, std::shared_ptr<JC_Array> digest, jshort_t digestOffset,
    jshort_t digestLength, std::shared_ptr<JC_Array> messageLength,
    jshort_t messageLengthOffset, jshort_t messageLengthLength);
void javacard_security_InitializedMessageDigest$OneShot_setInitialDigest(
    jref_t receiver, std::shared_ptr<JC_Array> initialDigest,
    jshort_t initialDigestOffset, jshort_t initialDigestLength,
    std::shared_ptr<JC_Array> digestedLength, jshort_t digestedLengthOffset,
    jshort_t digestedLengthLength) {
  javacard_security_InitializedMessageDigest_setInitialDigest(
      checkedOpenSlot(receiver).delegate, std::move(initialDigest),
      initialDigestOffset, initialDigestLength, std::move(digestedLength),
      digestedLengthOffset, digestedLengthLength);
}
void javacard_security_Signature$OneShot_setInitialDigest(
    jref_t receiver, std::shared_ptr<JC_Array> digest, jshort_t digestOffset,
    jshort_t digestLength, std::shared_ptr<JC_Array> messageLength,
    jshort_t messageLengthOffset, jshort_t messageLengthLength) {
  javacard_security_Signature_setInitialDigest(
      checkedOpenSlot(receiver).delegate, std::move(digest), digestOffset,
      digestLength, std::move(messageLength), messageLengthOffset,
      messageLengthLength);
}

} // namespace jcvm
