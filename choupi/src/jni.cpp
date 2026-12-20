/*
** The MIT License (MIT)
**
** Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
**
** Permission is hereby granted, free of charge, to any person obtaining a copy
** of this software and associated documentation files (the "Software"), to deal
** in the Software without restriction, including without limitation the rights
** to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
** copies of the Software, and to permit persons to whom the Software is
** furnished to do so, subject to the following conditions:
**
** The above copyright notice and this permission notice shall be included in
** all copies or substantial portions of the Software.
**
** THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
** IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
** FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
** AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
** LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
** OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
** THE SOFTWARE.
**
** Author:
**   - Guillaume Bouffard <guillaume.bouffard@ssi.gouv.fr>
*/

#include "sensitive_buffer.hpp"
#include "context.hpp"
#include "deselect_transient_access.hpp"
#include "exceptions.hpp"
#include "interpretor.hpp"
#include "heap.hpp"
#include "jc_handlers/jc_class.hpp"
#include "jc_handlers/jc_cp.hpp"
#include "jc_handlers/jc_export.hpp"
#include "jc_handlers/jc_import.hpp"
#include "jc_handlers/jc_method.hpp"
#include "jc_handlers/package.hpp"
#include "jc_utils.hpp"
#include "jc_types/jc_array.hpp"
#include "jc_types/jc_array_type.hpp"
#include "jc_types/jc_instance.hpp"
#include "jc_types/jref_t.hpp"
#include "types.hpp"
#include "util_array_compare.hpp"
#include "util_array_ops.hpp"
#include "javacard-class-token-map.h"
#include "../../src/apdu_cla.hpp"
#include "../../src/short_apdu.hpp"
#include "../../src/cap_store.hpp"
#include "recoverable_allocation.hpp"
#include "../../src/vm_applet_context.hpp"
#include "../../src/vm_lifecycle.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdlib>
#include <new>
#include <vector>

namespace jcvm {

#ifdef CHOUPI_ENABLE_OBJECT_DELETION
namespace {
Context *last_object_deletion_request_context = nullptr;
}

extern "C" Context *choupi_take_object_deletion_request_context() noexcept {
  Context *context = last_object_deletion_request_context;
  last_object_deletion_request_context = nullptr;
  return context;
}

// H1: a dying Context must not leave its address as the pending request.
extern "C" void choupi_forget_object_deletion_request_context(
    const Context *context) noexcept {
  if (last_object_deletion_request_context == context)
    last_object_deletion_request_context = nullptr;
}
#endif

#ifndef PC_VERSION
extern "C" uint32_t choupi_available_transient_memory_bytes(void);
extern "C" uint32_t choupi_available_persistent_memory_bytes(void);
#endif

namespace {
class ScopedRemoteArrays {
  std::array<jref_t, 128> references{};
  uint8_t count = 0;

public:
  ~ScopedRemoteArrays() {
    for (uint8_t index = 0; index < count; ++index) {
      Heap::releaseGlobalArray(references[index]);
    }
  }

  jref_t add(const uint16_t length, const jc_array_type type) {
    if (count >= references.size()) {
      throw Exceptions::RuntimeException;
    }
    const jref_t reference = Heap::addGlobalArray(length, type);
    references[count++] = reference;
    return reference;
  }
};

struct RemoteSignatureType {
  uint8_t code = 0;
  jc_cap_class_ref class_ref{};
};

bool getRemoteExceptionType(const uint8_t exception_id, uint8_t &type) {
  switch (static_cast<Exceptions>(exception_id)) {
  case Exceptions::StackUnderflowException:
  case Exceptions::StackOverflowException:
  case Exceptions::NotYetImplemented:
    return false;
  case Exceptions::CardException:
    type = 0x21;
    return true;
  case Exceptions::UserException:
    type = 0x27;
    return true;
  case Exceptions::IOException:
    type = 0x0b;
    return true;
  case Exceptions::RemoteException:
    type = 0x0c;
    return true;
  case Exceptions::RuntimeException:
    type = 0x09;
    return true;
  case Exceptions::ArithmeticException:
    type = 0x01;
    return true;
  case Exceptions::ArrayStoreException:
    type = 0x03;
    return true;
  case Exceptions::CardRuntimeException:
    type = 0x22;
    return true;
  case Exceptions::APDUException:
    type = 0x20;
    return true;
  case Exceptions::Bio1NException:
  case Exceptions::BioException:
    type = 0x50;
    return true;
  case Exceptions::CryptoException:
    type = 0x30;
    return true;
  case Exceptions::ExternalException:
    type = 0x60;
    return true;
  case Exceptions::ISOException:
    type = 0x23;
    return true;
  case Exceptions::PINException:
    type = 0x24;
    return true;
  case Exceptions::StringException:
    type = 0x22; // StringException extends CardRuntimeException.
    return true;
  case Exceptions::ServiceException:
    type = 0x40;
    return true;
  case Exceptions::SystemException:
    type = 0x25;
    return true;
  case Exceptions::TLVException:
    type = 0x70;
    return true;
  case Exceptions::TransactionException:
    type = 0x26;
    return true;
  case Exceptions::UtilException:
    type = 0x80;
    return true;
  case Exceptions::ClassCastException:
    type = 0x04;
    return true;
  case Exceptions::IndexOutOfBoundsException:
    type = 0x06;
    return true;
  case Exceptions::ArrayIndexOutOfBoundsException:
    type = 0x02;
    return true;
  case Exceptions::NegativeArraySizeException:
    type = 0x07;
    return true;
  case Exceptions::NullPointerException:
    type = 0x08;
    return true;
  case Exceptions::SecurityException:
    type = 0x0a;
    return true;
  case Exceptions::FullMemoryException:
    type = 0x00; // java.lang.Throwable is the closest defined API type.
    return true;
  }
  return false;
}

struct RemoteJavaExceptionInfo {
  uint8_t type = 0;
  uint16_t reason = 0;
  bool is_subclass = false;
};

bool getRemoteJavaExceptionInfo(Context &context,
                                const jref_t exception_reference,
                                RemoteJavaExceptionInfo &result) {
  if (exception_reference.isNullPointer() || exception_reference.isArray()) {
    return false;
  }
  const auto instance = context.getHeap().getInstance(exception_reference);
  if (instance == nullptr) {
    return false;
  }

  static constexpr uint8_t java_lang_aid[] = {
      0xA0, 0x00, 0x00, 0x00, 0x62, 0x00, 0x01};
  static constexpr uint8_t javacard_framework_aid[] = {
      0xA0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x01};
  static constexpr uint8_t javacard_security_aid[] = {
      0xA0, 0x00, 0x00, 0x00, 0x62, 0x01, 0x02};
  struct JavaExceptionClass {
    uint8_t token;
    uint8_t type;
  };
  struct FrameworkExceptionClass {
    uint8_t embedded_token;
    uint8_t type;
  };
  static constexpr JavaExceptionClass java_exception_classes[] = {
      {0, 0x00},  // Throwable
      {1, 0x05},  // Exception
      {3, 0x09},  // RuntimeException
      {4, 0x06},  // IndexOutOfBoundsException
      {5, 0x02},  // ArrayIndexOutOfBoundsException
      {6, 0x07},  // NegativeArraySizeException
      {7, 0x08},  // NullPointerException
      {8, 0x04},  // ClassCastException
      {9, 0x01},  // ArithmeticException
      {10, 0x0a}, // SecurityException
      {11, 0x03}, // ArrayStoreException
  };
  static constexpr FrameworkExceptionClass framework_exception_classes[] = {
      {8, 0x22},  // CardRuntimeException
      {10, 0x20}, // APDUException
      {18, 0x21}, // CardException
      {19, 0x24}, // PINException
      {21, 0x23}, // ISOException
      {22, 0x25}, // SystemException
      {23, 0x26}, // TransactionException
      {24, 0x27}, // UserException
  };

  Package package(instance->getPackageID());
  const auto class_component = package.getCap().getClass();
  if (class_component == nullptr) {
    return false;
  }
  const auto class_bytes = class_component->claz();
  uint16_t class_index = instance->getClassIndex();
  if (class_index >= class_bytes.size()) {
    return false;
  }
  auto *class_info = reinterpret_cast<const jc_cap_class_info *>(
      class_bytes.data() + class_index);

  for (uint8_t depth = 0; depth < 64 && class_info != nullptr; ++depth) {
    const auto *header = package.getCap().getHeader();
    if (header == nullptr) {
      return false;
    }
    // Java Card API exceptions are regular Java objects when an applet calls
    // their throwIt() method. Recognize them before walking to java.lang
    // superclasses and carry their reason field in the RMI response. These are
    // embedded framework export tokens; their JC305 token mappings differ.
    if (header->package.AID_length == sizeof(javacard_framework_aid) &&
        std::memcmp(header->package.AID, javacard_framework_aid,
                    sizeof(javacard_framework_aid)) == 0) {
      Export_Handler exports(package);
      ConstantPool_Handler resolver(package);
      for (const auto &candidate : framework_exception_classes) {
        const uint16_t candidate_index = HTONS(
            exports.getExportedClassOffset(candidate.embedded_token));
        const auto *candidate_class =
            resolver.getClassFromClassIndex(candidate_index);
        if (candidate_class == class_info) {
          result.type = candidate.type;
          result.reason = static_cast<uint16_t>(instance->getField_Short(0));
          result.is_subclass =
              instance->getPackageID() != package.getPackageID() ||
              instance->getClassIndex() != class_index;
          return true;
        }
      }
    }
    // CryptoException belongs to javacard.security rather than the framework
    // package. Resolve it from the export table because optional providers
    // change byte offsets in the security Class component.
    if (header->package.AID_length == sizeof(javacard_security_aid) &&
        std::memcmp(header->package.AID, javacard_security_aid,
                    sizeof(javacard_security_aid)) == 0) {
      constexpr uint8_t jc305_crypto_exception_class_token = 12;
      const uint8_t crypto_exception_export_token =
          jc305_javacard_security_class_tokens[
              jc305_crypto_exception_class_token];
      Export_Handler exports(package);
      ConstantPool_Handler resolver(package);
      const uint16_t crypto_exception_index = HTONS(
          exports.getExportedClassOffset(crypto_exception_export_token));
      const auto *crypto_exception_class =
          resolver.getClassFromClassIndex(crypto_exception_index);
      if (crypto_exception_class == class_info) {
        result.type = 0x30; // CryptoException
        result.reason = static_cast<uint16_t>(instance->getField_Short(0));
        result.is_subclass =
            instance->getPackageID() != package.getPackageID() ||
            instance->getClassIndex() != class_index;
        return true;
      }
    }
    if (header->package.AID_length == sizeof(java_lang_aid) &&
        std::memcmp(header->package.AID, java_lang_aid,
                    sizeof(java_lang_aid)) == 0) {
      ConstantPool_Handler resolver(package);
      Export_Handler exports(package);
      for (const auto &candidate : java_exception_classes) {
        const uint16_t candidate_index =
            HTONS(exports.getExportedClassOffset(candidate.token));
        const auto *candidate_class =
            resolver.getClassFromClassIndex(candidate_index);
        if (candidate_class == class_info) {
          result.type = candidate.type;
          result.reason = 0;
          result.is_subclass =
              instance->getPackageID() != package.getPackageID() ||
              instance->getClassIndex() != class_index;
          return true;
        }
      }
    }

    if (class_info->isObjectClass()) {
      break;
    }
    const auto superclass = ConstantPool_Handler(package)
                                .classref2class(class_info->super_class_ref);
    package = superclass.first;
    class_info = superclass.second;
    if (class_info == nullptr) {
      return false;
    }
    const auto superclass_component = package.getCap().getClass();
    if (superclass_component == nullptr) {
      return false;
    }
    const auto superclass_bytes = superclass_component->claz();
    const auto *class_pointer = reinterpret_cast<const uint8_t *>(class_info);
    if (class_pointer < superclass_bytes.data() ||
        class_pointer >= superclass_bytes.data() + superclass_bytes.size()) {
      return false;
    }
    class_index = static_cast<uint16_t>(class_pointer - superclass_bytes.data());
  }
  return false;
}

ClearEvent getTransientClearEvent(const jbyte_t event) {
  Context &context = Context::getActiveContext();
  switch (event) {
  case static_cast<jbyte_t>(ClearEvent::CLEAR_ON_RESET):
    return ClearEvent::CLEAR_ON_RESET;
  case static_cast<jbyte_t>(ClearEvent::CLEAR_ON_DESELECT):
    if (!context.canAllocateDeselectTransientArray()) {
      context.setPendingSystemExceptionReason(3); // ILLEGAL_TRANSIENT
      throw Exceptions::SystemException;
    }
    return ClearEvent::CLEAR_ON_DESELECT;
  default:
    context.setPendingSystemExceptionReason(1);
    throw Exceptions::SystemException;
  }
}

std::shared_ptr<JC_Array> makeTransientArray(const jshort_t length,
                                             const jbyte_t event,
                                             const jc_array_type type) {
#if !defined(PC_VERSION) && defined(CHOUPI_ENABLE_TELEMETRY)
  std::printf("CHOUPI:JC_TRANSIENT_ALLOC begin length=%d event=%u type=%u\r\n",
              static_cast<int>(length), static_cast<unsigned>(event),
              static_cast<unsigned>(type));
  std::fflush(stdout);
#endif
  if (length < 0) {
    throw Exceptions::NegativeArraySizeException;
  }

  Heap &heap = Context::getActiveContext().getHeap();
  std::shared_ptr<JC_Array> array;
  try {
    RecoverableAllocationScope scope; // RTK-04: failure is NO_TRANSIENT_SPACE
    array = std::make_shared<JC_Array>(
        heap, static_cast<uint16_t>(length), type, true,
        getTransientClearEvent(event));
  } catch (const Exceptions exception) {
    if (exception != Exceptions::FullMemoryException) throw;
    Context::getActiveContext().setPendingSystemExceptionReason(
        2); // SystemException.NO_TRANSIENT_SPACE
    throw Exceptions::SystemException;
  } catch (const std::bad_alloc &) {
    Context::getActiveContext().setPendingSystemExceptionReason(2);
    throw Exceptions::SystemException;
  }
#if !defined(PC_VERSION) && defined(CHOUPI_ENABLE_TELEMETRY)
  std::printf("CHOUPI:JC_TRANSIENT_ALLOC ok length=%d event=%u type=%u\r\n",
              static_cast<int>(length), static_cast<unsigned>(event),
              static_cast<unsigned>(type));
  std::fflush(stdout);
#endif
  return array;
}

// RTK-04: an input-sized scratch buffer must not reach the firmware's
// panic-on-out-of-memory allocator. Failure becomes SystemException.NO_RESOURCE
// before any destination state changes.
std::vector<uint8_t> allocateScratch(const size_t length,
                                     const uint8_t value = 0) {
  try {
    RecoverableAllocationScope scope;
#if defined(PC_VERSION) && defined(CHOUPI_ENABLE_TEST_HOOKS)
    // CHOUPI_TEST_FAIL_SCRATCH_ALLOC_ONCE=1 fails the next scratch allocation.
    static bool failed = false;
    const char *hook = std::getenv("CHOUPI_TEST_FAIL_SCRATCH_ALLOC_ONCE");
    if (!failed && hook != nullptr && hook[0] == '1') {
      failed = true;
      throw std::bad_alloc();
    }
#endif
    return std::vector<uint8_t>(length, value);
  } catch (const std::bad_alloc &) {
    Context::getActiveContext().setPendingSystemExceptionReason(
        5); // SystemException.NO_RESOURCE
    throw Exceptions::SystemException;
  }
}

void checkArrayRange(const JC_Array &array, const jshort_t offset,
                     const jshort_t length) {
  if (offset < 0 || length < 0 ||
      static_cast<uint32_t>(offset) + static_cast<uint32_t>(length) >
          array.size()) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
}

uint32_t readArrayElement(JC_Array &array, const uint16_t index) {
  switch (array.getType()) {
  case JAVA_ARRAY_T_BOOLEAN:
  case JAVA_ARRAY_T_BYTE:
    return static_cast<uint8_t>(array.getByteEntry(index));
  case JAVA_ARRAY_T_SHORT:
    return static_cast<uint16_t>(array.getShortEntry(index));
#ifdef JCVM_INT_SUPPORTED
  case JAVA_ARRAY_T_INT:
    return static_cast<uint32_t>(array.getIntEntry(index));
#endif
  case JAVA_ARRAY_T_REFERENCE:
    throw Exceptions::NotYetImplemented;
  }

  throw Exceptions::SecurityException;
}

bool isArrayLogicPrimitive(const jc_array_type type) {
  switch (type) {
  case JAVA_ARRAY_T_BYTE:
  case JAVA_ARRAY_T_SHORT:
#ifdef JCVM_INT_SUPPORTED
  case JAVA_ARRAY_T_INT:
#endif
    return true;
  case JAVA_ARRAY_T_BOOLEAN:
  case JAVA_ARRAY_T_REFERENCE:
    return false;
  }
  return false;
}

enum class UtilExceptionReason : uint16_t { IllegalValue = 1, TypeMismatched = 2 };

[[noreturn]] void throwUtilException(const UtilExceptionReason reason) {
  Context::getActiveContext().setPendingUtilExceptionReason(
      static_cast<uint16_t>(reason));
  throw Exceptions::UtilException;
}

std::shared_ptr<JC_Array> getArrayLogicOperand(Heap &heap, const jref_t ref) {
  if (!ref.isNullPointer() && !ref.isArray()) {
    throwUtilException(UtilExceptionReason::IllegalValue);
  }
  auto array = heap.getArray(ref);
  // FW-25: ArrayLogic arrays are typed Object, so the dispatcher's array
  // check does not see them; check CLEAR_ON_DESELECT access here.
  checkDeselectTransientAccess(Context::getActiveContext(), *array);
  return array;
}

int32_t readSignedArrayElement(JC_Array &array, const uint16_t index) {
  switch (array.getType()) {
  case JAVA_ARRAY_T_BYTE:
    return array.getByteEntry(index);
  case JAVA_ARRAY_T_SHORT:
    return array.getShortEntry(index);
#ifdef JCVM_INT_SUPPORTED
  case JAVA_ARRAY_T_INT:
    return array.getIntEntry(index);
#endif
  case JAVA_ARRAY_T_BOOLEAN:
  case JAVA_ARRAY_T_REFERENCE:
    break;
  }
  throwUtilException(UtilExceptionReason::IllegalValue);
}

jshort_t copyArrayRange(const jref_t sourceRef, const jshort_t sourceOffset,
                        const jshort_t length, const jref_t destinationRef,
                        const jshort_t destinationOffset, const bool atomic) {
  Heap &heap = Context::getActiveContext().getHeap();
  auto source = getArrayLogicOperand(heap, sourceRef);
  auto destination = getArrayLogicOperand(heap, destinationRef);
  checkArrayRange(*source, sourceOffset, length);
  if (destinationOffset < 0) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  if (!isArrayLogicPrimitive(source->getType()) ||
      !isArrayLogicPrimitive(destination->getType())) {
    throwUtilException(UtilExceptionReason::IllegalValue);
  }

  // The primitive range API encodes elements in big-endian order.
  const uint32_t byte_length =
      static_cast<uint32_t>(length) * source->getEntrySize();
  const uint16_t destination_width = destination->getEntrySize();
  if (byte_length % destination_width != 0) {
    throwUtilException(UtilExceptionReason::IllegalValue);
  }
  const uint32_t destination_length = byte_length / destination_width;
  const uint32_t destination_end =
      static_cast<uint32_t>(destinationOffset) + destination_length;
  if (destination_end > destination->size() || destination_end > INT16_MAX) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }

  auto elements = allocateScratch(byte_length);
  // Util.arrayCopy often moves key or PIN bytes (CRY-12).
  SensitiveBufferGuard<decltype(elements)> elementsWipe(elements);
  source->copyPrimitiveEntriesTo(static_cast<uint16_t>(sourceOffset),
                                 static_cast<uint16_t>(length),
                                 elements.data());
  destination->copyPrimitiveEntriesFrom(
      static_cast<uint16_t>(destinationOffset),
      static_cast<uint16_t>(destination_length), elements.data(), atomic);

  return static_cast<jshort_t>(destination_end);
}

jshort_t fillArrayRange(const jref_t destinationRef,
                        const jshort_t destinationOffset,
                        const jshort_t length, const jref_t patternRef,
                        const jshort_t patternOffset, const bool atomic) {
  Heap &heap = Context::getActiveContext().getHeap();
  auto destination = getArrayLogicOperand(heap, destinationRef);
  auto pattern = getArrayLogicOperand(heap, patternRef);
  checkArrayRange(*destination, destinationOffset, length);
  if (patternOffset < 0 ||
      static_cast<uint32_t>(patternOffset) >= pattern->size()) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  if (!isArrayLogicPrimitive(destination->getType()) ||
      !isArrayLogicPrimitive(pattern->getType())) {
    throwUtilException(UtilExceptionReason::IllegalValue);
  }
  if (destination->getType() != pattern->getType()) {
    throwUtilException(UtilExceptionReason::TypeMismatched);
  }

  const uint16_t width = destination->getEntrySize();
  auto pattern_value = allocateScratch(width);
  pattern->copyPrimitiveEntriesTo(static_cast<uint16_t>(patternOffset), 1,
                                  pattern_value.data());
  auto repeated = allocateScratch(static_cast<size_t>(length) * width);
  for (jshort_t index = 0; index < length; ++index) {
    std::copy(pattern_value.begin(), pattern_value.end(),
              repeated.begin() + static_cast<size_t>(index) * width);
  }
  destination->copyPrimitiveEntriesFrom(
      static_cast<uint16_t>(destinationOffset),
      static_cast<uint16_t>(length), repeated.data(), atomic);
  return static_cast<jshort_t>(destinationOffset + length);
}
} // namespace

jshort_t runtime_RuntimeBridge_copyPrimitiveArrayRangeAtomic(
    const jref_t source, const jshort_t sourceOffset, const jshort_t length,
    const jref_t destination, const jshort_t destinationOffset) {
  return copyArrayRange(source, sourceOffset, length, destination,
                        destinationOffset, true);
};

jshort_t runtime_RuntimeBridge_copyPrimitiveArrayRangeNonAtomic(
    const jref_t source, const jshort_t sourceOffset, const jshort_t length,
    const jref_t destination, const jshort_t destinationOffset) {
  return copyArrayRange(source, sourceOffset, length, destination,
                        destinationOffset, false);
}

jshort_t runtime_RuntimeBridge_arrayFillGeneric(
    const jref_t destination, const jshort_t destinationOffset,
    const jshort_t length, const jref_t pattern,
    const jshort_t patternOffset) {
  return fillArrayRange(destination, destinationOffset, length, pattern,
                        patternOffset, true);
}

jshort_t runtime_RuntimeBridge_arrayFillGenericNonAtomic(
    const jref_t destination, const jshort_t destinationOffset,
    const jshort_t length, const jref_t pattern,
    const jshort_t patternOffset) {
  return fillArrayRange(destination, destinationOffset, length, pattern,
                        patternOffset, false);
}

jbyte_t runtime_RuntimeBridge_arrayCompareGeneric(
    const jref_t firstRef, const jshort_t firstOffset,
    const jref_t secondRef, const jshort_t secondOffset,
    const jshort_t length) {
  Heap &heap = Context::getActiveContext().getHeap();
  auto first = getArrayLogicOperand(heap, firstRef);
  auto second = getArrayLogicOperand(heap, secondRef);
  checkArrayRange(*first, firstOffset, length);
  checkArrayRange(*second, secondOffset, length);
  if (!isArrayLogicPrimitive(first->getType()) ||
      !isArrayLogicPrimitive(second->getType())) {
    throwUtilException(UtilExceptionReason::IllegalValue);
  }
  if (first->getType() != second->getType()) {
    throwUtilException(UtilExceptionReason::TypeMismatched);
  }

  for (jshort_t index = 0; index < length; ++index) {
    const int32_t firstValue = readSignedArrayElement(
        *first, static_cast<uint16_t>(firstOffset + index));
    const int32_t secondValue = readSignedArrayElement(
        *second, static_cast<uint16_t>(secondOffset + index));
    if (firstValue < secondValue) {
      return -1;
    }
    if (firstValue > secondValue) {
      return 1;
    }
  }
  return 0;
}

jshort_t runtime_RuntimeBridge_arrayFindGeneric(
    const jref_t array_ref, const jshort_t offset,
    std::shared_ptr<JC_Array> value_array, const jshort_t value_offset) {
  if (array_ref.isNullPointer() || value_array == nullptr) {
    throw Exceptions::NullPointerException;
  }

  Heap &heap = Context::getActiveContext().getHeap();
  auto array = getArrayLogicOperand(heap, array_ref);
  if (offset < 0 || static_cast<uint32_t>(offset) > array->size() ||
      value_offset < 0) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  if (value_array->getType() != JAVA_ARRAY_T_BYTE) {
    throwUtilException(UtilExceptionReason::IllegalValue);
  }
  if (!isArrayLogicPrimitive(array->getType())) {
    throwUtilException(UtilExceptionReason::IllegalValue);
  }

  const uint16_t element_bytes = array->getEntrySize();
  if (static_cast<uint32_t>(value_offset) + element_bytes >
      value_array->size()) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  uint32_t value = 0;
  for (uint16_t byte_index = 0; byte_index < element_bytes; ++byte_index) {
    value = (value << 8) | static_cast<uint8_t>(value_array->getByteEntry(
                                static_cast<uint16_t>(value_offset + byte_index)));
  }
  for (uint16_t index = static_cast<uint16_t>(offset);
       index < array->size(); ++index) {
    if (readArrayElement(*array, index) == value) {
      return static_cast<jshort_t>(index);
    }
  }
  return -1;
}

// javacardx.framework.util.ArrayLogic: the public API forwards to the same
// bridge natives the Java wrappers called, so atomicity and exceptions match.
jshort_t javacardx_framework_util_ArrayLogic_arrayFillGeneric(
    const jref_t destination, const jshort_t destinationOffset,
    const jshort_t length, const jref_t pattern, const jshort_t patternOffset) {
  return runtime_RuntimeBridge_arrayFillGeneric(
      destination, destinationOffset, length, pattern, patternOffset);
}
jshort_t javacardx_framework_util_ArrayLogic_arrayFillGenericNonAtomic(
    const jref_t destination, const jshort_t destinationOffset,
    const jshort_t length, const jref_t pattern, const jshort_t patternOffset) {
  return runtime_RuntimeBridge_arrayFillGenericNonAtomic(
      destination, destinationOffset, length, pattern, patternOffset);
}
jbyte_t javacardx_framework_util_ArrayLogic_arrayCompareGeneric(
    const jref_t firstRef, const jshort_t firstOffset, const jref_t secondRef,
    const jshort_t secondOffset, const jshort_t length) {
  return runtime_RuntimeBridge_arrayCompareGeneric(
      firstRef, firstOffset, secondRef, secondOffset, length);
}
jshort_t javacardx_framework_util_ArrayLogic_arrayFindGeneric(
    const jref_t array_ref, const jshort_t offset,
    std::shared_ptr<JC_Array> value_array, const jshort_t value_offset) {
  return runtime_RuntimeBridge_arrayFindGeneric(array_ref, offset,
                                                std::move(value_array),
                                                value_offset);
}

void java_lang_Object_init(Stack::ReferenceValue) {}

jbool_t java_lang_Object_equals(Stack::ReferenceValue receiver,
                                Stack::ReferenceValue other) {
  const auto package = Context::getActiveContext().getCurrentPackageID();
  return Stack::referencesEqual(receiver, other, package) ? TRUE : FALSE;
}

// These standard exception constructors only chained to an empty superclass constructor.
void java_lang_Throwable_init(jref_t) {}
void java_lang_Exception_init(jref_t) {}
void java_lang_RuntimeException_init(jref_t) {}
void java_lang_SecurityException_init(jref_t) {}
void javacard_security_KeyBuilder_init(jref_t) {}
void javacard_security_NamedParameterSpec_init(jref_t) {}
void javacard_security_RandomDataProvider_init(jref_t) {}
void javacardx_crypto_kem_KEM_init(jref_t) {}
void javacardx_crypto_kem_KEMImpl_init(jref_t) {}
void javacardx_security_pqc_PQCKeyFactory_init(jref_t) {}
void javacardx_security_pqc_PQCKeyImpl_init(jref_t) {}
void javacard_security_NativeKey_init(jref_t) {}
void javacardx_crypto_kem_KEMImplDecapsulator_init(jref_t) {}
void javacardx_crypto_kem_KEMImplDual_init(jref_t) {}
void javacardx_crypto_kem_KEMImplEncapsulator_init(jref_t) {}
void javacardx_security_pqc_PQCKeyImplDSAPrivateKey_init(jref_t) {}
void javacardx_security_pqc_PQCKeyImplDSAPublicKey_init(jref_t) {}
void javacardx_security_pqc_PQCKeyImplKEMPrivateKey_init(jref_t) {}
void javacardx_security_pqc_PQCKeyImplKEMPublicKey_init(jref_t) {}
void java_lang_IndexOutOfBoundsException_init(jref_t) {}
void java_lang_ArrayIndexOutOfBoundsException_init(jref_t) {}
void java_lang_NegativeArraySizeException_init(jref_t) {}
void java_lang_NullPointerException_init(jref_t) {}
void java_lang_ClassCastException_init(jref_t) {}
void java_lang_ArithmeticException_init(jref_t) {}
void java_lang_ArrayStoreException_init(jref_t) {}
void java_io_IOException_init(jref_t) {}
void java_rmi_RemoteException_init(jref_t) {}

// The ROM constructors only called Object.<init>(), which has no state.
void javacard_framework_APDU_init(jref_t) {}
void javacard_framework_Applet_init(jref_t) {}
void javacard_framework_JCSystem_init(jref_t) {}
void javacard_framework_Util_init(jref_t) {}
void javacard_framework_OwnerPINBuilder_init(jref_t) {}
void javacard_framework_OwnerPINBuilderProvider_init(jref_t) {}
void javacard_framework_SensitiveArrays_init(jref_t) {}
void javacardx_apdu_util_APDUUtil_init(jref_t) {}
void javacard_security_Checksum_init(jref_t) {}

void javacard_security_KeyAgreement_init(jref_t) {}

void javacard_security_MessageDigest_init(jref_t) {}
void javacard_security_InitializedMessageDigest_init(jref_t) {}

void javacard_security_RandomData_init(jref_t) {}

void javacard_security_Signature_init(jref_t) {}

void javacardx_crypto_Cipher_init(jref_t) {}

void javacardx_crypto_AEADCipher_init(jref_t) {}

void javacardx_framework_math_BCDUtil_init(jref_t) {}
void javacardx_framework_math_ParityBit_init(jref_t) {}
void javacardx_external_Memory_init(jref_t) {}
void javacardx_framework_string_StringUtil_init(jref_t) {}
void javacardx_framework_util_ArrayLogic_init(jref_t) {}
void javacardx_framework_tlv_BERTag_init(jref_t) {}
void javacardx_framework_tlv_BERTLV_init(jref_t) {}
void javacardx_framework_tlv_ConstructedBERTag_init(jref_t) {}
void javacardx_framework_tlv_PrimitiveBERTag_init(jref_t) {}
void javacardx_framework_tlv_ConstructedBERTLV_init(jref_t, jshort_t) {}
void javacardx_framework_tlv_PrimitiveBERTLV_init(jref_t, jshort_t) {}

namespace {
constexpr jshort_t kBigNumberMaxBytes = 8;
}

jshort_t javacardx_framework_math_BCDUtil_getMaxBytesSupported() {
  return kBigNumberMaxBytes;
}

jshort_t javacardx_framework_math_BigNumber_getMaxBytesSupported() {
  return kBigNumberMaxBytes;
}

jbool_t javacard_framework_Applet_select(jref_t) { return TRUE; }

void javacard_framework_Applet_deselect(jref_t) {}

void runtime_RuntimeBridge_init(jref_t) {}

jbool_t runtime_RuntimeBridge_selectingApplet(
    const jref_t) {
  return choupi_vm_is_selecting_applet() != 0 ? TRUE : FALSE;
}

jbool_t runtime_RuntimeBridge_isAppletReselecting() {
  return choupi_vm_is_reselecting_applet() != 0 ? TRUE : FALSE;
}

jbool_t runtime_RuntimeBridge_isAppletSelecting() {
  return choupi_vm_is_selecting_applet() != 0 ? TRUE : FALSE;
}

jbool_t javacard_framework_Applet_selectingApplet(jref_t) {
  return runtime_RuntimeBridge_isAppletSelecting();
}

jbool_t javacard_framework_Applet_reSelectingApplet() {
  return runtime_RuntimeBridge_isAppletReselecting();
}

void javacard_framework_service_BasicService_init(jref_t) {}

jbool_t javacard_framework_service_BasicService_processDataIn(jref_t, jref_t) {
  return FALSE;
}

jbool_t javacard_framework_service_BasicService_processCommand(jref_t, jref_t) {
  return FALSE;
}

jbool_t javacard_framework_service_BasicService_processDataOut(jref_t, jref_t) {
  return FALSE;
}

jbool_t javacard_framework_service_BasicService_selectingApplet(jref_t) {
  return runtime_RuntimeBridge_isAppletSelecting();
}

namespace {
void requireAppletRegistrationAllowed(Context &context,
                                     const jref_t applet_reference) {
  if (applet_reference.isNullPointer() || applet_reference.isArray()) {
    throw Exceptions::NullPointerException;
  }
  if (!context.isAppletInstallationActive() || context.wasAppletRegistered()) {
    context.setPendingSystemExceptionReason(4); // SystemException.ILLEGAL_AID
    throw Exceptions::SystemException;
  }
}
} // namespace

void runtime_RuntimeBridge_registerAppletUsingInstallAID(
    const jref_t applet_reference) {
  Context &context = Context::getActiveContext();
  requireAppletRegistrationAllowed(context, applet_reference);
  context.markAppletRegistered(applet_reference);
}

void runtime_RuntimeBridge_registerApplet(
    const jref_t applet_reference, std::shared_ptr<JC_Array> requested_aid,
    const jshort_t offset, const jbyte_t length) {
  Context &context = Context::getActiveContext();
  requireAppletRegistrationAllowed(context, applet_reference);
  if (!requested_aid) {
    throw Exceptions::NullPointerException;
  }
  if (requested_aid->getType() != JAVA_ARRAY_T_BYTE) {
    throw Exceptions::ArrayStoreException;
  }
  const uint8_t aid_length = static_cast<uint8_t>(length);
  if (aid_length < 5 || aid_length > 16) {
    context.setPendingSystemExceptionReason(1); // SystemException.ILLEGAL_VALUE
    throw Exceptions::SystemException;
  }
  if (offset < 0 || static_cast<uint32_t>(offset) + aid_length >
                        requested_aid->size()) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  uint8_t installed_aid[16]{};
  uint8_t installed_aid_length = 0;
  if (!context.copyAppletAID(installed_aid, installed_aid_length) ||
      installed_aid_length != aid_length) {
    context.setPendingSystemExceptionReason(4); // SystemException.ILLEGAL_AID
    throw Exceptions::SystemException;
  }
  for (uint8_t index = 0; index < aid_length; ++index) {
    if (static_cast<uint8_t>(requested_aid->getByteEntry(
            static_cast<uint16_t>(offset + index))) != installed_aid[index]) {
      context.setPendingSystemExceptionReason(4); // SystemException.ILLEGAL_AID
      throw Exceptions::SystemException;
    }
  }
  context.markAppletRegistered(applet_reference);
}

jshort_t runtime_RuntimeBridge_exportRemoteObject(
    const jref_t object_reference) {
  Context &context = Context::getActiveContext();
  if (object_reference.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }
  if (object_reference.isArray() ||
      !context.getHeap().getInstance(object_reference)) {
    throw Exceptions::SecurityException;
  }
  const uint16_t object_id = context.exportRemoteObject(object_reference);
  if (object_id == 0xffff) {
    context.setPendingSystemExceptionReason(5); // SystemException.NO_RESOURCE
    throw Exceptions::SystemException;
  }
  return static_cast<jshort_t>(object_id);
}

void runtime_RuntimeBridge_unexportRemoteObject(
    const jref_t object_reference) {
  Context &context = Context::getActiveContext();
  if (object_reference.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }
  if (object_reference.isArray() ||
      !context.getHeap().getInstance(object_reference)) {
    throw Exceptions::SecurityException;
  }
  context.unexportRemoteObject(object_reference);
}

jbool_t
runtime_RuntimeBridge_retainRemoteObjectForSession(
    const jref_t object_reference) {
  Context &context = Context::getActiveContext();
  if (object_reference.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }
  if (object_reference.isArray() ||
      !context.getHeap().getInstance(object_reference)) {
    throw Exceptions::SecurityException;
  }
  return context.retainRemoteObjectForSession(object_reference) ? TRUE : FALSE;
}

jshort_t runtime_RuntimeBridge_getRemoteObjectId(
    const jref_t object_reference) {
  Context &context = Context::getActiveContext();
  if (object_reference.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }
  if (object_reference.isArray() ||
      !context.getHeap().getInstance(object_reference)) {
    throw Exceptions::SecurityException;
  }
  return static_cast<jshort_t>(context.remoteObjectId(object_reference));
}

static uint16_t encodeRemoteReferenceDescriptor(
    Context &context, const jref_t object_reference,
    const bool with_interfaces, uint8_t *output,
    const uint16_t output_capacity) {
  if (object_reference.isNullPointer() || object_reference.isArray() ||
      output == nullptr) {
    return 0;
  }
  const uint16_t object_id = context.remoteObjectId(object_reference);
  if (object_id == 0xffff) {
    return 0;
  }

  const auto instance = context.getHeap().getInstance(object_reference);
  if (instance == nullptr) {
    return 0;
  }
  Package metadata_package(instance->getPackageID());
  const auto class_component = metadata_package.getCap().getClass();
  if (class_component == nullptr) {
    return 0;
  }
  const auto class_bytes = class_component->claz();
  const uint16_t class_index = instance->getClassIndex();
  if (class_index >= class_bytes.size()) {
    return 0;
  }

  auto *class_info = reinterpret_cast<const jc_cap_class_info *>(
      class_bytes.data() + class_index);
  const jc_cap_remote_interface_info *remote_info = nullptr;
  for (uint8_t depth = 0; depth < 64 && class_info != nullptr; ++depth) {
    if ((class_info->flags & JC_CAP_CLASS_ACC_REMOTE) != 0) {
      remote_info = class_info->remoteInterfaceInfo();
      break;
    }
    if (class_info->isObjectClass()) {
      break;
    }
    const auto superclass =
        ConstantPool_Handler(metadata_package)
            .classref2class(class_info->super_class_ref);
    metadata_package = superclass.first;
    class_info = superclass.second;
  }
  if (class_info == nullptr || remote_info == nullptr) {
    return 0;
  }

  const auto *header = metadata_package.getCap().getHeader();
  if (header == nullptr || header->major_version != 2 ||
      header->minor_version < 2 || header->packageName() == nullptr ||
      header->packageNameLength() == 0) {
    return 0;
  }

  std::array<uint8_t, 255> descriptor{};
  uint16_t descriptor_length = 0;
  if (with_interfaces) {
    const uint8_t count = remote_info->remoteInterfacesCount();
    if (count == 0 || count >= 16) {
      return 0;
    }
    std::array<jc_cap_remote_interface_name, 15> names{};
    ConstantPool_Handler resolver(metadata_package);
    for (uint8_t index = 0; index < count; ++index) {
      const auto resolved =
          resolver.classref2interface(remote_info->remoteInterfaces()[index]);
      const auto *interface_info = resolved.second;
      const auto *interface_header = resolved.first.getCap().getHeader();
      if (interface_info == nullptr || interface_header == nullptr ||
          interface_header->packageName() == nullptr ||
          interface_header->packageNameLength() == 0 ||
          interface_info->interfaceName() == nullptr ||
          interface_info->interfaceNameLength() == 0) {
        return 0;
      }
      names[index] = {interface_header->packageName(),
                      interface_header->packageNameLength(),
                      interface_info->interfaceName(),
                      interface_info->interfaceNameLength()};
    }
    descriptor_length = encodeRemoteReferenceWithInterfaces(
        object_id, remote_info->hashModifier(),
        remote_info->hashModifierLength(), names.data(), count,
        descriptor.data(), static_cast<uint16_t>(descriptor.size()));
  } else {
    descriptor_length = encodeRemoteReferenceWithClass(
        object_id, header->packageName(), header->packageNameLength(),
        *remote_info, descriptor.data(),
        static_cast<uint16_t>(descriptor.size()));
  }
  if (descriptor_length == 0 || descriptor_length > output_capacity) {
    return 0;
  }
  std::memcpy(output, descriptor.data(), descriptor_length);
  return descriptor_length;
}

jshort_t runtime_RuntimeBridge_encodeRemoteReference(
    const jref_t object_reference, const jbool_t with_interfaces,
    std::shared_ptr<JC_Array> output) {
  Context &context = Context::getActiveContext();
  if (object_reference.isNullPointer() || output == nullptr) {
    throw Exceptions::NullPointerException;
  }
  if (object_reference.isArray() ||
      output->getType() != JAVA_ARRAY_T_BYTE) {
    throw Exceptions::SecurityException;
  }

  uint8_t descriptor[255]{};
  const uint16_t descriptor_length = encodeRemoteReferenceDescriptor(
      context, object_reference, with_interfaces != 0, descriptor,
      static_cast<uint16_t>(sizeof(descriptor)));
  if (descriptor_length == 0 || descriptor_length > output->size()) {
    return 0;
  }
  for (uint16_t index = 0; index < descriptor_length; ++index) {
    output->setByteEntry(index, static_cast<jbyte_t>(descriptor[index]));
  }
  return static_cast<jshort_t>(descriptor_length);
}

jshort_t runtime_RuntimeBridge_processRemoteInvoke(
    std::shared_ptr<JC_Array> apdu_buffer,
    const jshort_t incoming_length, const jbool_t with_interfaces) {
  if (apdu_buffer == nullptr) {
    throw Exceptions::NullPointerException;
  }
  if (apdu_buffer->getType() != JAVA_ARRAY_T_BYTE) {
    throw Exceptions::ArrayStoreException;
  }

  const auto write_error = [&apdu_buffer](const uint16_t detail) {
    apdu_buffer->setByteEntry(5, static_cast<jbyte_t>(0x99));
    apdu_buffer->setByteEntry(6, static_cast<jbyte_t>(detail >> 8));
    apdu_buffer->setByteEntry(7, static_cast<jbyte_t>(detail));
    return static_cast<jshort_t>(3);
  };
  if (incoming_length < 4 ||
      static_cast<uint32_t>(incoming_length) + 9 > apdu_buffer->size()) {
    return write_error(0x0003);
  }

  const auto read_u8 = [&apdu_buffer](const uint16_t index) {
    return static_cast<uint8_t>(apdu_buffer->getByteEntry(index));
  };
  const uint16_t object_id = static_cast<uint16_t>(
      (static_cast<uint16_t>(read_u8(5)) << 8) | read_u8(6));
  const uint16_t method_hash = static_cast<uint16_t>(
      (static_cast<uint16_t>(read_u8(7)) << 8) | read_u8(8));

  Context &context = Context::getActiveContext();
  jref_t object_reference;
  if (!context.remoteObject(object_id, object_reference)) {
    return write_error(0x0001);
  }
  const auto instance = context.getHeap().getInstance(object_reference);
  if (instance == nullptr) {
    return write_error(0x0001);
  }

  Package metadata_package(instance->getPackageID());
  const jc_cap_remote_interface_info *remote_info = nullptr;
  const jc_cap_class_info *remote_class_info = nullptr;
  uint16_t remote_class_index = 0xffff;
  for (uint8_t depth = 0; depth < 64; ++depth) {
    const auto cap = metadata_package.getCap();
    const auto *class_component = cap.getClass();
    if (class_component == nullptr) {
      return write_error(0x0002);
    }
    const auto class_bytes = class_component->claz();
    const uint16_t class_index =
        metadata_package.getPackageID() == instance->getPackageID()
            ? instance->getClassIndex()
            : remote_class_index;
    if (class_index >= class_bytes.size()) {
      return write_error(0x0002);
    }
    const auto *class_info = reinterpret_cast<const jc_cap_class_info *>(
        class_bytes.data() + class_index);
    if ((class_info->flags & JC_CAP_CLASS_ACC_REMOTE) != 0) {
      remote_info = class_info->remoteInterfaceInfo();
      remote_class_info = class_info;
      remote_class_index = class_index;
      break;
    }
    if (class_info->isObjectClass()) {
      break;
    }
    const auto superclass = ConstantPool_Handler(metadata_package)
                                .classref2class(class_info->super_class_ref);
    metadata_package = superclass.first;
    if (superclass.second == nullptr) {
      return write_error(0x0002);
    }
    const auto *superclass_component = metadata_package.getCap().getClass();
    if (superclass_component == nullptr) {
      return write_error(0x0002);
    }
    const auto superclass_bytes = superclass_component->claz();
    const auto *bytes = reinterpret_cast<const uint8_t *>(superclass.second);
    if (bytes < superclass_bytes.data() ||
        bytes >= superclass_bytes.data() + superclass_bytes.size()) {
      return write_error(0x0002);
    }
    remote_class_index = static_cast<uint16_t>(
        bytes - superclass_bytes.data());
  }
  if (remote_info == nullptr || remote_class_info == nullptr) {
    return write_error(0x0002);
  }

  const jc_cap_remote_method_info *remote_method = nullptr;
  for (uint8_t index = 0; index < remote_info->remote_methods_count; ++index) {
    const auto *candidate = &remote_info->remote_methods[index];
    if (candidate->getMethodHash() == method_hash) {
      remote_method = candidate;
      break;
    }
  }
  if (remote_method == nullptr) {
    return write_error(0x0002);
  }

  const auto *class_component = metadata_package.getCap().getClass();
  if (class_component == nullptr || !class_component->hasValidSignaturePool()) {
    return write_error(0x0003);
  }
  const uint16_t signature_offset = remote_method->getSignatureOffset();
  const uint16_t signature_pool_length = class_component->signaturePoolLength();
  if (signature_offset >= signature_pool_length) {
    return write_error(0x0003);
  }
  std::array<uint8_t, 128> nibbles{};
  const uint8_t *signature = class_component->signaturePool() + signature_offset;
  const uint8_t nibble_count = signature[0];
  const uint16_t signature_bytes =
      static_cast<uint16_t>((nibble_count + 1) / 2);
  if (nibble_count == 0 || nibble_count > nibbles.size() ||
      static_cast<uint32_t>(signature_offset) + 1 + signature_bytes >
          signature_pool_length) {
    return write_error(0x0003);
  }

  for (uint16_t index = 0; index < nibble_count; ++index) {
    const uint8_t packed = signature[1 + index / 2];
    nibbles[index] = static_cast<uint8_t>(
        (index & 1) == 0 ? packed >> 4 : packed & 0x0f);
  }

  std::array<RemoteSignatureType, 64> signature_types{};
  uint8_t signature_type_count = 0;
  uint8_t nibble_cursor = 0;
  while (nibble_cursor < nibble_count) {
    if (signature_type_count >= signature_types.size()) {
      return write_error(0x0003);
    }
    auto &type = signature_types[signature_type_count++];
    type.code = nibbles[nibble_cursor++];
    if (type.code == 0x06 || type.code == 0x0e) {
      if (nibble_cursor + 4 > nibble_count) {
        return write_error(0x0003);
      }
      const uint8_t first = static_cast<uint8_t>(
          (nibbles[nibble_cursor] << 4) | nibbles[nibble_cursor + 1]);
      const uint8_t second = static_cast<uint8_t>(
          (nibbles[nibble_cursor + 2] << 4) | nibbles[nibble_cursor + 3]);
      type.class_ref.internal_classref = HTONS(
          static_cast<uint16_t>((static_cast<uint16_t>(first) << 8) | second));
      nibble_cursor = static_cast<uint8_t>(nibble_cursor + 4);
    } else if ((type.code < 1 || type.code > 5) &&
               (type.code < 0x0a || type.code > 0x0d)) {
      return write_error(0x0003);
    }
  }
  if (signature_type_count == 0) {
    return write_error(0x0003);
  }
  const uint8_t parameter_count =
      static_cast<uint8_t>(signature_type_count - 1);
  const uint8_t return_type = signature_types[signature_type_count - 1].code;

  std::array<InterpretorInitialLocal, 128> locals{};
  ScopedRemoteArrays remote_arrays;
  locals[0] = {InterpretorLocalType::Reference, object_reference.compact()};
  uint8_t local_count = 1;
  uint16_t local_slots = 1;
  uint16_t cursor = 9;
  const uint16_t command_end = static_cast<uint16_t>(9 + incoming_length - 4);
  for (uint8_t index = 0; index < parameter_count; ++index) {
    const uint8_t type = signature_types[index].code;
    if (type == 2 || type == 3) {
      if (cursor >= command_end || local_count >= locals.size()) {
        return write_error(0x0003);
      }
      const uint8_t value = read_u8(cursor++);
      if (type == 2 && value > 1) {
        return write_error(0x0003);
      }
      locals[local_count++] = {InterpretorLocalType::Byte, value};
      ++local_slots;
    } else if (type == 4) {
      if (cursor + 2 > command_end || local_count >= locals.size()) {
        return write_error(0x0003);
      }
      const uint16_t value = static_cast<uint16_t>(
          (static_cast<uint16_t>(read_u8(cursor)) << 8) |
          read_u8(static_cast<uint16_t>(cursor + 1)));
      cursor += 2;
      locals[local_count++] = {InterpretorLocalType::Short, value};
      ++local_slots;
    } else if (type == 5) {
#ifdef JCVM_INT_SUPPORTED
      if (cursor + 4 > command_end || local_count >= locals.size()) {
        return write_error(0x0003);
      }
      const uint32_t value = (static_cast<uint32_t>(read_u8(cursor)) << 24) |
                             (static_cast<uint32_t>(read_u8(cursor + 1)) << 16) |
                             (static_cast<uint32_t>(read_u8(cursor + 2)) << 8) |
                             static_cast<uint32_t>(read_u8(cursor + 3));
      cursor += 4;
      locals[local_count++] = {InterpretorLocalType::Int, value};
      local_slots += 2;
#else
      return write_error(0x0003);
#endif
    } else if (type >= 0x0a && type <= 0x0d) {
      if (cursor >= command_end || local_count >= locals.size()) {
        return write_error(0x0003);
      }
      const uint8_t length = read_u8(cursor++);
      if (length == 0xff) {
        locals[local_count++] = {InterpretorLocalType::Reference,
                                 jref_t().compact()};
        ++local_slots;
        continue;
      }

      jc_array_type array_type;
      uint8_t element_width;
      switch (type) {
      case 0x0a:
        array_type = JAVA_ARRAY_T_BOOLEAN;
        element_width = 1;
        break;
      case 0x0b:
        array_type = JAVA_ARRAY_T_BYTE;
        element_width = 1;
        break;
      case 0x0c:
        array_type = JAVA_ARRAY_T_SHORT;
        element_width = 2;
        break;
      case 0x0d:
#ifdef JCVM_INT_SUPPORTED
        array_type = JAVA_ARRAY_T_INT;
        element_width = 4;
        break;
#else
        return write_error(0x0003);
#endif
      default:
        return write_error(0x0003);
      }
      const uint16_t input_bytes =
          static_cast<uint16_t>(length * element_width);
      if (cursor + input_bytes > command_end) {
        return write_error(0x0003);
      }

      jref_t array_reference;
      std::shared_ptr<JC_Array> array;
      try {
        array_reference = remote_arrays.add(length, array_type);
        array = Heap::getGlobalArray(array_reference);
      } catch (...) {
        return write_error(0x0004);
      }
      for (uint16_t element = 0; element < length; ++element) {
        if (array_type == JAVA_ARRAY_T_BOOLEAN ||
            array_type == JAVA_ARRAY_T_BYTE) {
          const uint8_t value = read_u8(cursor++);
          if (array_type == JAVA_ARRAY_T_BOOLEAN && value > 1) {
            return write_error(0x0003);
          }
          array->setByteEntry(element, static_cast<jbyte_t>(value));
        } else if (array_type == JAVA_ARRAY_T_SHORT) {
          const uint16_t value = static_cast<uint16_t>(
              (static_cast<uint16_t>(read_u8(cursor)) << 8) |
              read_u8(static_cast<uint16_t>(cursor + 1)));
          cursor += 2;
          array->setShortEntry(element, static_cast<jshort_t>(value));
        } else {
#ifdef JCVM_INT_SUPPORTED
          const uint32_t value = (static_cast<uint32_t>(read_u8(cursor)) << 24) |
                                 (static_cast<uint32_t>(read_u8(cursor + 1))
                                  << 16) |
                                 (static_cast<uint32_t>(read_u8(cursor + 2))
                                  << 8) |
                                 static_cast<uint32_t>(read_u8(cursor + 3));
          cursor += 4;
          array->setIntEntry(element, static_cast<jint_t>(value));
#endif
        }
      }
      locals[local_count++] = {InterpretorLocalType::Reference,
                               array_reference.compact()};
      ++local_slots;
    } else {
      // Java Card RMI does not allow object or remote-reference parameters.
      return write_error(0x0003);
    }
  }
  if (cursor != command_end) {
    return write_error(0x0003);
  }

  try {
    ConstantPool_Handler class_resolver(metadata_package);
    const jc_cap_virtual_method_ref_info method_reference{
        class_resolver.getClassRefFromClassIndex(remote_class_index),
        remote_method->virtual_method_token};
    const auto resolved = Class_Handler(metadata_package).getMethodOffset(
        method_reference, instance->getPackageID(), instance->getClassIndex());
    Method_Handler method_handler(context);
    method_handler.setPackage(resolved.first);
    const uint8_t resolved_argument_count =
        method_handler.getArgumentCount(resolved.second);
    if (resolved_argument_count != local_slots) {
      return write_error(0x0003);
    }

    Interpretor interpreter(context, resolved.second,
                            resolved.first.getPackageID(), locals.data(),
                            local_count, true);
    if (interpreter.run() != 0x9000) {
      uint8_t exception_type = 0;
      uint8_t exception_tag = 0x82;
      uint16_t reason = interpreter.lastExceptionReason();
      if (!getRemoteExceptionType(interpreter.lastExceptionId(),
                                  exception_type)) {
        RemoteJavaExceptionInfo java_exception;
        if (!getRemoteJavaExceptionInfo(
                context,
                jref_t(interpreter.lastUncaughtExceptionReference()),
                java_exception)) {
          return write_error(0xffff);
        }
        exception_type = java_exception.type;
        exception_tag = java_exception.is_subclass ? 0x83 : 0x82;
        reason = java_exception.reason;
      }
      apdu_buffer->setByteEntry(5, static_cast<jbyte_t>(exception_tag));
      apdu_buffer->setByteEntry(6, static_cast<jbyte_t>(exception_type));
      apdu_buffer->setByteEntry(7, static_cast<jbyte_t>(reason >> 8));
      apdu_buffer->setByteEntry(8, static_cast<jbyte_t>(reason));
      return 4;
    }

    // F-01 follow-up (daily review 2026-12-18): the result is read from the
    // root-return slot, not popped. Require the kind the remote signature
    // declares and, for references, a current or global owner (the gates the
    // former pop_Byte/pop_Short/pop_Int/pop_Reference applied). Without a
    // Descriptor the interpreter cannot check the declared return, so this is
    // the only check left for a mismatched body.
    uint32_t return_value = 0;
    uint8_t return_width = 0;
    Stack &stack = context.getStack();
    switch (return_type) {
    case 1:
      if (!stack.getRootReturnValueOfKind(Stack::ReturnKind::Void,
                                          return_value)) {
        return write_error(0x0005);
      }
      return_value = 0;
      break;
    case 2:
      // A boolean result must be 0 or 1, as for boolean parameters; a
      // Descriptor-free method returning another short is refused rather
      // than truncated into a success (2026-12-19 review).
      if (!stack.getRootReturnValueOfKind(Stack::ReturnKind::Short,
                                          return_value) ||
          return_value > 1) {
        return write_error(0x0005);
      }
      return_width = 1;
      break;
    case 3:
      if (!stack.getRootReturnValueOfKind(Stack::ReturnKind::Short,
                                          return_value)) {
        return write_error(0x0005);
      }
      return_value = static_cast<uint8_t>(return_value);
      return_width = 1;
      break;
    case 4:
      if (!stack.getRootReturnValueOfKind(Stack::ReturnKind::Short,
                                          return_value)) {
        return write_error(0x0005);
      }
      return_value = static_cast<uint16_t>(return_value);
      return_width = 2;
      break;
    case 5:
#ifdef JCVM_INT_SUPPORTED
      if (!stack.getRootReturnValueOfKind(Stack::ReturnKind::Int,
                                          return_value)) {
        return write_error(0x0005);
      }
      return_width = 4;
#else
      return write_error(0x0003);
#endif
      break;
    case 6: {
      jref_t reference;
      if (!stack.getRootCurrentReferenceReturnValue(reference)) {
        return write_error(0x0005);
      }
      if (reference.isNullPointer()) {
        apdu_buffer->setByteEntry(5, static_cast<jbyte_t>(0x81));
        apdu_buffer->setByteEntry(6, static_cast<jbyte_t>(0xff));
        apdu_buffer->setByteEntry(7, static_cast<jbyte_t>(0xff));
        return 3;
      }
      if (reference.isArray()) {
        return write_error(0x0005);
      }
      const auto returned_instance = context.getHeap().getInstance(reference);
      if (returned_instance == nullptr) {
        return write_error(0x0005);
      }

      const auto declared_interface =
          class_resolver.classref2interface(
              signature_types[signature_type_count - 1].class_ref);
      const auto *actual_class_component =
          Package(returned_instance->getPackageID()).getCap().getClass();
      if (declared_interface.second == nullptr ||
          actual_class_component == nullptr) {
        return write_error(0x0003);
      }
      const auto actual_class_bytes = actual_class_component->claz();
      if (returned_instance->getClassIndex() >= actual_class_bytes.size()) {
        return write_error(0x0005);
      }
      const auto *actual_class = reinterpret_cast<const jc_cap_class_info *>(
          actual_class_bytes.data() + returned_instance->getClassIndex());
      if (!Class_Handler::docheckcast(
              {Package(returned_instance->getPackageID()),
               reinterpret_cast<const uint8_t *>(actual_class)},
              {declared_interface.first,
               reinterpret_cast<const uint8_t *>(declared_interface.second)})) {
        return write_error(0x0005);
      }

      const uint16_t object_id = context.remoteObjectId(reference);
      if (object_id == 0xffff) {
        apdu_buffer->setByteEntry(5, static_cast<jbyte_t>(0x82));
        apdu_buffer->setByteEntry(6, static_cast<jbyte_t>(0x40));
        apdu_buffer->setByteEntry(7, static_cast<jbyte_t>(0x00));
        apdu_buffer->setByteEntry(8, static_cast<jbyte_t>(0x07));
        return 4;
      }
      if (!context.retainRemoteObjectForSession(reference)) {
        apdu_buffer->setByteEntry(5, static_cast<jbyte_t>(0x82));
        apdu_buffer->setByteEntry(6, static_cast<jbyte_t>(0x40));
        apdu_buffer->setByteEntry(7, static_cast<jbyte_t>(0x00));
        apdu_buffer->setByteEntry(8, static_cast<jbyte_t>(0x07));
        return 4;
      }

      std::array<uint8_t, 255> descriptor{};
      const uint16_t descriptor_length = encodeRemoteReferenceDescriptor(
          context, reference, with_interfaces != 0, descriptor.data(),
          static_cast<uint16_t>(std::min<size_t>(
              descriptor.size(), apdu_buffer->size() - 7)));
      if (descriptor_length == 0 ||
          static_cast<uint32_t>(descriptor_length) + 7 >
              apdu_buffer->size()) {
        return write_error(0x0005);
      }
      apdu_buffer->setByteEntry(5, static_cast<jbyte_t>(0x81));
      for (uint16_t index = 0; index < descriptor_length; ++index) {
        apdu_buffer->setByteEntry(static_cast<uint16_t>(6 + index),
                                  static_cast<jbyte_t>(descriptor[index]));
      }
      return static_cast<jshort_t>(1 + descriptor_length);
    }
    case 0x0a:
    case 0x0b:
    case 0x0c:
    case 0x0d: {
      jref_t reference;
      if (!stack.getRootCurrentReferenceReturnValue(reference)) {
        return write_error(0x0005);
      }
      if (reference.isNullPointer()) {
        apdu_buffer->setByteEntry(5, static_cast<jbyte_t>(0x81));
        apdu_buffer->setByteEntry(6, static_cast<jbyte_t>(0xff));
        apdu_buffer->setByteEntry(7, static_cast<jbyte_t>(0xff));
        return 3;
      }

      const auto array = reference.isGlobalArray()
                             ? Heap::getGlobalArray(reference)
                             : context.getHeap().getArray(reference);
      jc_array_type expected_type;
      uint8_t element_width;
      switch (return_type) {
      case 0x0a:
        expected_type = JAVA_ARRAY_T_BOOLEAN;
        element_width = 1;
        break;
      case 0x0b:
        expected_type = JAVA_ARRAY_T_BYTE;
        element_width = 1;
        break;
      case 0x0c:
        expected_type = JAVA_ARRAY_T_SHORT;
        element_width = 2;
        break;
      default:
#ifdef JCVM_INT_SUPPORTED
        expected_type = JAVA_ARRAY_T_INT;
        element_width = 4;
#else
        return write_error(0x0005);
#endif
        break;
      }
      if (!array || array->getType() != expected_type ||
          array->size() >= 0xff) {
        return write_error(0x0005);
      }
      const uint16_t payload_length =
          static_cast<uint16_t>(1 + array->size() * element_width);
      if (static_cast<uint32_t>(6) + payload_length > apdu_buffer->size()) {
        return write_error(0x0005);
      }
      apdu_buffer->setByteEntry(5, static_cast<jbyte_t>(0x81));
      apdu_buffer->setByteEntry(6,
                                static_cast<jbyte_t>(array->size()));
      uint16_t output = 7;
      for (uint16_t element = 0; element < array->size(); ++element) {
        if (element_width == 1) {
          const uint8_t value =
              static_cast<uint8_t>(array->getByteEntry(element));
          apdu_buffer->setByteEntry(output++, static_cast<jbyte_t>(value));
        } else if (element_width == 2) {
          const uint16_t value =
              static_cast<uint16_t>(array->getShortEntry(element));
          apdu_buffer->setByteEntry(output++,
                                    static_cast<jbyte_t>(value >> 8));
          apdu_buffer->setByteEntry(output++,
                                    static_cast<jbyte_t>(value));
        } else {
#ifdef JCVM_INT_SUPPORTED
          const uint32_t value =
              static_cast<uint32_t>(array->getIntEntry(element));
          apdu_buffer->setByteEntry(output++,
                                    static_cast<jbyte_t>(value >> 24));
          apdu_buffer->setByteEntry(output++,
                                    static_cast<jbyte_t>(value >> 16));
          apdu_buffer->setByteEntry(output++,
                                    static_cast<jbyte_t>(value >> 8));
          apdu_buffer->setByteEntry(output++,
                                    static_cast<jbyte_t>(value));
#endif
        }
      }
      return static_cast<jshort_t>(2 + array->size() * element_width);
    }
    default:
      return write_error(0x0003);
    }

    apdu_buffer->setByteEntry(5, static_cast<jbyte_t>(0x81));
    for (uint8_t index = 0; index < return_width; ++index) {
      const uint8_t shift = static_cast<uint8_t>(
          (return_width - index - 1) * 8);
      apdu_buffer->setByteEntry(static_cast<uint16_t>(6 + index),
                                static_cast<jbyte_t>(return_value >> shift));
    }
    return static_cast<jshort_t>(1 + return_width);
  } catch (Exceptions) {
    return write_error(0x0002);
  } catch (...) {
    return write_error(0x0002);
  }
}

jref_t runtime_RuntimeBridge_getRemoteObject(
    const jshort_t object_id) {
  Context &context = Context::getActiveContext();
  jref_t reference;
  if (!context.remoteObject(static_cast<uint16_t>(object_id), reference)) {
    return jref_t();
  }
  return reference;
}

std::shared_ptr<JC_Array>
runtime_RuntimeBridge_getAPDUBuffer() {
  Context &context = Context::getActiveContext();
  const jref_t reference = context.getAPDUBufferRef();
  if (reference.isNullPointer() || !reference.isArray()) {
    throw Exceptions::RuntimeException;
  }
  return context.getHeap().getArray(reference);
}

void runtime_RuntimeBridge_setAPDUBuffer(
    std::shared_ptr<JC_Array> buffer) {
  Context::getActiveContext().setAPDUJavaBuffer(std::move(buffer));
}

jref_t runtime_RuntimeBridge_getCurrentAPDU() {
  Context &context = Context::getActiveContext();
  const jref_t reference = context.getAPDUObjectRef();
  if (!context.isAPDUProcessActive() || reference.isNullPointer() ||
      reference.isArray()) {
    throw Exceptions::SecurityException;
  }
  return reference;
}

std::shared_ptr<JC_Array> javacard_framework_APDU_getBuffer(jref_t receiver) {
  return Heap::getGlobalArray(Context::getAPDUBufferRefFor(receiver));
}

namespace {
constexpr jbyte_t kAPDUStateOutgoing = 3;
constexpr jbyte_t kAPDUStateInitial = 0;
constexpr jbyte_t kAPDUStateFullIncoming = 2;

enum class ServiceExceptionReason : uint16_t {
  IllegalParam = 1,
  CommandDataTooLong = 3,
  CannotAccessInCommand = 4,
  CannotAccessOutCommand = 5,
};

[[noreturn]] void throwServiceException(ServiceExceptionReason reason) {
  Context::getActiveContext().setPendingServiceExceptionReason(
      static_cast<uint16_t>(reason));
  throw Exceptions::ServiceException;
}

jbyte_t basicServiceHeaderByte(jref_t apdu, uint16_t offset) {
  if (apdu.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }
  return javacard_framework_APDU_getBuffer(apdu)->getByteEntry(offset);
}
} // namespace

jbyte_t javacard_framework_service_BasicService_getCLA(jref_t, jref_t apdu) {
  return basicServiceHeaderByte(apdu, 0);
}

jbyte_t javacard_framework_service_BasicService_getINS(jref_t, jref_t apdu) {
  return basicServiceHeaderByte(apdu, 1);
}

jref_t javacard_framework_APDU_getCurrentAPDU() {
  return runtime_RuntimeBridge_getCurrentAPDU();
}

std::shared_ptr<JC_Array> javacard_framework_APDU_getCurrentAPDUBuffer() {
  return javacard_framework_APDU_getBuffer(javacard_framework_APDU_getCurrentAPDU());
}

jshort_t javacard_framework_APDU_getInBlockSize() {
  // The T=1 ATR omits TA3, so the default IFSC applies.
  return pico_jcvm::kT1DefaultIfsc;
}

jshort_t javacard_framework_APDU_getOutBlockSize() {
  return pico_jcvm::kCcidMaxIfsd;
}

jbyte_t javacard_framework_APDU_getProtocol() {
  return 1; // APDU.PROTOCOL_T1
}

jbyte_t javacard_framework_APDU_getNAD(jref_t) {
  return 0; // NAD is unused by this CCID transport.
}

void javacard_framework_APDU_waitExtension() {
  Context::getActiveContext().waitAPDUExtension();
}

jbyte_t javacardx_apdu_util_APDUUtil_getCLAChannel(jbyte_t cla) {
  return pico_jcvm::cla_channel(cla);
}

jbool_t javacardx_apdu_util_APDUUtil_isCommandChainingCLA(jbyte_t cla) {
  return pico_jcvm::is_chaining_cla(cla) ? TRUE : FALSE;
}

jbool_t javacardx_apdu_util_APDUUtil_isISOInterindustryCLA(jbyte_t cla) {
  return pico_jcvm::is_interindustry_cla(cla) ? TRUE : FALSE;
}

jbool_t javacardx_apdu_util_APDUUtil_isSecureMessagingCLA(jbyte_t cla) {
  return pico_jcvm::is_secure_messaging_cla(cla) ? TRUE : FALSE;
}

jbool_t javacardx_apdu_util_APDUUtil_isValidCLA(jbyte_t cla) {
  return pico_jcvm::is_valid_cla(cla) ? TRUE : FALSE;
}

jbyte_t javacard_framework_APDU_getCLAChannel() {
  return javacardx_apdu_util_APDUUtil_getCLAChannel(
      javacard_framework_APDU_getCurrentAPDUBuffer()->getByteEntry(0));
}

jbool_t javacard_framework_APDU_isCommandChainingCLA(jref_t receiver) {
  return javacardx_apdu_util_APDUUtil_isCommandChainingCLA(
      javacard_framework_APDU_getBuffer(receiver)->getByteEntry(0));
}

jbool_t javacard_framework_APDU_isISOInterindustryCLA(jref_t receiver) {
  return javacardx_apdu_util_APDUUtil_isISOInterindustryCLA(
      javacard_framework_APDU_getBuffer(receiver)->getByteEntry(0));
}

jbool_t javacard_framework_APDU_isSecureMessagingCLA(jref_t receiver) {
  return javacardx_apdu_util_APDUUtil_isSecureMessagingCLA(
      javacard_framework_APDU_getBuffer(receiver)->getByteEntry(0));
}

jbool_t javacard_framework_APDU_isValidCLA(jref_t receiver) {
  return javacardx_apdu_util_APDUUtil_isValidCLA(
      javacard_framework_APDU_getBuffer(receiver)->getByteEntry(0));
}

jshort_t runtime_RuntimeBridge_getAPDUIncomingLength() {
  return static_cast<jshort_t>(
      Context::getActiveContext().getAPDUIncomingLength());
}

jshort_t runtime_RuntimeBridge_getAPDUDataOffset() {
  return Context::getActiveContext().getAPDUDataOffset();
}

jshort_t javacard_framework_APDU_getIncomingLength(jref_t) {
  return runtime_RuntimeBridge_getAPDUIncomingLength();
}

jshort_t javacard_framework_APDU_getOffsetCdata(jref_t) {
  return runtime_RuntimeBridge_getAPDUDataOffset();
}

jshort_t
runtime_RuntimeBridge_getAPDUExpectedResponseLength() {
  return static_cast<jshort_t>(
      Context::getActiveContext().getAPDUExpectedResponseLength());
}

jshort_t runtime_RuntimeBridge_beginAPDUOutgoing(
    const jbool_t no_chaining) {
  return static_cast<jshort_t>(
      Context::getActiveContext().beginAPDUOutgoing(no_chaining != FALSE));
}

jshort_t javacard_framework_APDU_setOutgoing(jref_t) {
  return runtime_RuntimeBridge_beginAPDUOutgoing(FALSE);
}

jshort_t javacard_framework_APDU_setOutgoingNoChaining(jref_t) {
  return runtime_RuntimeBridge_beginAPDUOutgoing(TRUE);
}

void runtime_RuntimeBridge_setAPDUOutgoingLength(
    const jshort_t length) {
  Context::getActiveContext().setAPDUOutgoingLength(length);
}

void javacard_framework_APDU_setOutgoingLength(jref_t, jshort_t length) {
  runtime_RuntimeBridge_setAPDUOutgoingLength(length);
}

jbyte_t runtime_RuntimeBridge_getAPDUState() {
  return static_cast<jbyte_t>(Context::getActiveContext().getAPDUState());
}

jbyte_t javacard_framework_APDU_getCurrentState(jref_t) {
  return runtime_RuntimeBridge_getAPDUState();
}

void javacard_framework_service_BasicService_setProcessed(jref_t, jref_t apdu) {
  if (apdu.isNullPointer()) {
    throwServiceException(ServiceExceptionReason::CannotAccessOutCommand);
  }
  try {
    if (javacard_framework_APDU_getCurrentState(apdu) < kAPDUStateOutgoing) {
      javacard_framework_APDU_setOutgoing(apdu);
    }
  } catch (const Exceptions &) {
    Context::getActiveContext().consumePendingAPDUExceptionReason();
    throwServiceException(ServiceExceptionReason::CannotAccessOutCommand);
  }
}

jbool_t javacard_framework_service_BasicService_isProcessed(jref_t,
                                                           jref_t apdu) {
  if (apdu.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }
  return javacard_framework_APDU_getCurrentState(apdu) >= kAPDUStateOutgoing
      ? TRUE : FALSE;
}

namespace {
jbyte_t requireBasicServiceIncomingState(jref_t apdu) {
  if (apdu.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }
  const auto state = javacard_framework_APDU_getCurrentState(apdu);
  if (state != kAPDUStateInitial && state != kAPDUStateFullIncoming) {
    throwServiceException(ServiceExceptionReason::CannotAccessInCommand);
  }
  return state;
}

jbyte_t basicServiceParameterByte(jref_t apdu, uint16_t offset) {
  requireBasicServiceIncomingState(apdu);
  return javacard_framework_APDU_getBuffer(apdu)->getByteEntry(offset);
}
} // namespace

jbyte_t javacard_framework_service_BasicService_getP1(jref_t, jref_t apdu) {
  return basicServiceParameterByte(apdu, 2);
}

jbyte_t javacard_framework_service_BasicService_getP2(jref_t, jref_t apdu) {
  return basicServiceParameterByte(apdu, 3);
}

jbool_t runtime_RuntimeBridge_isAPDUOutgoingNoChaining() {
  return Context::getActiveContext().isAPDUOutgoingNoChaining() ? TRUE : FALSE;
}

jshort_t runtime_RuntimeBridge_receiveAPDUIncoming() {
  Context &context = Context::getActiveContext();
  context.markAPDUIncomingReceived();
  return static_cast<jshort_t>(context.getAPDUIncomingLength());
}

jshort_t javacard_framework_APDU_setIncomingAndReceive(jref_t) {
  return runtime_RuntimeBridge_receiveAPDUIncoming();
}

jshort_t javacard_framework_service_BasicService_receiveInData(jref_t, jref_t apdu) {
  const auto state = requireBasicServiceIncomingState(apdu);
  const auto buffer = javacard_framework_APDU_getBuffer(apdu);
  constexpr uint16_t lc_offset = 4;
  constexpr uint16_t data_offset = 5;
  if (static_cast<uint8_t>(buffer->getByteEntry(lc_offset)) >
      static_cast<uint8_t>(buffer->size() - data_offset)) {
    throwServiceException(ServiceExceptionReason::CommandDataTooLong);
  }
  if (state == kAPDUStateInitial) {
    javacard_framework_APDU_setIncomingAndReceive(apdu);
  }
  return static_cast<uint8_t>(buffer->getByteEntry(lc_offset));
}

jshort_t javacard_framework_APDU_receiveBytes(jref_t, jshort_t offset) {
  return Context::getActiveContext().receiveAPDUBytes(offset);
}

void runtime_RuntimeBridge_setAPDUOutgoing(
    std::shared_ptr<JC_Array> buffer, const jshort_t offset,
    const jshort_t length) {
  Context::getActiveContext().setAPDUOutgoing(std::move(buffer), offset, length);
}

void javacard_framework_APDU_sendBytes(jref_t, jshort_t offset, jshort_t length) {
  runtime_RuntimeBridge_setAPDUOutgoing(runtime_RuntimeBridge_getAPDUBuffer(),
                                      offset, length);
}

void javacard_framework_APDU_sendBytesLong(
    jref_t, std::shared_ptr<JC_Array> buffer, jshort_t offset, jshort_t length) {
  runtime_RuntimeBridge_setAPDUOutgoing(std::move(buffer), offset, length);
}

void javacard_framework_APDU_setOutgoingAndSend(
    jref_t receiver, jshort_t offset, jshort_t length) {
  javacard_framework_APDU_setOutgoing(receiver);
  javacard_framework_APDU_setOutgoingLength(receiver, length);
  javacard_framework_APDU_sendBytes(receiver, offset, length);
}

void runtime_RuntimeBridge_resetSensitiveResult() {
  Context::getActiveContext().resetSensitiveResult();
}

void runtime_RuntimeBridge_setSensitiveResultBoolean(
    const jbool_t value) {
  Context::getActiveContext().setSensitiveResultBoolean(value != FALSE);
}

void runtime_RuntimeBridge_setSensitiveResultShort(
    const jshort_t value) {
  Context::getActiveContext().setSensitiveResultShort(value);
}

void runtime_RuntimeBridge_setSensitiveResultObject(
    const jref_t value) {
  Context::getActiveContext().setSensitiveResultObject(value);
}

void runtime_RuntimeBridge_assertSensitiveResultObject(
    const jref_t value) {
  Context::getActiveContext().assertSensitiveResultObject(value);
}

void runtime_RuntimeBridge_assertSensitiveResultBoolean(
    const jbool_t value) {
  Context::getActiveContext().assertSensitiveResultBoolean(value != FALSE);
}

void runtime_RuntimeBridge_assertSensitiveResultShort(
    const jshort_t value, const jbyte_t comparison) {
  Context::getActiveContext().assertSensitiveResultShort(
      value, static_cast<uint8_t>(comparison));
}

// javacardx.security.SensitiveResult: the public API goes straight to the
// active context, as the RuntimeBridge natives do (comparison 0 equal,
// 1 greater, 2 less).
void javacardx_security_SensitiveResult_init(jref_t) {}
void javacardx_security_SensitiveResult_assertEquals(jref_t value) {
  Context::getActiveContext().assertSensitiveResultObject(value);
}
void javacardx_security_SensitiveResult_assertTrue() {
  Context::getActiveContext().assertSensitiveResultBoolean(true);
}
void javacardx_security_SensitiveResult_assertFalse() {
  Context::getActiveContext().assertSensitiveResultBoolean(false);
}
void javacardx_security_SensitiveResult_assertNegative() {
  Context::getActiveContext().assertSensitiveResultShort(0, 2);
}
void javacardx_security_SensitiveResult_assertPositive() {
  Context::getActiveContext().assertSensitiveResultShort(0, 1);
}
void javacardx_security_SensitiveResult_assertZero() {
  Context::getActiveContext().assertSensitiveResultShort(0, 0);
}
void javacardx_security_SensitiveResult_assertEquals(jshort_t value) {
  Context::getActiveContext().assertSensitiveResultShort(value, 0);
}
void javacardx_security_SensitiveResult_assertGreaterThan(jshort_t value) {
  Context::getActiveContext().assertSensitiveResultShort(value, 1);
}
void javacardx_security_SensitiveResult_assertLessThan(jshort_t value) {
  Context::getActiveContext().assertSensitiveResultShort(value, 2);
}
void javacardx_security_SensitiveResult_reset() {
  Context::getActiveContext().resetSensitiveResult();
}


jbyte_t runtime_RuntimeBridge_isTransient(
    const jref_t objectref) {
  // JCSystem.isTransient lists no NullPointerException; null is not transient.
  if (objectref.isNullPointer()) return 0;

  Heap &heap = Context::getActiveContext().getHeap();
  if (objectref.isArray()) {
    auto array = heap.getArray(objectref);
    if (array->isTransientArray()) {
      return static_cast<jbyte_t>(array->getClearEvent());
    }
    return 0;
  }

  return 0;
}



std::shared_ptr<JC_Array>
runtime_RuntimeBridge_makeTransientBooleanArray(
    const jshort_t length, const jbyte_t event) {
  return makeTransientArray(length, event, JAVA_ARRAY_T_BOOLEAN);
}

std::shared_ptr<JC_Array>
runtime_RuntimeBridge_makeTransientByteArray(
    const jshort_t length, const jbyte_t event) {
  return makeTransientArray(length, event, JAVA_ARRAY_T_BYTE);
}

std::shared_ptr<JC_Array>
runtime_RuntimeBridge_makeTransientShortArray(
    const jshort_t length, const jbyte_t event) {
  return makeTransientArray(length, event, JAVA_ARRAY_T_SHORT);
}

std::shared_ptr<JC_Array>
runtime_RuntimeBridge_makeTransientObjectArray(
    const jshort_t length, const jbyte_t event) {
  if (length < 0) {
    throw Exceptions::NegativeArraySizeException;
  }

  Heap &heap = Context::getActiveContext().getHeap();
  // Object[] has no applet-specific component class. The all-ones class
  // reference is the wildcard used for an array that accepts any reference.
  constexpr jc_cp_offset_t any_reference_type = 0xffff;
  try {
    RecoverableAllocationScope scope; // RTK-04: failure is NO_TRANSIENT_SPACE
    return std::make_shared<JC_Array>(heap, static_cast<uint16_t>(length),
                                      JAVA_ARRAY_T_REFERENCE,
                                      any_reference_type, true,
                                      getTransientClearEvent(event));
  } catch (const Exceptions exception) {
    if (exception != Exceptions::FullMemoryException) throw;
    Context::getActiveContext().setPendingSystemExceptionReason(
        2); // SystemException.NO_TRANSIENT_SPACE
    throw Exceptions::SystemException;
  } catch (const std::bad_alloc &) {
    Context::getActiveContext().setPendingSystemExceptionReason(2);
    throw Exceptions::SystemException;
  }
}

jref_t runtime_RuntimeBridge_makeGlobalArray(
    const jbyte_t type, const jshort_t length) {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  if (length < 0) {
    throw Exceptions::NegativeArraySizeException;
  }

  jc_array_type array_type;
  switch (static_cast<uint8_t>(type)) {
  case 1:
    array_type = JAVA_ARRAY_T_BOOLEAN;
    break;
  case 2:
    array_type = JAVA_ARRAY_T_BYTE;
    break;
  case 3:
    array_type = JAVA_ARRAY_T_SHORT;
    break;
  case 4:
#ifdef JCVM_INT_SUPPORTED
    array_type = JAVA_ARRAY_T_INT;
    break;
#else
    context.setPendingSystemExceptionReason(1);
    throw Exceptions::SystemException;
#endif
  case 5:
    array_type = JAVA_ARRAY_T_REFERENCE;
    break;
  default:
    context.setPendingSystemExceptionReason(1);
    throw Exceptions::SystemException;
  }

  try {
    const jref_t result =
        Heap::addGlobalArray(static_cast<uint16_t>(length), array_type);
    context.setSensitiveResultObject(result);
    return result;
  } catch (const Exceptions exception) {
    if (exception != Exceptions::FullMemoryException &&
        exception != Exceptions::RuntimeException) {
      throw;
    }
    context.setPendingSystemExceptionReason(2); // SystemException.NO_TRANSIENT_SPACE
    throw Exceptions::SystemException;
  } catch (const std::bad_alloc &) {
    context.setPendingSystemExceptionReason(2);
    throw Exceptions::SystemException;
  }
}

namespace {
jref_t runtimeAIDObject(Context &context, const uint8_t *aid,
                         const uint8_t aid_length) {
  const jref_t cached = Heap::findGlobalAIDObject(aid, aid_length);
  if (!cached.isNullPointer()) return cached;

  constexpr uint8_t framework_aid[] = {0xa0, 0x00, 0x00, 0x00,
                                       0x62, 0x01, 0x01};
  Package applet_package(context.getAppletPackageID());
  const JC_Cap applet_cap = applet_package.getCap();
  const auto *imports = applet_cap.getImport();
  if (imports == nullptr) throw Exceptions::RuntimeException;

  Import_Handler import_handler(applet_package);
  const jc_cap_package_info *framework_info = nullptr;
  for (uint8_t index = 0; index < imports->count; ++index) {
    const auto *candidate = import_handler.getPackageAID(index);
    if (candidate != nullptr && candidate->AID_length == sizeof(framework_aid) &&
        std::memcmp(candidate->AID, framework_aid, sizeof(framework_aid)) == 0) {
      framework_info = candidate;
      break;
    }
  }
  if (framework_info == nullptr) throw Exceptions::RuntimeException;

  const jpackage_ID_t framework_package_id =
      import_handler.getPackageIndex(framework_info);
  Package framework_package(framework_package_id);
  constexpr uint8_t aid_class_export_token = 6;
  const uint8_t aid_class_token =
      remap_imported_class_token(*framework_info, aid_class_export_token);
  const jclass_index_t aid_class_index = HTONS(
      Export_Handler(framework_package).getExportedClassOffset(aid_class_token));
  return Heap::addGlobalAIDObject(aid, aid_length, framework_package_id,
                                  aid_class_index);
}
} // namespace

jref_t runtime_RuntimeBridge_getAID() {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  if (!context.wasAppletRegistered() && !context.hasRestoredAppletInstance()) {
    const jref_t result{};
    context.setSensitiveResultObject(result);
    return result;
  }
  uint8_t aid[16]{};
  uint8_t aid_length = 0;
  if (!context.copyAppletAID(aid, aid_length)) {
    throw Exceptions::RuntimeException;
  }

  const jref_t aid_object_ref = runtimeAIDObject(context, aid, aid_length);
  context.setAppletAIDObjectRef(aid_object_ref);
  context.setSensitiveResultObject(aid_object_ref);
  return aid_object_ref;
}

jref_t runtime_RuntimeBridge_lookupAID(
    const std::shared_ptr<JC_Array> buffer, const jshort_t offset,
    const jbyte_t length) {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  if (!buffer) {
    throw Exceptions::NullPointerException;
  }
  if (buffer->getType() != JAVA_ARRAY_T_BYTE) {
    throw Exceptions::ArrayStoreException;
  }
  if (offset < 0 || length < 0 ||
      static_cast<uint32_t>(offset) + static_cast<uint8_t>(length) >
          buffer->size()) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  if (length > 16) {
    const jref_t result{};
    context.setSensitiveResultObject(result);
    return result;
  }

  uint8_t requested_aid[16]{};
  for (uint8_t index = 0; index < static_cast<uint8_t>(length); ++index) {
    requested_aid[index] = static_cast<uint8_t>(
        buffer->getByteEntry(static_cast<uint16_t>(offset + index)));
  }

  uint8_t active_aid[16]{};
  uint8_t active_aid_length = 0;
  if (context.copyAppletAID(active_aid, active_aid_length) &&
      active_aid_length == static_cast<uint8_t>(length) &&
      std::equal(requested_aid, requested_aid + active_aid_length,
                 active_aid)) {
    return runtime_RuntimeBridge_getAID();
  }

  for (uint8_t package_id = 0; package_id < 64; ++package_id) {
    const uint8_t instance_count =
        cap_store_package_instance_count(package_id);
    for (uint8_t instance_index = 0; instance_index < instance_count;
         ++instance_index) {
      uint8_t applet_aid[16]{};
      uint8_t instance_aid[16]{};
      uint8_t applet_aid_length = 0;
      uint8_t instance_aid_length = 0;
      uint16_t class_index = 0;
      if (!cap_store_package_instance_at(
              package_id, instance_index, applet_aid, applet_aid_length,
              instance_aid, instance_aid_length, class_index)) {
        throw Exceptions::RuntimeException;
      }
      if (instance_aid_length != static_cast<uint8_t>(length) ||
          !std::equal(requested_aid, requested_aid + instance_aid_length,
                      instance_aid)) {
        continue;
      }

      const jref_t cached = Heap::findGlobalAIDObject(
          instance_aid, instance_aid_length);
      if (!cached.isNullPointer()) {
        context.setSensitiveResultObject(cached);
        return cached;
      }

      const jref_t aid_object_ref = runtimeAIDObject(
          context, instance_aid, instance_aid_length);
      context.setSensitiveResultObject(aid_object_ref);
      return aid_object_ref;
    }
  }

  const jref_t result{};
  context.setSensitiveResultObject(result);
  return result;
}

jbyte_t runtime_RuntimeBridge_beginTransaction() {
  return FlashMemory_Handler::beginAppletWriteTransaction() ? 0 : 1;
}

jbyte_t runtime_RuntimeBridge_abortTransaction() {
  if (!FlashMemory_Handler::appletWriteTransactionActive()) return 1;
  return FlashMemory_Handler::abortAppletWriteTransaction() ? 0 : 2;
}

jbyte_t runtime_RuntimeBridge_commitTransaction() {
  if (!FlashMemory_Handler::appletWriteTransactionActive()) return 1;
  return FlashMemory_Handler::commitAppletWriteTransaction() ? 0 : 2;
}

jbyte_t runtime_RuntimeBridge_getTransactionDepth() {
  // The runtime's own install transaction is hidden from the applet.
  return FlashMemory_Handler::appletWriteTransactionActive() ? 1 : 0;
}

jshort_t runtime_RuntimeBridge_getUnusedCommitCapacity() {
  return static_cast<jshort_t>(FlashMemory_Handler::unusedCommitCapacity());
}

jshort_t runtime_RuntimeBridge_getMaxCommitCapacity() {
  return static_cast<jshort_t>(FlashMemory_Handler::maxCommitCapacity());
}

namespace {
void checkTransactionStatus(jbyte_t status, uint16_t inactive_reason) {
  if (status == 0) return;
  constexpr uint16_t internal_failure = 4;
  Context::getActiveContext().setPendingTransactionExceptionReason(
      status == 1 ? inactive_reason : internal_failure);
  throw Exceptions::TransactionException;
}
} // namespace

void javacard_framework_JCSystem_beginTransaction() {
  constexpr uint16_t in_progress = 1;
  checkTransactionStatus(
      runtime_RuntimeBridge_beginTransaction(), in_progress);
}

void javacard_framework_JCSystem_abortTransaction() {
  constexpr uint16_t not_in_progress = 2;
  checkTransactionStatus(
      runtime_RuntimeBridge_abortTransaction(), not_in_progress);
}

void javacard_framework_JCSystem_commitTransaction() {
  constexpr uint16_t not_in_progress = 2;
  checkTransactionStatus(
      runtime_RuntimeBridge_commitTransaction(), not_in_progress);
}

jbyte_t javacard_framework_JCSystem_getTransactionDepth() {
  return runtime_RuntimeBridge_getTransactionDepth();
}

jshort_t javacard_framework_JCSystem_getUnusedCommitCapacity() {
  return runtime_RuntimeBridge_getUnusedCommitCapacity();
}

jshort_t javacard_framework_JCSystem_getMaxCommitCapacity() {
  return runtime_RuntimeBridge_getMaxCommitCapacity();
}

extern "C" void choupi_record_transaction_buffer_full(void) {
  Context::getActiveContext().setPendingTransactionExceptionReason(3);
}

jref_t runtime_RuntimeBridge_getPreviousContextAID() {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  uint8_t previous_aid[16]{};
  uint8_t previous_aid_length = 0;
  if (!context.copyPreviousContextAID(previous_aid, previous_aid_length)) {
    const jref_t result{};
    context.setSensitiveResultObject(result);
    return result;
  }

  const jref_t result =
      runtimeAIDObject(context, previous_aid, previous_aid_length);
  context.setSensitiveResultObject(result);
  return result;
}

jshort_t
runtime_RuntimeBridge_getAvailableMemory(jbyte_t type) {
  if (type < 0 || type > 2) {
    Context::getActiveContext().setPendingSystemExceptionReason(1);
    throw Exceptions::SystemException;
  }
#ifdef PC_VERSION
  const uint32_t available = 0;
#else
  const uint32_t available =
      type == 0 ? choupi_available_persistent_memory_bytes()
                : choupi_available_transient_memory_bytes();
#endif
  return static_cast<jshort_t>(
      std::min<uint32_t>(available, 0x7fffu));
}

void runtime_RuntimeBridge_getAvailableMemory(
    std::shared_ptr<JC_Array> output, jshort_t offset, jbyte_t type) {
  if (output == nullptr) {
    throw Exceptions::NullPointerException;
  }
  if (offset < 0 || static_cast<uint32_t>(offset) + 2 > output->size()) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  if (type < 0 || type > 2) {
    Context::getActiveContext().setPendingSystemExceptionReason(1);
    throw Exceptions::SystemException;
  }
#ifdef PC_VERSION
  const uint32_t available = 0;
#else
  const uint32_t available =
      type == 0 ? choupi_available_persistent_memory_bytes()
                : choupi_available_transient_memory_bytes();
#endif
  output->setShortEntry(static_cast<uint16_t>(offset),
                        static_cast<jshort_t>(available >> 16));
  output->setShortEntry(static_cast<uint16_t>(offset + 1),
                        static_cast<jshort_t>(available & 0xffffu));
}

jbyte_t javacard_framework_JCSystem_isTransient(jref_t reference) {
  return runtime_RuntimeBridge_isTransient(reference);
}

jref_t javacard_framework_JCSystem_makeGlobalArray(jbyte_t type, jshort_t length) {
  return runtime_RuntimeBridge_makeGlobalArray(type, length);
}

std::shared_ptr<JC_Array> javacard_framework_JCSystem_makeTransientBooleanArray(
    jshort_t length, jbyte_t event) {
  return runtime_RuntimeBridge_makeTransientBooleanArray(length, event);
}

std::shared_ptr<JC_Array> javacard_framework_JCSystem_makeTransientByteArray(
    jshort_t length, jbyte_t event) {
  return runtime_RuntimeBridge_makeTransientByteArray(length, event);
}

std::shared_ptr<JC_Array> javacard_framework_JCSystem_makeTransientShortArray(
    jshort_t length, jbyte_t event) {
  return runtime_RuntimeBridge_makeTransientShortArray(length, event);
}

std::shared_ptr<JC_Array> javacard_framework_JCSystem_makeTransientObjectArray(
    jshort_t length, jbyte_t event) {
  return runtime_RuntimeBridge_makeTransientObjectArray(length, event);
}

jshort_t javacard_framework_JCSystem_getAvailableMemory(jbyte_t type) {
  return runtime_RuntimeBridge_getAvailableMemory(type);
}

void javacard_framework_JCSystem_getAvailableMemory(
    std::shared_ptr<JC_Array> output, jshort_t offset, jbyte_t type) {
  runtime_RuntimeBridge_getAvailableMemory(std::move(output), offset, type);
}

jref_t
runtime_RuntimeBridge_getCurrentAppletInstance() {
  Context &context = Context::getActiveContext();
  if (context.hasRestoredAppletInstance()) {
    return context.getRestoredAppletRef();
  }
  if (context.wasAppletRegistered()) {
    return context.getRegisteredAppletRef();
  }
  return jref_t{};
}

jbool_t
runtime_RuntimeBridge_isObjectDeletionSupported() {
#ifdef CHOUPI_ENABLE_OBJECT_DELETION
  return TRUE;
#endif
#ifdef PC_VERSION
  const char *test_setting = std::getenv("PICO_JCVM_TEST_OBJECT_DELETION");
  if (test_setting != nullptr && std::strcmp(test_setting, "1") == 0) {
    return TRUE;
  }
#endif
  return FALSE;
}

void runtime_RuntimeBridge_requestObjectDeletion() {
#ifdef CHOUPI_ENABLE_OBJECT_DELETION
  Context &context = Context::getActiveContext();
  context.requestObjectDeletion();
  last_object_deletion_request_context = &context;
  return;
#endif
#ifdef PC_VERSION
  const char *test_setting = std::getenv("PICO_JCVM_TEST_OBJECT_DELETION");
  if (test_setting != nullptr && std::strcmp(test_setting, "1") == 0) {
    Context::getActiveContext().requestObjectDeletion();
    return;
  }
#endif
  // The runtime reports deletion unsupported, so the API requires ILLEGAL_USE.
  Context::getActiveContext().setPendingSystemExceptionReason(6);
  throw Exceptions::SystemException;
}

jbyte_t runtime_RuntimeBridge_getAssignedChannel() {
  // The current transport has no logical-channel support; use the basic channel.
  return 0;
}

jbool_t runtime_RuntimeBridge_isAppletActive(
    const jref_t aid_reference) {
  if (aid_reference.isNullPointer()) {
    return FALSE;
  }

  Context &context = Context::getActiveContext();
  Heap &heap = context.getHeap();
  const auto aid_object = heap.getInstance(aid_reference);
  if (aid_object->getNumberOfFields() == 0) {
    return FALSE;
  }
  const jref_t bytes_reference = aid_object->getField_Reference(0);
  if (bytes_reference.isNullPointer() || !bytes_reference.isArray()) {
    return FALSE;
  }
  const auto bytes = heap.getArray(bytes_reference);
  if (bytes->getType() != JAVA_ARRAY_T_BYTE || bytes->size() < 5 ||
      bytes->size() > 16) {
    return FALSE;
  }

  uint8_t requested_aid[16]{};
  const uint8_t requested_aid_length =
      static_cast<uint8_t>(bytes->size());
  for (uint8_t index = 0; index < requested_aid_length; ++index) {
    requested_aid[index] = static_cast<uint8_t>(bytes->getByteEntry(index));
  }
  return Context::isAppletAIDActive(requested_aid, requested_aid_length)
             ? TRUE
             : FALSE;
}

jshort_t javacard_framework_JCSystem_getVersion() {
  return 0x0305;
}

jref_t javacard_framework_JCSystem_getAID() {
  return runtime_RuntimeBridge_getAID();
}

jref_t javacard_framework_JCSystem_lookupAID(
    std::shared_ptr<JC_Array> bytes, jshort_t offset, jbyte_t length) {
  return runtime_RuntimeBridge_lookupAID(std::move(bytes), offset, length);
}

jref_t javacard_framework_JCSystem_getPreviousContextAID() {
  return runtime_RuntimeBridge_getPreviousContextAID();
}

jref_t runtime_RuntimeBridge_getAppletShareableInterfaceObject(
    jref_t server_aid, jbyte_t parameter) {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  const jref_t result =
      choupi_vm_get_applet_shareable_interface_object(context, server_aid, parameter);
  context.setSensitiveResultObject(result);
  return result;
}

jref_t javacard_framework_JCSystem_getAppletShareableInterfaceObject(
    jref_t server_aid, jbyte_t parameter) {
  return runtime_RuntimeBridge_getAppletShareableInterfaceObject(server_aid, parameter);
}

jbool_t javacard_framework_JCSystem_isObjectDeletionSupported() {
  return runtime_RuntimeBridge_isObjectDeletionSupported();
}

void javacard_framework_JCSystem_requestObjectDeletion() {
  runtime_RuntimeBridge_requestObjectDeletion();
}

jbyte_t javacard_framework_JCSystem_getAssignedChannel() {
  return runtime_RuntimeBridge_getAssignedChannel();
}

jbool_t javacard_framework_JCSystem_isAppletActive(jref_t aid) {
  return runtime_RuntimeBridge_isAppletActive(aid);
}

void runtime_RuntimeBridge_assertIntegrity(
    const jref_t objectref) {
  if (objectref.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }

  // No integrity-sensitive arrays can be created by this implementation.
  Context::getActiveContext().setPendingSystemExceptionReason(1);
  throw Exceptions::SystemException;
}

jbool_t runtime_RuntimeBridge_isIntegritySensitive(
    const jref_t objectref) {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  if (objectref.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }

  // This VM does not create or track integrity-sensitive arrays.
  context.setSensitiveResultBoolean(false);
  return FALSE;
}

jbool_t
runtime_RuntimeBridge_isIntegritySensitiveArraysSupported() {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  // Integrity-sensitive array storage and verification are not implemented.
  context.setSensitiveResultBoolean(false);
  return FALSE;
}

jref_t runtime_RuntimeBridge_makeIntegritySensitiveArray(
    const jbyte_t type, const jbyte_t memory, const jshort_t length) {
  Context &context = Context::getActiveContext();
  if (length < 0) {
    throw Exceptions::NegativeArraySizeException;
  }

  const uint8_t array_type = static_cast<uint8_t>(type);
  const uint8_t memory_type = static_cast<uint8_t>(memory);
  if (array_type < 1 || array_type > 5 || memory_type > 2) {
    context.setPendingSystemExceptionReason(1);
    throw Exceptions::SystemException;
  }
#ifndef JCVM_INT_SUPPORTED
  if (array_type == 4) {
    context.setPendingSystemExceptionReason(1);
    throw Exceptions::SystemException;
  }
#endif

  // The API specifies ILLEGAL_USE when integrity-sensitive arrays are not
  // supported. The advertised capability remains false.
  context.setPendingSystemExceptionReason(6);
  throw Exceptions::SystemException;
}

jshort_t runtime_RuntimeBridge_clearArray(
    const jref_t objectref) {
  if (objectref.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }

  // No integrity-sensitive arrays can exist while support is disabled.
  Context::getActiveContext().setPendingSystemExceptionReason(1);
  throw Exceptions::SystemException;
}

// SensitiveArrays forwards to the bridge natives that hold the behaviour (this
// VM does not support integrity-sensitive arrays). The two query natives are
// sensitive-result producers.
void javacard_framework_SensitiveArrays_assertIntegrity(const jref_t obj) {
  runtime_RuntimeBridge_assertIntegrity(obj);
}
jbool_t javacard_framework_SensitiveArrays_isIntegritySensitive(const jref_t obj) {
  return runtime_RuntimeBridge_isIntegritySensitive(obj);
}
jbool_t javacard_framework_SensitiveArrays_isIntegritySensitiveArraysSupported() {
  return runtime_RuntimeBridge_isIntegritySensitiveArraysSupported();
}
jref_t javacard_framework_SensitiveArrays_makeIntegritySensitiveArray(
    const jbyte_t type, const jbyte_t memory, const jshort_t length) {
  return runtime_RuntimeBridge_makeIntegritySensitiveArray(type, memory, length);
}
jshort_t javacard_framework_SensitiveArrays_clearArray(const jref_t obj) {
  return runtime_RuntimeBridge_clearArray(obj);
}

// Applet registration and CardRemoteObject export forward to the bridge natives.
// Applet.install (ISOException.throwIt) stays Java: the throwIt statics reuse one
// runtime-owned exception instance.
void javacard_framework_Applet_register(const jref_t applet) {
  runtime_RuntimeBridge_registerAppletUsingInstallAID(applet);
}
void javacard_framework_Applet_register(const jref_t applet,
    std::shared_ptr<JC_Array> bArray, const jshort_t bOffset, const jbyte_t bLength) {
  if (bLength < 5 || bLength > 16) {
    Context::getActiveContext().setPendingSystemExceptionReason(1);
    throw Exceptions::SystemException;
  }
  runtime_RuntimeBridge_registerApplet(applet, std::move(bArray), bOffset, bLength);
}
jref_t javacard_framework_Applet_getShareableInterfaceObject(
    const jref_t, const jref_t, const jbyte_t) {
  return jref_t();
}
void javacard_framework_service_CardRemoteObject_init(const jref_t object) {
  runtime_RuntimeBridge_exportRemoteObject(object);
}
void javacard_framework_service_CardRemoteObject_export(const jref_t object) {
  runtime_RuntimeBridge_exportRemoteObject(object);
}
void javacard_framework_service_CardRemoteObject_unexport(const jref_t object) {
  runtime_RuntimeBridge_unexportRemoteObject(object);
}

#ifdef JCVM_INT_SUPPORTED
std::shared_ptr<JC_Array>
runtime_RuntimeBridge_makeTransientIntArray(
    const jshort_t length, const jbyte_t event) {
  return makeTransientArray(length, event, JAVA_ARRAY_T_INT);
}
#endif

namespace {
void checkUtilByteRange(const JC_Array &array, const jshort_t offset,
                        const jshort_t length) {
  if (offset < 0 || length < 0 ||
      static_cast<uint32_t>(offset) + static_cast<uint32_t>(length) >
          array.size()) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
}
} // namespace

jbyte_t utilArrayCompare(JC_Array &source, const jshort_t source_offset,
                         JC_Array &destination,
                         const jshort_t destination_offset,
                         const jshort_t length) {
  checkUtilByteRange(source, source_offset, length);
  checkUtilByteRange(destination, destination_offset, length);
  return compareSignedConstantTime(
      [&](const jshort_t index) {
        return source.getByteEntry(static_cast<uint16_t>(source_offset + index));
      },
      [&](const jshort_t index) {
        return destination.getByteEntry(
            static_cast<uint16_t>(destination_offset + index));
      },
      length);
}

// Util.arrayCopy (atomic) and arrayCopyNonAtomic. A persistent destination is
// written as one block from a snapshot of the source, so overlapping ranges
// keep memmove semantics. With `atomic` the block joins an open transaction or
// is committed as one atomic unit (INV-14: persistent Util.arrayCopy is an
// atomic block); without it the write bypasses the transaction facility.
static jshort_t utilArrayCopy(JC_Array &source, const jshort_t source_offset,
                              JC_Array &destination,
                              const jshort_t destination_offset,
                              const jshort_t length, const bool atomic) {
  checkUtilByteRange(source, source_offset, length);
  checkUtilByteRange(destination, destination_offset, length);
  if ((source.isPersistent() && !source.isTransientArray()) ||
      (destination.isPersistent() && !destination.isTransientArray())) {
    auto copied = allocateScratch(static_cast<size_t>(length));
    source.copyPrimitiveEntriesTo(static_cast<uint16_t>(source_offset),
                                  static_cast<uint16_t>(length), copied.data());
    destination.copyPrimitiveEntriesFrom(
        static_cast<uint16_t>(destination_offset),
        static_cast<uint16_t>(length), copied.data(), atomic);
  } else if (&source == &destination && destination_offset > source_offset &&
             static_cast<uint32_t>(destination_offset) <
                 static_cast<uint32_t>(source_offset) +
                     static_cast<uint32_t>(length)) {
    for (jshort_t index = length; index > 0; --index) {
      const auto entry = static_cast<uint16_t>(destination_offset + index - 1);
      const auto value =
          source.getByteEntry(static_cast<uint16_t>(source_offset + index - 1));
      if (atomic) destination.setByteEntry(entry, value);
      else destination.setByteEntryNonAtomic(entry, value);
    }
  } else {
    for (jshort_t index = 0; index < length; ++index) {
      const auto entry = static_cast<uint16_t>(destination_offset + index);
      const auto value =
          source.getByteEntry(static_cast<uint16_t>(source_offset + index));
      if (atomic) destination.setByteEntry(entry, value);
      else destination.setByteEntryNonAtomic(entry, value);
    }
  }
  return static_cast<jshort_t>(
      static_cast<uint16_t>(destination_offset + length));
}

jshort_t utilArrayCopyNonAtomic(JC_Array &source, const jshort_t source_offset,
                                JC_Array &destination,
                                const jshort_t destination_offset,
                                const jshort_t length) {
  return utilArrayCopy(source, source_offset, destination, destination_offset,
                       length, false);
}

jshort_t javacard_framework_Util_arrayCopy(std::shared_ptr<JC_Array> source,
                                           jshort_t source_offset,
                                           std::shared_ptr<JC_Array> destination,
                                           jshort_t destination_offset,
                                           jshort_t length) {
  const jshort_t result = utilArrayCopy(*source, source_offset, *destination,
                                        destination_offset, length, true);
  Context::getActiveContext().setSensitiveResultShort(result);
  return result;
}

jshort_t javacard_framework_Util_arrayCopyNonAtomic(
    std::shared_ptr<JC_Array> source, jshort_t source_offset,
    std::shared_ptr<JC_Array> destination, jshort_t destination_offset,
    jshort_t length) {
  const jshort_t result = utilArrayCopy(*source, source_offset, *destination,
                                        destination_offset, length, false);
  Context::getActiveContext().setSensitiveResultShort(result);
  return result;
}

static jshort_t utilArrayFill(JC_Array &array, const jshort_t offset,
                             const jshort_t length, const jbyte_t value,
                             const bool atomic) {
  checkUtilByteRange(array, offset, length);
  if (array.isPersistent() && !array.isTransientArray()) {
    auto repeated = allocateScratch(static_cast<size_t>(length),
                                    static_cast<uint8_t>(value));
    array.copyPrimitiveEntriesFrom(static_cast<uint16_t>(offset),
                                   static_cast<uint16_t>(length),
                                   repeated.data(), atomic);
  } else {
    for (jshort_t index = 0; index < length; ++index) {
      if (atomic) {
        array.setByteEntry(static_cast<uint16_t>(offset + index), value);
      } else {
        array.setByteEntryNonAtomic(static_cast<uint16_t>(offset + index), value);
      }
    }
  }
  const auto result = signedShortFromBits(static_cast<uint16_t>(offset + length));
  Context::getActiveContext().setSensitiveResultShort(result);
  return result;
}

jshort_t javacard_framework_Util_arrayFill(std::shared_ptr<JC_Array> array,
                                          jshort_t offset, jshort_t length,
                                          jbyte_t value) {
  return utilArrayFill(*array, offset, length, value, true);
}

jshort_t javacard_framework_Util_arrayFillNonAtomic(
    std::shared_ptr<JC_Array> array, jshort_t offset, jshort_t length,
    jbyte_t value) {
  return utilArrayFill(*array, offset, length, value, false);
}

jshort_t javacard_framework_Util_makeShort(jbyte_t high, jbyte_t low) {
  return signedShortFromBits(
      BYTES_TO_SHORT(static_cast<uint8_t>(high), static_cast<uint8_t>(low)));
}

jshort_t javacard_framework_Util_getShort(std::shared_ptr<JC_Array> bytes,
                                         jshort_t offset) {
  checkUtilByteRange(*bytes, offset, 2);
  return javacard_framework_Util_makeShort(bytes->getByteEntry(offset),
                                         bytes->getByteEntry(offset + 1));
}

jshort_t javacard_framework_Util_setShort(std::shared_ptr<JC_Array> buffer,
                                         jshort_t offset, jshort_t value) {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  checkUtilByteRange(*buffer, offset, 2);
  const auto bits = static_cast<uint16_t>(value);
  const uint8_t bytes[] = {static_cast<uint8_t>(bits >> 8),
                           static_cast<uint8_t>(bits)};
  buffer->copyPrimitiveEntriesFrom(offset, 2, bytes, true);
  const auto result = signedShortFromBits(static_cast<uint16_t>(offset + 2));
  context.setSensitiveResultShort(result);
  return result;
}

namespace {
constexpr bool isPackedBcdByte(uint8_t value) {
  return (value >> 4) <= 9 && (value & 0x0F) <= 9;
}

static_assert(isPackedBcdByte(0x99));
static_assert(!isPackedBcdByte(0xA0));
static_assert(!isPackedBcdByte(0x0A));
} // namespace

jbool_t javacardx_framework_math_BCDUtil_isBCDFormat(
    std::shared_ptr<JC_Array> bytes, jshort_t offset, jshort_t length) {
  checkUtilByteRange(*bytes, offset, length);
  if (length == 0) {
    throw Exceptions::ArithmeticException;
  }

  for (jshort_t i = 0; i < length; ++i) {
    if (!isPackedBcdByte(static_cast<uint8_t>(bytes->getByteEntry(offset + i)))) {
      return FALSE;
    }
  }
  return TRUE;
}

namespace {
void requireBasicServiceOutgoing(jref_t apdu) {
  if (apdu.isNullPointer() ||
      javacard_framework_APDU_getCurrentState(apdu) < kAPDUStateOutgoing) {
    throwServiceException(ServiceExceptionReason::CannotAccessOutCommand);
  }
}
} // namespace

void javacard_framework_service_BasicService_setOutputLength(
    jref_t, jref_t apdu, jshort_t length) {
  if (length < 0) {
    throwServiceException(ServiceExceptionReason::IllegalParam);
  }
  if (apdu.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }
  auto buffer = javacard_framework_APDU_getBuffer(apdu);
  if (length > static_cast<jshort_t>(buffer->size()) - 5) {
    throwServiceException(ServiceExceptionReason::IllegalParam);
  }
  buffer->setByteEntry(4, static_cast<jbyte_t>(length));
}

jshort_t javacard_framework_service_BasicService_getOutputLength(jref_t,
                                                               jref_t apdu) {
  requireBasicServiceOutgoing(apdu);
  try {
    return static_cast<uint8_t>(
        javacard_framework_APDU_getBuffer(apdu)->getByteEntry(4));
  } catch (const Exceptions &) {
    throwServiceException(ServiceExceptionReason::CannotAccessOutCommand);
  }
}

void javacard_framework_service_BasicService_setStatusWord(
    jref_t, jref_t apdu, jshort_t status) {
  if (apdu.isNullPointer()) {
    throw Exceptions::NullPointerException;
  }
  javacard_framework_Util_setShort(javacard_framework_APDU_getBuffer(apdu), 2,
                                  status);
}

jshort_t javacard_framework_service_BasicService_getStatusWord(jref_t,
                                                             jref_t apdu) {
  requireBasicServiceOutgoing(apdu);
  try {
    return javacard_framework_Util_getShort(javacard_framework_APDU_getBuffer(apdu), 2);
  } catch (const Exceptions &) {
    throwServiceException(ServiceExceptionReason::CannotAccessOutCommand);
  }
}

jbyte_t javacard_framework_Util_arrayCompare(
    std::shared_ptr<JC_Array> source, const jshort_t source_offset,
    std::shared_ptr<JC_Array> destination, const jshort_t destination_offset,
    const jshort_t length) {
  return utilArrayCompare(*source, source_offset, *destination,
                          destination_offset, length);
}

namespace {
std::shared_ptr<JC_Instance> frameworkInstance(Context &context,
                                               jref_t reference,
                                               uint8_t class_token) {
  if (reference.isNullPointer() || reference.isArray()) return {};
  if (context.isStaleShareableProxy(reference) ||
      context.isShareableProxy(reference)) {
    throw Exceptions::SecurityException;
  }

  Heap &heap = context.getHeap();
  const auto instance = heap.getInstance(reference);
  const Package actual_package(instance->getPackageID());
  const auto *actual_class = ConstantPool_Handler(actual_package)
                                 .getClassFromClassIndex(instance->getClassIndex());
  const Package framework(ROM_PACKAGE_INDEX_JAVACARD_FRAMEWORK);
  const auto target_index = HTONS(Export_Handler(framework).getExportedClassOffset(
      class_token));
  const auto *target_class =
      ConstantPool_Handler(framework).getClassFromClassIndex(target_index);
  if (!Class_Handler::docheckcast(
          {actual_package, reinterpret_cast<const uint8_t *>(actual_class)},
          {framework, reinterpret_cast<const uint8_t *>(target_class)})) {
    return {};
  }

  return instance;
}

std::shared_ptr<JC_Instance> requireFrameworkInstance(jref_t receiver,
                                                      uint8_t class_token) {
  if (receiver.isNullPointer()) throw Exceptions::NullPointerException;
  auto instance =
      frameworkInstance(Context::getActiveContext(), receiver, class_token);
  if (!instance) throw Exceptions::SecurityException;
  return instance;
}

void initializeExceptionReason(jref_t receiver, uint8_t class_token,
                               jshort_t reason) {
  requireFrameworkInstance(receiver, class_token)->setField_Short(
      ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_CARDEXCEPTION_CARDEXCEPTION_REASON,
      reason);
}

void initializeRuntimeExceptionReason(jref_t receiver, uint8_t class_token,
                                      jshort_t reason) {
  requireFrameworkInstance(receiver, class_token)->setField_Short(
      ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION_CARDRUNTIMEEXCEPTION_REASON,
      reason);
}

std::shared_ptr<JC_Array> aidBytes(Context &context, jref_t reference) {
  const auto instance = frameworkInstance(
      context, reference, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_AID);
  if (!instance) return {};
  const jref_t storage =
      instance->getField_Reference(ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_AID_AID_AID);
  if (!storage.isNullPointer() && !storage.isArray()) {
    throw Exceptions::SecurityException;
  }
  const auto bytes = context.getHeap().getArray(storage);
  checkDeselectTransientAccess(context, *bytes);
  if (bytes->getType() != JAVA_ARRAY_T_BYTE || bytes->size() < 5 ||
      bytes->size() > 16) {
    throw Exceptions::SecurityException;
  }
  return bytes;
}

std::shared_ptr<JC_Array> requireAIDBytes(Context &context, jref_t receiver) {
  auto bytes = aidBytes(context, receiver);
  if (!bytes) throw Exceptions::SecurityException;
  return bytes;
}

jbool_t compareAIDObjects(jref_t receiver, jref_t other, bool compare_rid) {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  const auto other_bytes = aidBytes(context, other);
  bool equal = false;
  if (other_bytes) {
    const auto bytes = requireAIDBytes(context, receiver);
    if (compare_rid || bytes->size() == other_bytes->size()) {
      const jshort_t length = compare_rid ? 5 : static_cast<jshort_t>(bytes->size());
      equal = utilArrayCompare(*bytes, 0, *other_bytes, 0, length) == 0;
    }
  }
  context.setSensitiveResultBoolean(equal);
  return equal ? TRUE : FALSE;
}

jbool_t compareAIDBytes(jref_t receiver, jref_t other, jshort_t offset,
                       jbyte_t length, bool prefix) {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  bool equal = false;
  if (!other.isNullPointer()) {
    const auto bytes = requireAIDBytes(context, receiver);
    const auto aid_length = static_cast<jshort_t>(bytes->size());
    if (prefix ? length <= aid_length : length == aid_length) {
      if (!other.isArray()) throw Exceptions::SecurityException;
      auto input = context.getHeap().getArray(other);
      checkDeselectTransientAccess(context, *input);
      if (input->getType() != JAVA_ARRAY_T_BYTE) {
        throw Exceptions::SecurityException;
      }
      equal = utilArrayCompare(*input, offset, *bytes, 0, length) == 0;
    }
  }
  context.setSensitiveResultBoolean(equal);
  return equal ? TRUE : FALSE;
}
void copyAIDRange(Context &context, JC_Array &source, jshort_t source_offset,
                  JC_Array &destination, jshort_t destination_offset,
                  jshort_t length) {
  checkUtilByteRange(source, source_offset, length);
  checkUtilByteRange(destination, destination_offset, length);
  if (source.getType() != JAVA_ARRAY_T_BYTE ||
      destination.getType() != JAVA_ARRAY_T_BYTE) {
    throw Exceptions::SecurityException;
  }

  std::array<uint8_t, 16> bytes{};
  SensitiveBufferGuard wipe(bytes);
  const bool started = javacard_framework_JCSystem_getTransactionDepth() == 0;
  if (started) javacard_framework_JCSystem_beginTransaction();
  try {
    source.copyPrimitiveEntriesTo(source_offset, length, bytes.data());
    // Keep the transaction-aware byte stores used by the ROM Util copy.
    for (jshort_t index = 0; index < length; ++index) {
      destination.setByteEntry(destination_offset + index,
                               static_cast<jbyte_t>(bytes[index]));
    }
    if (started) javacard_framework_JCSystem_commitTransaction();
  } catch (...) {
    if (started && javacard_framework_JCSystem_getTransactionDepth() != 0) {
      javacard_framework_JCSystem_abortTransaction();
    }
    throw;
  }
  context.setSensitiveResultShort(static_cast<jshort_t>(destination_offset + length));
}
} // namespace

void javacard_framework_CardException_init(jref_t receiver, jshort_t reason) {
  initializeExceptionReason(receiver,
                            ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_CARDEXCEPTION,
                            reason);
}

void javacard_framework_UserException_init(jref_t receiver, jshort_t reason) {
  initializeExceptionReason(receiver,
                            ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_USEREXCEPTION,
                            reason);
}

void javacard_framework_UserException_init(jref_t receiver) {
  javacard_framework_UserException_init(receiver, 0);
}

jshort_t javacard_framework_CardException_getReason(jref_t receiver) {
  return requireFrameworkInstance(
             receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_CARDEXCEPTION)
      ->getField_Short(
          ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_CARDEXCEPTION_CARDEXCEPTION_REASON);
}

// The reason field is outside the transaction facility (Java Card API: it does
// not take part in transactions), so an abort must not restore an older value.
void javacard_framework_CardException_setReason(jref_t receiver, jshort_t reason) {
  requireFrameworkInstance(
      receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_CARDEXCEPTION)
      ->setField_ShortDurable(
          ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_CARDEXCEPTION_CARDEXCEPTION_REASON,
          reason);
}

void javacard_framework_CardRuntimeException_setReason(jref_t receiver,
                                                       jshort_t reason) {
  requireFrameworkInstance(
      receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION)
      ->setField_ShortDurable(
          ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION_CARDRUNTIMEEXCEPTION_REASON,
          reason);
}

std::shared_ptr<JC_Instance> rmiServiceInstance(const jref_t receiver) {
  if (receiver.isNullPointer() || receiver.isArray()) {
    throw Exceptions::NullPointerException;
  }
  auto instance = Context::getActiveContext().getHeap().getInstance(receiver);
  if (!instance) throw Exceptions::NullPointerException;
  return instance;
}
// RMIService state accessors and session start. BasicService has no instance
// fields, so the RMIService field indexes start at 0. Dispatcher stays Java: it
// calls overridable Service methods, which a native cannot dispatch to.
jref_t javacard_framework_service_RMIService_getInitialObject(jref_t receiver) {
  return rmiServiceInstance(receiver)
      ->getField_Reference(
          ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_RMISERVICE_RMISERVICE_INITIALOBJECT);
}
jbyte_t javacard_framework_service_RMIService_getInvokeInstructionByte(jref_t receiver) {
  return static_cast<jbyte_t>(rmiServiceInstance(receiver)
      ->getField_Byte(
          ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_RMISERVICE_RMISERVICE_INVOKEINSTRUCTIONBYTE));
}
jbool_t javacard_framework_service_RMIService_beginSelectionSession(jref_t receiver) {
  auto service = rmiServiceInstance(receiver);
  service->setField_Byte(
      ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_RMISERVICE_RMISERVICE_INVOKEINSTRUCTIONBYTE,
      service->getField_Byte(
          ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_RMISERVICE_RMISERVICE_NEXTINVOKEINSTRUCTIONBYTE));
  const jref_t initial = service->getField_Reference(
      ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_RMISERVICE_RMISERVICE_INITIALOBJECT);
  // An installed applet's object graph is rebuilt on restore, but the transient
  // export registry is not part of it, so export again on first use.
  if (!runtime_RuntimeBridge_retainRemoteObjectForSession(initial)) {
    runtime_RuntimeBridge_exportRemoteObject(initial);
  }
  return runtime_RuntimeBridge_retainRemoteObjectForSession(initial);
}

void javacard_framework_CardRuntimeException_init(jref_t receiver, jshort_t reason) {
  initializeRuntimeExceptionReason(
      receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION, reason);
}

void javacard_framework_APDUException_init(jref_t receiver, jshort_t reason) {
  initializeRuntimeExceptionReason(
      receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_APDUEXCEPTION, reason);
}

void javacard_framework_PINException_init(jref_t receiver, jshort_t reason) {
  initializeRuntimeExceptionReason(
      receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_PINEXCEPTION, reason);
}

void javacard_framework_ISOException_init(jref_t receiver, jshort_t reason) {
  initializeRuntimeExceptionReason(
      receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_ISOEXCEPTION, reason);
}

void javacard_framework_SystemException_init(jref_t receiver, jshort_t reason) {
  initializeRuntimeExceptionReason(
      receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_SYSTEMEXCEPTION, reason);
}

void javacard_framework_TransactionException_init(jref_t receiver,
                                                  jshort_t reason) {
  initializeRuntimeExceptionReason(
      receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_TRANSACTIONEXCEPTION,
      reason);
}

void javacard_framework_service_ServiceException_init(jref_t receiver,
                                                     jshort_t reason) {
  javacard_framework_CardRuntimeException_init(receiver, reason);
}

void javacardx_framework_string_StringException_init(jref_t receiver,
                                                     jshort_t reason) {
  javacard_framework_CardRuntimeException_init(receiver, reason);
}

void javacardx_framework_tlv_TLVException_init(jref_t receiver,
                                               jshort_t reason) {
  javacard_framework_CardRuntimeException_init(receiver, reason);
}

void javacardx_framework_util_UtilException_init(jref_t receiver,
                                                 jshort_t reason) {
  javacard_framework_CardRuntimeException_init(receiver, reason);
}

void javacard_security_CryptoException_init(jref_t receiver, jshort_t reason) {
  javacard_framework_CardRuntimeException_init(receiver, reason);
}

jshort_t javacard_framework_CardRuntimeException_getReason(jref_t receiver) {
  return requireFrameworkInstance(
             receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION)
      ->getField_Short(
          ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION_CARDRUNTIMEEXCEPTION_REASON);
}

jbool_t javacard_framework_AID_equals(jref_t receiver, jref_t other) {
  return compareAIDObjects(receiver, other, false);
}

jbool_t javacard_framework_AID_RIDEquals(jref_t receiver, jref_t other) {
  return compareAIDObjects(receiver, other, true);
}

jbool_t javacard_framework_AID_equals(jref_t receiver, jref_t other,
                                     jshort_t offset, jbyte_t length) {
  return compareAIDBytes(receiver, other, offset, length, false);
}

jbool_t javacard_framework_AID_partialEquals(jref_t receiver, jref_t other,
                                            jshort_t offset, jbyte_t length) {
  return compareAIDBytes(receiver, other, offset, length, true);
}

void javacard_framework_AID_init(jref_t receiver, std::shared_ptr<JC_Array> source,
                                 jshort_t offset, jbyte_t length) {
  Context &context = Context::getActiveContext();
  if (length < 5 || length > 16) {
    context.setPendingSystemExceptionReason(1); // SystemException.ILLEGAL_VALUE
    throw Exceptions::SystemException;
  }
  context.resetSensitiveResult();
  const auto instance = frameworkInstance(
      context, receiver, ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_AID);
  if (!instance) throw Exceptions::SecurityException;
  checkUtilByteRange(*source, offset, length);

  auto &heap = context.getHeap();
  jref_t storage;
  try {
    storage = heap.addArray(length, JAVA_ARRAY_T_BYTE);
  } catch (const Exceptions exception) {
    if (exception != Exceptions::FullMemoryException) throw;
    context.setPendingSystemExceptionReason(5); // SystemException.NO_RESOURCE
    throw Exceptions::SystemException;
  }
  context.noteTransactionAllocation(storage);
  copyAIDRange(context, *source, offset, *heap.getArray(storage), 0, length);
  instance->setField_Reference(ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_AID_AID_AID,
                               storage);
}

jbyte_t javacard_framework_AID_getBytes(jref_t receiver,
                                       std::shared_ptr<JC_Array> destination,
                                       jshort_t offset) {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  const auto source = requireAIDBytes(context, receiver);
  const auto length = static_cast<jbyte_t>(source->size());
  copyAIDRange(context, *source, 0, *destination, offset, length);
  return length;
}

jbyte_t javacard_framework_AID_getPartialBytes(
    jref_t receiver, jshort_t aid_offset, std::shared_ptr<JC_Array> destination,
    jshort_t offset, jbyte_t requested) {
  Context &context = Context::getActiveContext();
  context.resetSensitiveResult();
  const auto source = requireAIDBytes(context, receiver);
  checkUtilByteRange(*source, aid_offset, 0);
  const auto length = requested == 0
      ? static_cast<jbyte_t>(source->size() - aid_offset) : requested;
  copyAIDRange(context, *source, aid_offset, *destination, offset, length);
  return length;
}

} // namespace jcvm
