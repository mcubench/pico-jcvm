#pragma once

#include "context.hpp"
#include "exceptions.hpp"
#include "jc_types/jc_array.hpp"

namespace jcvm {

// Review finding #9 (JCRE 3.0.5 6.1.6, FW-25): a CLEAR_ON_DESELECT array is
// accessible only while its applet context is the selected (or installing)
// one; otherwise SecurityException. Used by the array bytecodes and by the
// native Util shortcuts.
inline void checkDeselectTransientAccess(const Context &context,
                                         const JC_Array &array) {
  if (array.isTransientArray() &&
      array.getClearEvent() == ClearEvent::CLEAR_ON_DESELECT &&
      !context.canAllocateDeselectTransientArray()) {
    throw Exceptions::SecurityException;
  }
}

} // namespace jcvm

#include "heap.hpp"
#include "javacard-rom-metadata.h"
#include "jc_types/jc_instance.hpp"
#include "native_secret_key.hpp"

namespace jcvm {

// FW-25: a *_TRANSIENT_DESELECT key (DES 2, AES 14, HMAC 20, RSA private 23,
// RSA-CRT 25, EC private 31) holds its value in CLEAR_ON_DESELECT storage, so
// using it outside the selected context is refused. No-op for non-keys, so
// generic object lookups in the engines can call it.
inline void checkDeselectKeyAccess(JC_Instance &key) {
  if (!isNativeKeyInstance(key)) return;
  const uint8_t type = static_cast<uint8_t>(key.getField_Byte(
      ROM_FIELD_INDEX_JAVACARD_SECURITY_NATIVEKEY_NATIVEKEY_TYPE));
  if (type != 2 && type != 14 && type != 20 && type != 23 && type != 25 &&
      type != 31) {
    return;
  }
  if (!Context::getActiveContext().canAllocateDeselectTransientArray()) {
    throw Exceptions::SecurityException;
  }
}

} // namespace jcvm
