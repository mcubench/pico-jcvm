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

namespace jcvm {

// FW-25: a *_TRANSIENT_DESELECT key keeps its value in CLEAR_ON_DESELECT
// storage (its transient-initialized flag array), so using the key outside
// the selected context is refused like any other CLEAR_ON_DESELECT access.
inline void checkDeselectKeyAccess(JC_Instance &key) {
  const jref_t state = key.getField_Reference(
      ROM_FIELD_INDEX_JAVACARD_SECURITY_NATIVEKEY_NATIVEKEY_TRANSIENTINITIALIZED);
  if (state.isNullPointer() || !state.isArray()) return;
  Context &context = Context::getActiveContext();
  checkDeselectTransientAccess(context, *context.getHeap().getArray(state));
}

} // namespace jcvm
