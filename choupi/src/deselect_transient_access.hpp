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
