#ifndef JCVM_NATIVE_THROW_HPP
#define JCVM_NATIVE_THROW_HPP

#include "jc_types/jref_t.hpp"

#include <cstdint>

namespace jcvm {

// Raised by a native method to throw an existing Java exception object from
// the frame of the ROM method that invoked it, exactly as `athrow` would
// (INV-03: the `throwIt` factories are native). The interpreter loop turns it
// into Bytecodes::doThrow. The reference must be a Throwable instance that
// the caller may reference, such as a runtime-owned exception root.
struct NativeJavaThrow {
  jref_t reference;
  // Stack reference owner of `reference` (Stack::kCurrentReferenceOwner by
  // default; a nested run may report kGlobalReferenceOwner).
  uint8_t owner = 0xFF;
};

} // namespace jcvm

#endif
