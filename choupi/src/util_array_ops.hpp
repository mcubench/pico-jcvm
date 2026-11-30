#pragma once

#include "jc_types/jc_array.hpp"
#include "types.hpp"

namespace jcvm {

// Byte-array Util operations shared by the external-call intercept
// (bc_invoke.cpp) and the ROM natives (inventory G22). Ranges are checked in
// full before anything is read or written; null and element-type checks are
// the caller's.
jbyte_t utilArrayCompare(JC_Array &source, jshort_t source_offset,
                         JC_Array &destination, jshort_t destination_offset,
                         jshort_t length);
jshort_t utilArrayCopyNonAtomic(JC_Array &source, jshort_t source_offset,
                                JC_Array &destination,
                                jshort_t destination_offset, jshort_t length);
jshort_t utilArrayFillNonAtomic(JC_Array &array, jshort_t offset,
                                jshort_t length, jbyte_t value);

} // namespace jcvm
