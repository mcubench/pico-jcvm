#pragma once

#include "types.hpp"

namespace jcvm {

// CRY-23 / inventory G22: Util.arrayCompare reads every element, so its
// running time depends only on the length; the result is the sign of the
// first difference (-1, 0 or 1).
template <typename Left, typename Right>
inline jbyte_t compareSignedConstantTime(Left left, Right right,
                                         const jshort_t length) {
  int result = 0;
  for (jshort_t index = 0; index < length; ++index) {
    const int a = left(index);
    const int b = right(index);
    const int difference = (a > b) - (a < b);
    result += difference & -static_cast<int>(result == 0);
  }
  return static_cast<jbyte_t>(result);
}

} // namespace jcvm
