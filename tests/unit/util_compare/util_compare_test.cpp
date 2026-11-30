// Inventory G22 / CRY-23: Util.arrayCompare must not exit at the first
// difference; the time it takes may depend only on the length.
#include "util_array_compare.hpp"

#include <cstdio>
#include <vector>

namespace {
int failures = 0;
void check(bool ok, const char *name) {
  std::printf("TEST:%s %s\n", ok ? "PASS" : "FAIL", name);
  failures += ok ? 0 : 1;
}
struct Counted {
  const std::vector<int> &values;
  int &reads;
  int operator()(jcvm::jshort_t index) const { ++reads; return values[index]; }
};
int compare(const std::vector<int> &left, const std::vector<int> &right, int &reads) {
  reads = 0;
  return jcvm::compareSignedConstantTime(Counted{left, reads}, Counted{right, reads},
                                         static_cast<jcvm::jshort_t>(left.size()));
}
}  // namespace

int main() {
  int reads = 0;
  const std::vector<int> base = {1, 2, 3, 4, 5, 6, 7, 8};
  check(compare(base, base, reads) == 0 && reads == 16, "equal arrays read in full");
  std::vector<int> first = base;
  first[0] = 0;
  check(compare(first, base, reads) == -1 && reads == 16,
        "difference at index 0 still reads every element");
  std::vector<int> last = base;
  last[7] = 9;
  check(compare(last, base, reads) == 1 && reads == 16, "difference at the end");
  std::vector<int> two = base;
  two[1] = 9;  // first difference decides: greater at 1
  two[5] = 0;  // later smaller difference must not win
  check(compare(two, base, reads) == 1, "first difference decides the sign");
  check(compare({-128}, {127}, reads) == -1, "signed byte order");
  check(compare({}, {}, reads) == 0 && reads == 0, "empty range compares equal");
  std::printf("TEST:SUMMARY pass=%d fail=%d\n", 6 - failures, failures);
  return failures == 0 ? 0 : 1;
}
