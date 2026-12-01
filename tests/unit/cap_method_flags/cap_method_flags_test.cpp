// Regression test (G31, CAP/BCV): IS_ABSTRACT_METHOD and IS_EXTENDED_METHOD
// must read the flags of the method their argument points to, also when the
// argument is an expression such as `methods + index`. Before the fix the
// macro cast bound tighter than `+`, so `methods + index` read the byte at
// `methods + 2 * index` (out of bounds, and a wrong abstract/extended verdict
// that let validate_cap_control_flow skip a method).
#include "jc_cap/jc_cap_method.hpp"
#include "jc_cap/jc_cap_class.hpp"

#include <cstdio>
#include <cstdint>

namespace jcvm {
// The macros name `struct jc_cap_method_info` unqualified, as VM code does.
int run_cap_method_flags_test() {
  int failures = 0;
  // Byte 1 is a method header whose flags mark it abstract; byte 2 is not.
  uint8_t methods[8] = {0x00, JC_CAP_METHOD_HEADER_FLAGS_ACC_ABSTRACT << 4,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  const uint8_t *base = methods;
  const unsigned index = 1;
  const bool abstract_ok = IS_ABSTRACT_METHOD(base + index) != 0;
  std::printf("TEST:%s abstract_flag_of_base_plus_index\n",
              abstract_ok ? "PASS" : "FAIL");
  failures += abstract_ok ? 0 : 1;
  methods[1] = JC_CAP_METHOD_HEADER_FLAGS_ACC_EXTENDED << 4;
  const bool extended_ok = IS_EXTENDED_METHOD(base + index) != 0;
  std::printf("TEST:%s extended_flag_of_base_plus_index\n",
              extended_ok ? "PASS" : "FAIL");
  failures += extended_ok ? 0 : 1;
  // IS_INTERFACE has the same cast pattern (G31 follow-up): byte 1 is an
  // interface header, byte 0 and the rest are classes.
  uint8_t classes[8] = {0x00, JC_CAP_CLASS_ACC_INTERFACE << 4,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
  const uint8_t *class_base = classes;
  const bool interface_ok = IS_INTERFACE(class_base + index) != 0 &&
                            IS_CLASS(class_base + 0);
  std::printf("TEST:%s interface_flag_of_base_plus_index sizeof_interface_info=%zu\n",
              interface_ok ? "PASS" : "FAIL", sizeof(jc_cap_interface_info));
  failures += interface_ok ? 0 : 1;
  std::printf("TEST:SUMMARY pass=%d fail=%d\n", 3 - failures, failures);
  return failures == 0 ? 0 : 1;
}
} // namespace jcvm

int main() { return jcvm::run_cap_method_flags_test(); }
