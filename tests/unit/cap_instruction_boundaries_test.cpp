#include "../../src/cap_instruction_boundaries.hpp"

#include <array>
#include <chrono>
#include <vector>
#include <cstdio>
#include <cstdint>

int main() {
  bool passed = true;
  unsigned int pass_count = 0;
  unsigned int fail_count = 0;
  const auto check = [&pass_count, &fail_count](bool condition, const char *name) {
    if (condition) {
      ++pass_count;
    } else {
      ++fail_count;
    }
    std::printf("TEST:%s %s\n", condition ? "PASS" : "FAIL", name);
  };

  const uint8_t short_branch[] = {0x70, 0x02, 0x7a};
  check(jcvm::cap_instruction_boundaries::validate_control_flow(
            short_branch, sizeof(short_branch)),
        "short branch to instruction start is accepted");

  const uint8_t branch_into_operand[] = {
      0x00, 0x11, 0x00, 0x00, 0x70, 0xfe};
  check(!jcvm::cap_instruction_boundaries::validate_control_flow(
            branch_into_operand, sizeof(branch_into_operand)),
        "short branch into push operand is rejected");

  const uint8_t branch_outside[] = {0x70, 0x01};
  check(!jcvm::cap_instruction_boundaries::validate_control_flow(
            branch_outside, sizeof(branch_outside)),
        "branch to method end is rejected");

  const uint8_t wide_branch[] = {0xa8, 0x00, 0x03, 0x7a};
  check(jcvm::cap_instruction_boundaries::validate_control_flow(
            wide_branch, sizeof(wide_branch)),
        "wide branch to instruction start is accepted");

  const uint8_t wide_branch_into_operand[] = {
      0x11, 0x00, 0x00, 0xa8, 0xff, 0xfe};
  check(!jcvm::cap_instruction_boundaries::validate_control_flow(
            wide_branch_into_operand, sizeof(wide_branch_into_operand)),
        "wide branch into push operand is rejected");

  // jsr +4; return; astore_0; ret 0
  const uint8_t forward_jsr[] = {0x71, 0x00, 0x04, 0x7a, 0x2b, 0x72, 0x00};
  check(jcvm::cap_instruction_boundaries::validate_control_flow(
            forward_jsr, sizeof(forward_jsr)),
        "forward jsr accepts a signed 16-bit displacement");
  std::size_t jsr_width = 0;
  check(jcvm::cap_instruction_boundaries::instruction_width(
            forward_jsr, sizeof(forward_jsr), 0, jsr_width) &&
            jsr_width == 3,
        "instruction after jsr starts three bytes later");

  // goto +5; astore_0; ret 0; jsr -3; return
  const uint8_t backward_jsr[] = {
      0x70, 0x05, 0x2b, 0x72, 0x00, 0x71, 0xff, 0xfd, 0x7a};
  check(jcvm::cap_instruction_boundaries::validate_control_flow(
            backward_jsr, sizeof(backward_jsr)),
        "backward jsr accepts a signed 16-bit displacement");

  const uint8_t valid_stableswitch[] = {
      0x73, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x7a};
  check(jcvm::cap_instruction_boundaries::validate_control_flow(
            valid_stableswitch, sizeof(valid_stableswitch)),
        "all stable-switch destinations are checked");

  // Two cases at each signed integer limit, with distinct case and default targets.
  const uint8_t min_itableswitch[] = {
      0x74, 0x00, 0x11, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x01,
      0x00, 0x0f, 0x00, 0x10, 0x7a, 0x7a, 0x7a};
  const uint8_t max_itableswitch[] = {
      0x74, 0x00, 0x11, 0x7f, 0xff, 0xff, 0xfe, 0x7f, 0xff, 0xff, 0xff,
      0x00, 0x0f, 0x00, 0x10, 0x7a, 0x7a, 0x7a};
  check(jcvm::cap_instruction_boundaries::validate_control_flow(
            min_itableswitch, sizeof(min_itableswitch)),
        "integer table switch accepts cases starting at INT32_MIN");
  check(jcvm::cap_instruction_boundaries::validate_control_flow(
            max_itableswitch, sizeof(max_itableswitch)),
        "integer table switch accepts cases ending at INT32_MAX");
  std::size_t int_switch_width = 0;
  check(jcvm::cap_instruction_boundaries::instruction_width(
            max_itableswitch, sizeof(max_itableswitch), 0, int_switch_width) &&
            int_switch_width == 15,
        "integer table switch consumes its 11-byte header and two entries");
  for (const std::size_t size : {std::size_t{10}, std::size_t{14}}) {
    check(!jcvm::cap_instruction_boundaries::instruction_width(
              max_itableswitch, size, 0, int_switch_width),
          size == 10 ? "integer table switch rejects a truncated header"
                     : "integer table switch rejects a truncated entry");
  }

  const uint8_t switch_into_operand[] = {
      0x73, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x7a};
  check(!jcvm::cap_instruction_boundaries::validate_control_flow(
            switch_into_operand, sizeof(switch_into_operand)),
        "stable-switch default into operand is rejected");

  const uint8_t valid_slookupswitch[] = {
      0x75, 0x00, 0x09, 0x00, 0x01, 0x00, 0x00, 0x00, 0x09, 0x7a};
  check(jcvm::cap_instruction_boundaries::validate_control_flow(
            valid_slookupswitch, sizeof(valid_slookupswitch)),
        "short lookup-switch default and case are checked");

  const uint8_t truncated_push[] = {0x11, 0x00};
  check(!jcvm::cap_instruction_boundaries::validate_control_flow(
            truncated_push, sizeof(truncated_push)),
        "truncated fixed-width instruction is rejected");

  const uint8_t type_test_instruction[] = {0x94, 0x00, 0x00, 0x00};
  std::size_t type_test_width = 0;
  check(jcvm::cap_instruction_boundaries::instruction_width(
            type_test_instruction, sizeof(type_test_instruction), 0,
            type_test_width) &&
            type_test_width == sizeof(type_test_instruction),
        "checkcast includes atype and constant-pool operands");

  const uint8_t malformed_switch[] = {0x73, 0, 0, 0, 2, 0, 1, 0, 0, 0};
  check(!jcvm::cap_instruction_boundaries::validate_control_flow(
            malformed_switch, sizeof(malformed_switch)),
        "malformed switch range is rejected");

  // BCV-04: the last instruction must not continue past the body.
  const uint8_t falls_off_end[] = {0x00};
  check(!jcvm::cap_instruction_boundaries::validate_control_flow(
            falls_off_end, sizeof(falls_off_end)),
        "body ending in nop falls off the end and is rejected");
  const uint8_t conditional_at_end[] = {0x60, 0x00};  // ifeq to itself
  check(!jcvm::cap_instruction_boundaries::validate_control_flow(
            conditional_at_end, sizeof(conditional_at_end)),
        "body ending in a conditional branch is rejected");
  const uint8_t ends_in_athrow[] = {0x01, 0x93};  // aconst_null; athrow
  check(jcvm::cap_instruction_boundaries::validate_control_flow(
            ends_in_athrow, sizeof(ends_in_athrow)),
        "body ending in athrow is accepted");

  const uint8_t unknown_opcode[] = {0xb9};
  check(!jcvm::cap_instruction_boundaries::validate_control_flow(
            unknown_opcode, sizeof(unknown_opcode)),
        "unknown opcode is rejected");

  uint32_t random = 0x8f31a5c7u;
  constexpr std::size_t fuzz_inputs = 100000;
  constexpr std::size_t fuzz_size = 32;
  for (std::size_t input = 0; input < fuzz_inputs; ++input) {
    std::array<uint8_t, fuzz_size> bytes{};
    for (auto &byte : bytes) {
      random ^= random << 13;
      random ^= random >> 17;
      random ^= random << 5;
      byte = static_cast<uint8_t>(random >> 24);
    }
    const std::size_t size = input % (fuzz_size + 1);
    (void)jcvm::cap_instruction_boundaries::validate_control_flow(
        bytes.data(), size);
    for (std::size_t offset = 0; offset < size; ++offset) {
      std::size_t width = 0;
      if (jcvm::cap_instruction_boundaries::instruction_width(
              bytes.data(), size, offset, width)) {
        if (width == 0 || width > size - offset) passed = false;
      }
      (void)jcvm::cap_instruction_boundaries::is_instruction_start(
          bytes.data(), size, offset);
    }
  }
  check(passed, "100000 deterministic malformed bytecode inputs stay bounded");
  std::printf("FUZZ:SUMMARY inputs=%zu max_bytes=%zu\n", fuzz_inputs,
              fuzz_size);

  {
    // G4 review F1: one body of 10,900 goto_w to its final return. The old
    // per-target re-decode took ~220 ms on the host (tens of seconds on the
    // Pico, past the watchdog); the bitmap pass is linear.
    const std::size_t count = 10900;
    std::vector<uint8_t> body(count * 3 + 1);
    for (std::size_t i = 0; i < count; ++i) {
      const std::size_t displacement = (count - i) * 3;
      body[i * 3] = 0xa8;
      body[i * 3 + 1] = static_cast<uint8_t>(displacement >> 8);
      body[i * 3 + 2] = static_cast<uint8_t>(displacement);
    }
    body.back() = 0x7a;
    const auto start = std::chrono::steady_clock::now();
    const bool accepted = jcvm::cap_instruction_boundaries::validate_control_flow(
        body.data(), body.size());
    const auto elapsed = std::chrono::steady_clock::now() - start;
    check(accepted, "large all-branch body is accepted");
    check(elapsed < std::chrono::milliseconds(50),
          "large all-branch body validates in linear time");
  }
  std::printf("TEST:SUMMARY pass=%u fail=%u\n", pass_count, fail_count);
  return fail_count == 0 ? 0 : 1;
}
