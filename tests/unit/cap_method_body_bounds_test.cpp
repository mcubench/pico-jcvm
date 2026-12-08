#include "../../src/cap_method_body_bounds.hpp"

#include <cstdio>
#include <vector>

int main() {
  bool passed = true;
  unsigned int count = 0;
  const auto check = [&passed, &count](bool condition, const char *name) {
    ++count;
    std::printf("TEST:%s %s\n", condition ? "PASS" : "FAIL", name);
    passed = passed && condition;
  };

  // One class descriptor with one method record, followed by the required
  // zero-entry constant-pool-types count. Offset 1 is the method header.
  const uint8_t normal_descriptor[] = {
      1,                         // class_count
      0, 0, 0, 0, 0, 0, 0, 0, 1, // class header: one method
      0, 0, 0, 1,                // token, flags, method offset
      0, 0,                      // type offset
      0, 3,                      // bytecode_count
      0, 0, 0, 0,                // exception handler fields
      0, 0};                     // constant_pool_count
  const uint8_t normal_methods[] = {0x00, 0x00, 0x11, 0x22, 0x33, 0x44};
  jcvm::cap_method_body_bounds::Range range{};
  check(jcvm::cap_method_body_bounds::find(
            normal_descriptor, sizeof(normal_descriptor), normal_methods,
            sizeof(normal_methods), 0, 1, range) &&
            range.begin == 2 && range.end == 5,
        "normal method descriptor yields exact bytecode range");

  check(!jcvm::cap_method_body_bounds::find(
            normal_descriptor, sizeof(normal_descriptor), normal_methods,
            sizeof(normal_methods), 0, 2, range),
        "unlisted method offset is rejected");

  const uint8_t extended_descriptor[] = {
      1,                         // class_count
      0, 0, 0, 0, 0, 0, 0, 0, 1, // class header: one method
      0, 0, 0, 1,                // token, flags, method offset
      0, 0,                      // type offset
      0, 1,                      // bytecode_count
      0, 0, 0, 0,                // exception handler fields
      0, 0};                     // constant_pool_count
  const uint8_t extended_methods[] = {0x80, 0, 0, 0, 0x55};
  check(jcvm::cap_method_body_bounds::find(
            extended_descriptor, sizeof(extended_descriptor),
            extended_methods, sizeof(extended_methods), 0, 1, range) &&
            range.begin == 4 && range.end == 5,
        "extended method header yields exact bytecode range");

  check(!jcvm::cap_method_body_bounds::find(
            normal_descriptor, sizeof(normal_descriptor), normal_methods,
            4, 0, 1, range),
        "descriptor bytecode count beyond Method bytes is rejected");

  const uint8_t overlapping_descriptor[] = {
      1,                         // class_count
      0, 0, 0, 0, 0, 0, 0, 0, 2, // class header: two methods
      0, 0, 0, 1,                // first method offset
      0, 0, 0, 4,                // type offset, bytecode_count
      0, 0, 0, 0,                // exception handler fields
      0, 0, 0, 6,                // second method offset
      0, 0, 0, 1,                // type offset, bytecode_count
      0, 0, 0, 0,                // exception handler fields
      0, 0};                     // constant_pool_count
  const uint8_t overlapping_methods[] = {
      0, 0, 0x11, 0x22, 0x33, 0, 0, 0x44};
  check(jcvm::cap_method_body_bounds::find(
            overlapping_descriptor, sizeof(overlapping_descriptor),
            overlapping_methods, sizeof(overlapping_methods), 0, 1, range) &&
            range.begin == 2 && range.end == 5,
        "method body is clamped to the next descriptor method");
  check(!jcvm::cap_method_body_bounds::find(
            normal_descriptor, sizeof(normal_descriptor) - 3, normal_methods,
            sizeof(normal_methods), 0, 1, range),
        "truncated descriptor method record is rejected");
  check(!jcvm::cap_method_body_bounds::find(
            normal_descriptor, sizeof(normal_descriptor), normal_methods,
            sizeof(normal_methods), 8, 8, range),
        "method offset inside exception-handler table is rejected");

  const uint8_t descriptor_free_methods[] = {
      0x00, 0x00, 0x11, 0x22, 0x33, 0x00, 0x00, 0x44};
  const auto two_method_offsets = [](const auto &visit) {
    return visit(9) && visit(14);
  };
  check(jcvm::cap_method_body_bounds::find_from_offsets(
            descriptor_free_methods, sizeof(descriptor_free_methods), 8, 9,
            two_method_offsets, range) &&
            range.begin == 2 && range.end == 5,
        "descriptor-free method stops at next structural method entry");
  check(jcvm::cap_method_body_bounds::find_from_offsets(
            descriptor_free_methods, sizeof(descriptor_free_methods), 8, 14,
            two_method_offsets, range) &&
            range.begin == 7 && range.end == 8,
        "last descriptor-free method stops at Method component end");

  const auto missing_current = [](const auto &visit) {
    return visit(14);
  };
  check(!jcvm::cap_method_body_bounds::find_from_offsets(
            descriptor_free_methods, sizeof(descriptor_free_methods), 8, 9,
            missing_current, range),
        "descriptor-free unlisted current method is rejected");
  const auto bad_offset = [](const auto &visit) {
    return visit(9) && visit(16);
  };
  check(!jcvm::cap_method_body_bounds::find_from_offsets(
            descriptor_free_methods, sizeof(descriptor_free_methods), 8, 9,
            bad_offset, range),
        "descriptor-free out-of-component method entry is rejected");

  // REV6-D12: the one-pass table must answer exactly as find() does for every
  // offset, including duplicates, overlaps, zero counts and bad records.
  {
    unsigned int state = 12345, mismatches = 0, comparisons = 0;
    const auto next = [&state](unsigned int n) {
      state = state * 1664525u + 1013904223u;
      return (state >> 8) % n;
    };
    for (int round = 0; round < 300; ++round) {
      const unsigned int methods_size = 4 + next(40);
      std::vector<uint8_t> methods(methods_size);
      for (auto &b : methods) b = next(5) == 0 ? 0x80 : 0x00;
      const unsigned int records = next(8);
      std::vector<uint8_t> descriptor{1, 0, 0, 0, 0, 0, 0, 0,
                                      static_cast<uint8_t>(records)};
      for (unsigned int r = 0; r < records; ++r) {
        const unsigned int offset = next(methods_size + 3);
        const unsigned int count = next(8);
        const uint8_t record[12] = {0, 0, uint8_t(offset >> 8), uint8_t(offset),
                                    0, 0, 0, uint8_t(count), 0, 0, 0, 0};
        descriptor.insert(descriptor.end(), record, record + 12);
      }
      if (next(10) == 0) descriptor.resize(descriptor.size() / 2);
      const std::size_t handlers = next(3);
      std::vector<jcvm::cap_method_body_bounds::Entry> table;
      const bool built = jcvm::cap_method_body_bounds::build_table(
          descriptor.data(), descriptor.size(), methods.size(), handlers, table);
      for (unsigned int offset = 0; offset < methods_size + 4; ++offset) {
        jcvm::cap_method_body_bounds::Range a{}, b{};
        const bool expect = jcvm::cap_method_body_bounds::find(
            descriptor.data(), descriptor.size(), methods.data(),
            methods.size(), handlers, static_cast<uint16_t>(offset), a);
        const bool got = built && jcvm::cap_method_body_bounds::lookup(
            table, methods.data(), methods.size(), handlers,
            static_cast<uint16_t>(offset), b);
        ++comparisons;
        if (expect != got || (expect && (a.begin != b.begin || a.end != b.end)))
          ++mismatches;
      }
    }
    std::printf("compared %u offsets\n", comparisons);
    check(mismatches == 0, "descriptor table lookup matches find() for every offset");
  }

  std::printf("TEST:SUMMARY pass=%u fail=%u\n", passed ? count : 0,
              passed ? 0 : 1);
  return passed ? 0 : 1;
}
