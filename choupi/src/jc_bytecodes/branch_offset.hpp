#ifndef CHOUPI_BRANCH_OFFSET_HPP
#define CHOUPI_BRANCH_OFFSET_HPP

#include "../jcvm_types/pc_t.hpp"

#include <cstddef>
#include <cstdint>

namespace jcvm::branch_offset {

// Branch operands are signed byte displacements measured from the opcode.
// Callers have already advanced past the opcode and operand, so convert back
// to opcode-relative form using signed arithmetic before subtracting widths.
constexpr int64_t after_operand(const int64_t displacement,
                               const std::size_t operand_size) noexcept {
  return displacement - static_cast<int64_t>(operand_size) - 1;
}

inline int16_t integer_table_entry(pc_t &pc, const int16_t default_offset,
                                   const int32_t low, const int32_t high,
                                   const int32_t index) {
  if (index < low || index > high) {
    return default_offset;
  }
  constexpr int64_t entry_width = sizeof(int16_t);
  pc.updateFromOffset((static_cast<int64_t>(index) - low) * entry_width);
  return pc.getNextShort();
}

} // namespace jcvm::branch_offset

#endif // CHOUPI_BRANCH_OFFSET_HPP
