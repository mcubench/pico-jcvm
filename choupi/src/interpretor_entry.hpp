#ifndef JCVM_INTERPRETOR_ENTRY_HPP
#define JCVM_INTERPRETOR_ENTRY_HPP

#include <cstdint>

namespace jcvm {

enum class InterpretorLocalType : uint8_t { Reference, Byte, Short, Int };

struct InterpretorInitialLocal {
  InterpretorLocalType type;
  uint32_t value;
  uint8_t reference_owner = 0xFF;
};

// CAPIN-12 C12-08: the argument words a non-caller-stack entry supplies. An
// Int takes two words; with no typed locals the references are one word each.
inline uint16_t interpretorSuppliedWords(
    const uint8_t reference_count, const InterpretorInitialLocal *locals,
    const uint8_t local_count) noexcept {
  if (locals == nullptr) return reference_count;
  uint16_t words = 0;
  for (uint8_t index = 0; index < local_count; ++index) {
    words += locals[index].type == InterpretorLocalType::Int ? 2 : 1;
  }
  return words;
}

// The entry must fill exactly the method's declared argument slots: frame
// setup clears only the locals after them, so a short entry leaves stale words.
inline bool interpretorEntryFillsArguments(
    const uint8_t declared_nargs, const uint8_t reference_count,
    const InterpretorInitialLocal *locals, const uint8_t local_count) noexcept {
  return interpretorSuppliedWords(reference_count, locals, local_count) ==
         declared_nargs;
}

} // namespace jcvm

#endif
