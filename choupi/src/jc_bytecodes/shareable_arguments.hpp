/*
** The MIT License (MIT)
**
** Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
**
** Permission is hereby granted, free of charge, to any person obtaining a copy
** of this software and associated documentation files (the "Software"), to deal
** in the Software without restriction, including without limitation the rights
** to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
** copies of the Software, and to permit persons to whom the Software is
** furnished to do so, subject to the following conditions:
**
** The above copyright notice and this permission notice shall be included in
** all copies or substantial portions of the Software.
**
** THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
** IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
** FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
*/

#ifndef JCVM_SHAREABLE_ARGUMENTS_HPP
#define JCVM_SHAREABLE_ARGUMENTS_HPP

#include "../interpretor.hpp"
#include "../stack.hpp"
#include <array>

namespace jcvm {

// Descriptor is optional in an uploaded CAP. With no Descriptor component, a
// receiver-only call can still be marshalled safely; explicit parameters need
// type information to preserve the cross-context reference firewall.
inline bool buildShareableReceiverOnlyInitialLocals(
    const uint8_t argument_word_count, const jref_t server_reference,
    std::array<InterpretorInitialLocal, 255> &initial_locals,
    uint8_t &initial_local_count) {
  if (argument_word_count != 1 || server_reference.isNullPointer()) {
    return false;
  }
  initial_locals[0] = {InterpretorLocalType::Reference,
                       server_reference.compact()};
  initial_local_count = 1;
  return true;
}

// C12-09 (2026-12-18): a reference that crosses back into the context of its
// owning package is that context's own reference, so it arrives tagged
// current, as the SIO return path already does for a caller-owned result.
// Otherwise a library frame in that context normalised the explicit owner and
// a field load of the same array (tagged current) differently, and if_acmp
// saw one array as two. Other owners keep their explicit tag.
inline uint8_t ownerSeenByTarget(const uint8_t owner,
                                 const uint8_t target_package_id) {
  if (target_package_id != Stack::kCurrentReferenceOwner &&
      target_package_id != Stack::kGlobalReferenceOwner &&
      owner == target_package_id) {
    return Stack::kCurrentReferenceOwner;
  }
  return owner;
}

// Marshal a descriptor-free call from runtime operand type tags. One-word
// primitive values and int pairs retain their widths. Reference words carry
// their original owner so the receiving context can reject later access
// without resolving the handle in a different heap. Unknown words fail closed.
inline bool buildShareableTaggedInitialLocals(
    const uint8_t argument_word_count, const jref_t server_reference,
    Stack &caller_stack,
    std::array<InterpretorInitialLocal, 255> &initial_locals,
    uint8_t &initial_local_count,
    const uint8_t caller_package_id = 0xff,
    const uint8_t target_package_id = 0xff) {
  if (argument_word_count == 0 || server_reference.isNullPointer()) {
    return false;
  }
  initial_locals[0] = {InterpretorLocalType::Reference,
                       server_reference.compact()};
  initial_local_count = 1;

  uint16_t word_index = 1;
  while (word_index < argument_word_count) {
    if (initial_local_count == initial_locals.size()) return false;
    const uint16_t stack_position =
        static_cast<uint16_t>(argument_word_count - word_index);
    const auto kind = caller_stack.get_Pushed_ValueKind(stack_position);
    switch (kind) {
    case Stack::ValueKind::Primitive:
      initial_locals[initial_local_count++] = {
          InterpretorLocalType::Short,
          static_cast<uint32_t>(static_cast<int16_t>(
              caller_stack.get_Pushed_Element(stack_position).compact()))};
      ++word_index;
      break;
    case Stack::ValueKind::Reference: {
      const auto reference_value =
          caller_stack.get_Pushed_ReferenceValue(stack_position);
      const jref_t reference = reference_value.reference;
      initial_locals[initial_local_count++] = {
          InterpretorLocalType::Reference, reference.compact()};
      const uint8_t owner = reference_value.owner;
      if (!reference.isNullPointer() && !reference.isGlobalArray() &&
          !reference.isGlobalInstance() &&
          owner == Stack::kCurrentReferenceOwner) {
        if (caller_package_id == Stack::kCurrentReferenceOwner ||
            caller_package_id == Stack::kGlobalReferenceOwner) {
          return false;
        }
        initial_locals[initial_local_count - 1].reference_owner =
            caller_package_id;
      } else {
        initial_locals[initial_local_count - 1].reference_owner =
            ownerSeenByTarget(owner, target_package_id);
      }
      ++word_index;
      break;
    }
    case Stack::ValueKind::IntLowWord: {
#ifdef JCVM_INT_SUPPORTED
      if (word_index + 1 >= argument_word_count ||
          caller_stack.get_Pushed_ValueKind(
              static_cast<uint16_t>(stack_position - 1)) !=
              Stack::ValueKind::IntHighWord) {
        return false;
      }
      const uint16_t low = caller_stack
                               .get_Pushed_Element(stack_position)
                               .compact();
      const uint16_t high = caller_stack
                                .get_Pushed_Element(
                                    static_cast<uint16_t>(stack_position - 1))
                                .compact();
      initial_locals[initial_local_count++] = {
          InterpretorLocalType::Int,
          static_cast<uint32_t>(SHORTS_TO_INT(high, low))};
      word_index = static_cast<uint16_t>(word_index + 2);
      break;
#else
      return false;
#endif
    }
    case Stack::ValueKind::IntHighWord:
    case Stack::ValueKind::ReturnAddress:
      return false;
    case Stack::ValueKind::Unknown:
      return false;
    }
  }
  return true;
}

// Convert a CAP Descriptor method signature and the caller's operand words
// into initial locals for a nested Shareable method call. Caller words remain
// untouched. Private references cross as raw words plus explicit source-owner
// metadata; subsequent accesses in the receiving context fail closed.
inline bool buildShareableInitialLocals(
    const uint8_t *signature_nibbles, const uint8_t signature_nibble_count,
    const uint8_t argument_word_count, const jref_t server_reference,
    Stack &caller_stack,
    std::array<InterpretorInitialLocal, 255> &initial_locals,
    uint8_t &initial_local_count,
    const uint8_t caller_package_id = 0xff,
    uint8_t *declared_return_type = nullptr,
    const uint8_t target_package_id = 0xff) {
  if (signature_nibbles == nullptr || signature_nibble_count == 0 ||
      argument_word_count == 0) {
    return false;
  }

  initial_local_count = 1;
  initial_locals[0] = {InterpretorLocalType::Reference,
                       server_reference.compact()};
  uint16_t signature_cursor = 0;
  uint16_t argument_word_index = 1; // word zero is the receiver.
  uint16_t expected_argument_words = 1;
  bool found_return_type = false;
  const auto caller_word = [&caller_stack, argument_word_count](
                               const uint16_t position) {
    return caller_stack
        .get_Pushed_Element(
            static_cast<uint16_t>(argument_word_count - position))
        .compact();
  };

  // Numeric parameters must come from primitive words (REV6-D11); a reference
  // word is not converted into a number.
  const auto caller_kind = [&caller_stack, argument_word_count](
                               const uint16_t position) {
    return caller_stack.get_Pushed_ValueKind(
        static_cast<uint16_t>(argument_word_count - position));
  };

  while (signature_cursor < signature_nibble_count) {
    const uint8_t type = signature_nibbles[signature_cursor++];
    if (type == 0x06 || type == 0x0e) {
      if (signature_nibble_count - signature_cursor < 4) return false;
      signature_cursor = static_cast<uint16_t>(signature_cursor + 4);
    }
    if (signature_cursor == signature_nibble_count) {
      found_return_type = true;
      if (declared_return_type != nullptr) *declared_return_type = type;
      break;
    }
    if (initial_local_count == initial_locals.size() ||
        argument_word_index >= argument_word_count) {
      return false;
    }

    switch (type) {
    case 0x02: // boolean
    case 0x03: // byte
      if (caller_kind(argument_word_index) != Stack::ValueKind::Primitive) {
        return false;
      }
      initial_locals[initial_local_count++] = {
          InterpretorLocalType::Byte,
          static_cast<uint32_t>(static_cast<int8_t>(
              caller_word(argument_word_index)))};
      ++argument_word_index;
      ++expected_argument_words;
      break;
    case 0x04: // short
      if (caller_kind(argument_word_index) != Stack::ValueKind::Primitive) {
        return false;
      }
      initial_locals[initial_local_count++] = {
          InterpretorLocalType::Short,
          static_cast<uint32_t>(static_cast<uint16_t>(
              caller_word(argument_word_index)))};
      ++argument_word_index;
      ++expected_argument_words;
      break;
    case 0x05: { // int occupies two stack words and two local slots.
#ifdef JCVM_INT_SUPPORTED
      if (static_cast<uint16_t>(argument_word_index + 1) >=
          argument_word_count) {
        return false;
      }
      if (caller_kind(argument_word_index) != Stack::ValueKind::IntLowWord ||
          caller_kind(static_cast<uint16_t>(argument_word_index + 1)) !=
              Stack::ValueKind::IntHighWord) {
        return false;
      }
      const uint16_t low_word = caller_word(argument_word_index);
      const uint16_t high_word =
          caller_word(static_cast<uint16_t>(argument_word_index + 1));
      initial_locals[initial_local_count++] = {
          InterpretorLocalType::Int,
          static_cast<uint32_t>(SHORTS_TO_INT(high_word, low_word))};
      argument_word_index = static_cast<uint16_t>(argument_word_index + 2);
      expected_argument_words =
          static_cast<uint16_t>(expected_argument_words + 2);
#else
      return false;
#endif
      break;
    }
    case 0x06: // object reference
    case 0x0a: // boolean[]
    case 0x0b: // byte[]
    case 0x0c: // short[]
    case 0x0d: // int[]
    case 0x0e: { // reference[]
      const uint16_t stack_position = static_cast<uint16_t>(
          argument_word_count - argument_word_index);
      const auto reference_value =
          caller_stack.get_Pushed_ReferenceValue(stack_position);
      const jref_t reference = reference_value.reference;
      const bool expected_array = type != 0x06;
      if (!reference.isNullPointer() && expected_array &&
          !reference.isArray()) {
        return false;
      }
      initial_locals[initial_local_count++] = {
          InterpretorLocalType::Reference, reference.compact()};
      const uint8_t owner = reference_value.owner;
      if (!reference.isNullPointer() && !reference.isGlobalArray() &&
          !reference.isGlobalInstance() &&
          owner == Stack::kCurrentReferenceOwner) {
        if (caller_package_id == Stack::kCurrentReferenceOwner ||
            caller_package_id == Stack::kGlobalReferenceOwner) {
          return false;
        }
        initial_locals[initial_local_count - 1].reference_owner =
            caller_package_id;
      } else {
        initial_locals[initial_local_count - 1].reference_owner =
            ownerSeenByTarget(owner, target_package_id);
      }
      ++argument_word_index;
      ++expected_argument_words;
      break;
    }
    default:
      return false;
    }
  }

  return found_return_type && expected_argument_words == argument_word_count &&
         argument_word_index == argument_word_count;
}

// N4 (RTK-H05): whether the server's actual return kind is the one its
// Descriptor signature declares (last type nibble).
inline bool sioReturnMatchesDeclared(const uint8_t declared_nibble,
                                     const Stack::ReturnKind actual) noexcept {
  switch (declared_nibble) {
  case 0x01: return actual == Stack::ReturnKind::Void;
  case 0x02:
  case 0x03:
  case 0x04: return actual == Stack::ReturnKind::Short;
  case 0x05: return actual == Stack::ReturnKind::Int;
  case 0x06:
  case 0x0a:
  case 0x0b:
  case 0x0c:
  case 0x0d:
  case 0x0e: return actual == Stack::ReturnKind::Reference;
  default: return false;
  }
}

} // namespace jcvm

#endif // JCVM_SHAREABLE_ARGUMENTS_HPP
