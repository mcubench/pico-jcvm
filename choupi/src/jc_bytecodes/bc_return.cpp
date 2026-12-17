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
** FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
** AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
** LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
** OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
** THE SOFTWARE.
**
** Author:
**   - Guillaume Bouffard <guillaume.bouffard@ssi.gouv.fr>
*/

#include "../debug.hpp"
#include "../context.hpp"
#include "../stack.hpp"
#include "../exceptions.hpp"
#include "../jc_handlers/flashmemory.hpp"
#include "../jc_handlers/jc_method.hpp"
#include "../jc_handlers/package.hpp"
#include "bytecodes.hpp"

namespace jcvm {

namespace {
// B2 (BCV-18): return type of the executing uploaded method as declared in
// the Descriptor, read from the last signature nibble. Unknown when the CAP
// has no Descriptor or does not list the method; such CAPs rely on the typed
// pops. The Descriptor's accepted type-offset base is recorded by the loader.
enum class DeclaredReturn : uint8_t { Unknown, Void, Short, Int, Reference };

DeclaredReturn declaredReturnAt(const uint8_t *descriptor_end,
                                const uint8_t *types, const uint16_t offset) {
  if (offset >= static_cast<size_t>(descriptor_end - types)) {
    return DeclaredReturn::Unknown;
  }
  const uint8_t *signature = types + offset;
  const size_t nibble_count = signature[0];
  if (nibble_count == 0 ||
      (nibble_count + 1) / 2 > static_cast<size_t>(descriptor_end - signature) - 1) {
    return DeclaredReturn::Unknown;
  }
  uint8_t type = 0;
  for (size_t index = 0; index < nibble_count;) {
    const uint8_t packed = signature[1 + index / 2];
    type = (index & 1) == 0 ? packed >> 4 : packed & 0x0f;
    ++index;
    if (type == 0x06 || type == 0x0e) index += 4; // class reference follows
  }
  switch (type) {
  case 0x01: return DeclaredReturn::Void;
  case 0x02:
  case 0x03:
  case 0x04: return DeclaredReturn::Short;
  case 0x05: return DeclaredReturn::Int;
  case 0x06:
  case 0x0a:
  case 0x0b:
  case 0x0c:
  case 0x0d:
  case 0x0e: return DeclaredReturn::Reference;
  default: return DeclaredReturn::Unknown;
  }
}

DeclaredReturn declaredReturn(Context &context, const Frame &frame) {
  const Package package = context.getCurrentPackage();
  if (!FlashMemory_Handler::isDynamicPackageID(package.getPackageID())) {
    return DeclaredReturn::Unknown;
  }
  const auto *descriptor = package.getCap().getDescriptor();
  const auto *method_component = package.getCap().getMethod();
  if (descriptor == nullptr || method_component == nullptr) {
    return DeclaredReturn::Unknown;
  }
  const auto methods = method_component->methods();
  const uint8_t *entry = frame.getMethodStartPC();
  if (entry < methods.data() + 2 ||
      entry >= methods.data() + methods.size()) {
    return DeclaredReturn::Unknown;
  }
  // The first bytecode follows the method_info header: 2 bytes, or 4 when the
  // extended flag (0x80 in the first byte) is set. entry - 2 is the nargs byte of
  // an extended header, so only the Descriptor can tell the two apart: try both
  // header starts and keep the one it lists.
  const auto lookup = [&](const uint8_t *header, bool &found) {
    // Descriptor offsets include the exception-handler table and start at one.
    const uint16_t method_offset = static_cast<uint16_t>(
        1 + method_component->handler_count * sizeof(jc_cap_exception_handler_info) +
        (header - methods.data()));

    const auto *bytes = reinterpret_cast<const uint8_t *>(descriptor);
    const uint8_t *end = bytes + 3 + NTOHS(descriptor->size);
    const uint8_t *cursor = descriptor->data;
    uint16_t type_offset = 0;
    for (uint8_t class_index = 0; class_index < descriptor->class_count;
         ++class_index) {
      if (cursor + sizeof(jc_cap_class_descriptor_info) > end) {
        return DeclaredReturn::Unknown;
      }
      const auto *record =
          reinterpret_cast<const jc_cap_class_descriptor_info *>(cursor);
      const auto record_methods = record->methods();
      for (uint16_t index = 0; index < record_methods.size(); ++index) {
        if (NTOHS(record_methods.at(index).method_offset) == method_offset) {
          type_offset = NTOHS(record_methods.at(index).type_offset);
          found = true; // out parameter of the lambda
        }
      }
      const size_t record_size =
          sizeof(jc_cap_class_descriptor_info) +
          static_cast<size_t>(record->interface_count) * sizeof(jc_cap_class_ref) +
          NTOHS(record->field_count) * sizeof(jc_cap_field_descriptor_info) +
          NTOHS(record->method_count) * sizeof(jc_cap_method_descriptor_info);
      if (record_size > static_cast<size_t>(end - cursor)) {
        return DeclaredReturn::Unknown;
      }
      cursor += record_size;
    }
    if (!found || end - cursor < 2) return DeclaredReturn::Unknown;
    const uint8_t type_offset_base = package.getCap().getDescriptorTypeOffsetBase();
    if (type_offset_base <= 2) {
      return declaredReturnAt(end, cursor + type_offset_base, type_offset);
    }
    const DeclaredReturn from_info = declaredReturnAt(end, cursor, type_offset);
    const DeclaredReturn from_table = declaredReturnAt(end, cursor + 2, type_offset);
    return from_info == from_table ? from_info : DeclaredReturn::Unknown;
  };
  DeclaredReturn result = DeclaredReturn::Unknown;
  bool matched = false;
  for (const uint8_t header_size : {static_cast<uint8_t>(2), static_cast<uint8_t>(4)}) {
    if (entry < methods.data() + header_size) continue;
    const uint8_t *header = entry - header_size;
    if (((header[0] & 0x80) != 0) != (header_size == 4)) continue;
    bool found = false;
    const DeclaredReturn kind = lookup(header, found);
    if (!found) continue;
    if (matched) return DeclaredReturn::Unknown; // both starts are listed
    matched = true;
    result = kind;
  }
  return result;
}

void requireDeclaredReturn(Context &context, const DeclaredReturn kind) {
  const DeclaredReturn declared =
      declaredReturn(context, context.getStack().getCurrentFrame());
  if (declared != DeclaredReturn::Unknown && declared != kind) {
    throw Exceptions::SecurityException;
  }
}
} // namespace

/**
 * Return reference from method
 *
 * Format:
 *   areturn
 *
 * Forms:
 *   areturn = 119 (0x77)
 *
 * Stack:
 *   ..., objectref -> [empty]
 *
 * Description:
 *
 *   The objectref must be of type reference. The objectref is popped from
 *   the operand stack of the current frame (§3.5 Frames) and pushed onto the
 *   operand stack of the frame of the invoker. Any other values on the
 *   operand stack of the current method are discarded.
 *
 *   The virtual machine then reinstates the frame of the invoker and
 *   returns control to the invoker.
 *
 */
void Bytecodes::bc_areturn() {
  Stack::ReferenceValue returned_value;
  Stack &stack = this->context.getStack();

  TRACE_JCVM_DEBUG("ARETURN");

  requireDeclaredReturn(context, DeclaredReturn::Reference);

  returned_value = stack.pop_ReferenceValue();
  stack.recordMethodReturn(Stack::ReturnKind::Reference);

  const bool root_frame = stack.frameDepth() <= this->exception_boundary_depth + 1u;
  stack.pop_Frame();

  if (root_frame) {
    stack.setRootReferenceReturnValue(returned_value);
  } else {
    stack.push_Reference(returned_value.reference, returned_value.owner);
  }
  return;
}

/**
 * Return short from method
 *
 * Format:
 *   sreturn
 *
 * Forms:
 *   sreturn = 120 (0x78)
 *
 * Stack:
 *   ..., value -> [empty]
 *
 * Description:
 *
 *   The value must be of type short. It is popped from the operand stack of
 *   the current frame (§3.5 Frames) and pushed onto the operand stack of
 *   the frame of the invoker. Any other values on the operand stack of the
 *   current method are discarded.
 *
 *   The virtual machine then reinstates the frame of the invoker and
 *   returns control to the invoker.
 *
 */
void Bytecodes::bc_sreturn() {
  jshort_t returned_value;
  Stack &stack = this->context.getStack();

  TRACE_JCVM_DEBUG("SRETURN");

  requireDeclaredReturn(context, DeclaredReturn::Short);

  returned_value = stack.pop_Short();
  stack.recordMethodReturn(Stack::ReturnKind::Short);

  const auto sensitive_return = stack.getCurrentFrame().getSensitiveReturn();
  if (sensitive_return == Frame::SensitiveReturn::Short) {
    context.setSensitiveResultShort(returned_value);
  } else if (sensitive_return == Frame::SensitiveReturn::Boolean) {
    context.setSensitiveResultBoolean(returned_value != 0);
  }

  const bool root_frame = stack.frameDepth() <= this->exception_boundary_depth + 1u;
  stack.pop_Frame();

  if (root_frame) {
    stack.setRootReturnValue(static_cast<uint16_t>(returned_value),
                             Stack::ReturnKind::Short);
  } else {
    stack.push_Short(returned_value);
  }

  return;
}

#ifdef JCVM_INT_SUPPORTED
/**
 * Return int from method
 *
 * Format:
 *   ireturn
 *
 * Forms:
 *   ireturn = 121 (0x79)
 *
 * Stack:
 *   ..., value.word1, value.word2 -> [empty]
 *
 * Description:
 *
 *   The value must be of type int. It is popped from the operand stack of
 *   the current frame (§3.5 Frames) and pushed onto the operand stack of
 *   the frame of the invoker. Any other values on the operand stack of the
 *   current method are discarded.
 *
 *   The virtual machine then reinstates the frame of the invoker and
 *   returns control to the invoker.
 *
 * Notes:
 *
 *   If a virtual machine does not support the int data type, the ireturn
 *   instruction will not be available.
 *
 */
void Bytecodes::bc_ireturn() {
  jint_t returned_value;
  Stack &stack = this->context.getStack();

  TRACE_JCVM_DEBUG("IRETURN");

  requireDeclaredReturn(context, DeclaredReturn::Int);

  returned_value = stack.pop_Int();
  stack.recordMethodReturn(Stack::ReturnKind::Int);

  const bool root_frame = stack.frameDepth() <= this->exception_boundary_depth + 1u;
  stack.pop_Frame();

  if (root_frame) {
    stack.setRootReturnValue(static_cast<uint32_t>(returned_value),
                             Stack::ReturnKind::Int);
  } else {
    stack.push_Int(returned_value);
  }

  return;
}
#endif /* JCVM_INT_SUPPORTED */

/**
 * Return void from method
 *
 * Format:
 *   return
 *
 * Forms:
 *   return = 122 (0x7a)
 *
 * Stack:
 *   ... -> [empty]
 *
 * Description:
 *
 *   Any values on the operand stack of the current method are discarded.
 *   The virtual machine then reinstates the frame of the invoker and
 *   returns control to the invoker.
 *
 */
void Bytecodes::bc_return() {
  Stack &stack = this->context.getStack();

  TRACE_JCVM_DEBUG("RETURN");
  requireDeclaredReturn(context, DeclaredReturn::Void);
  stack.recordMethodReturn(Stack::ReturnKind::Void);

  const bool root_frame = stack.frameDepth() <= this->exception_boundary_depth + 1u;
  stack.pop_Frame();
  if (root_frame) {
    stack.setRootReturnValue(0, Stack::ReturnKind::Void);
  }

  return;
}
} // namespace jcvm
