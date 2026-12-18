// Review findings #4 and #25 (docs/review_claude_20261127.md).
#include "exceptions.hpp"
#include "interpretor_entry.hpp"
#include "stack.hpp"

#include <cstdint>
#include <cstdio>

namespace {

unsigned failures = 0;
unsigned passes = 0;

void check(const bool condition, const char *name) {
  std::printf("TEST:%s %s\n", condition ? "PASS" : "FAIL", name);
  ++(condition ? passes : failures);
  std::fflush(stdout);
}

// Long enough that a saved return address (opcode + 3) stays inside the method.
const uint8_t method_code[8] = {};

void push_frame(jcvm::Stack &stack) {
  stack.push_Frame(0, 1, 2, method_code, method_code,
                   method_code + sizeof(method_code));
}

// REV6-N5 (RTK-H07): dup_x and swap_x must keep both halves of an int
// together. True when the operation raised SecurityException.
template <class Operation> bool splits_int(Operation operation) {
  try {
    operation();
  } catch (jcvm::Exceptions exception) {
    return exception == jcvm::Exceptions::SecurityException;
  }
  return false;
}

// Operand stack, bottom to top: `layout` is a string of 'i' (an int, two
// words) and 's' (a short, one word).
void push_layout(jcvm::Stack &stack, const char *layout) {
  stack.push_Frame(0, 1, 12, method_code, method_code,
                   method_code + sizeof(method_code));
  for (; *layout != 0; ++layout) {
    if (*layout == 'i') stack.push_Int(0x12345678);
    else stack.push_Short(1);
  }
}

} // namespace

// CAPIN-12 C12-08: a non-caller-stack entry must fill exactly nargs words.
void entry_argument_count_cases() {
  using jcvm::InterpretorInitialLocal;
  using jcvm::InterpretorLocalType;
  const InterpretorInitialLocal ref_short[] = {
      {InterpretorLocalType::Reference, 1}, {InterpretorLocalType::Short, 2}};
  const InterpretorInitialLocal with_int[] = {
      {InterpretorLocalType::Reference, 1}, {InterpretorLocalType::Int, 2}};
  check(jcvm::interpretorEntryFillsArguments(2, 2, nullptr, 0),
        "two references fill a two-argument method");
  check(!jcvm::interpretorEntryFillsArguments(2, 1, nullptr, 0),
        "one reference leaves an argument slot of a two-argument method");
  check(!jcvm::interpretorEntryFillsArguments(1, 2, nullptr, 0),
        "two references overflow a one-argument method");
  check(jcvm::interpretorEntryFillsArguments(2, 0, ref_short, 2),
        "reference and short fill two argument slots");
  check(jcvm::interpretorEntryFillsArguments(3, 0, with_int, 2),
        "an int takes two argument slots");
  check(!jcvm::interpretorEntryFillsArguments(2, 0, with_int, 2),
        "reference and int overflow a two-argument method");
}

// F-01 follow-up (daily review 2026-12-18): the RMI dispatcher reads the
// root-return slot and must get only the kind it asks for, and a reference
// only when it is current or global (the former pop_Reference gate).
void root_return_checked_read_cases() {
  using Kind = jcvm::Stack::ReturnKind;
  uint32_t value = 0xA5A5;
  jcvm::Stack none;
  check(!none.getRootReturnValueOfKind(Kind::Short, value) && value == 0xA5A5,
        "F-01 RMI root read refuses when no result was saved");

  jcvm::Stack void_return;
  void_return.setRootReturnValue(0, Kind::Void);
  check(void_return.getRootReturnValueOfKind(Kind::Void, value) &&
            !void_return.getRootReturnValueOfKind(Kind::Short, value),
        "F-01 RMI root read: a void result is not a short");

  jcvm::Stack short_return;
  short_return.setRootReturnValue(0x1234, Kind::Short);
  value = 0;
  check(!short_return.getRootReturnValueOfKind(Kind::Int, value) &&
            value == 0 &&
            short_return.getRootReturnValueOfKind(Kind::Short, value) &&
            value == 0x1234,
        "F-01 RMI root read: a short result is not an int");

  jcvm::Stack int_return;
  int_return.setRootReturnValue(0x12345678, Kind::Int);
  check(!int_return.getRootReturnValueOfKind(Kind::Short, value) &&
            int_return.getRootReturnValueOfKind(Kind::Int, value) &&
            value == 0x12345678,
        "F-01 RMI root read: an int result is not a short");

  jcvm::Stack reference_return;
  reference_return.setRootReferenceReturnValue(jcvm::jref_t(0x0123));
  jcvm::jref_t reference;
  check(!reference_return.getRootReturnValueOfKind(Kind::Short, value) &&
            !reference_return.getRootReturnValueOfKind(Kind::Reference,
                                                       value) &&
            reference_return.getRootCurrentReferenceReturnValue(reference) &&
            reference.compact() == 0x0123,
        "F-01 RMI root read: a current reference is not a scalar");

  jcvm::Stack scalar_as_reference;
  scalar_as_reference.setRootReturnValue(0x0123, Kind::Short);
  check(!scalar_as_reference.getRootCurrentReferenceReturnValue(reference),
        "F-01 RMI root read: a short result is not a reference");

  jcvm::Stack foreign;
  foreign.setRootReferenceReturnValue(
      jcvm::Stack::ReferenceValue{jcvm::jref_t(0x0123), 57});
  jcvm::Stack::ReferenceValue raw{};
  check(foreign.getRootReferenceReturnValue(raw) && raw.owner == 57 &&
            !foreign.getRootCurrentReferenceReturnValue(reference),
        "F-01 RMI root read refuses a foreign-owned reference");

  jcvm::Stack global;
  global.setRootReferenceReturnValue(jcvm::Stack::ReferenceValue{
      jcvm::jref_t(0x0123), jcvm::Stack::kGlobalReferenceOwner});
  check(global.getRootCurrentReferenceReturnValue(reference),
        "F-01 RMI root read accepts a global reference");

  jcvm::Stack foreign_null;
  foreign_null.setRootReferenceReturnValue(
      jcvm::Stack::ReferenceValue{jcvm::jref_t(), 57});
  check(foreign_null.getRootCurrentReferenceReturnValue(reference) &&
            reference.isNullPointer(),
        "F-01 RMI root read accepts null whatever its owner tag");
}

int main() {
  entry_argument_count_cases();
  root_return_checked_read_cases();
  // #4: return addresses saved by jsr share one budget across live frames,
  // so nested frames cannot multiply the per-frame limit of 256.
  {
    jcvm::Stack stack;
    push_frame(stack);
    for (unsigned index = 0; index < 200; ++index) {
      (void)stack.savePC();
    }
    push_frame(stack);
    for (unsigned index = 0; index < 56; ++index) {
      (void)stack.savePC();
    }
    bool limited = false;
    try {
      (void)stack.savePC();
    } catch (jcvm::Exceptions exception) {
      limited = exception == jcvm::Exceptions::StackOverflowException;
    }
    check(limited,
          "saved return addresses are limited across all live frames");
    check(stack.restorePC(0).getValue() == method_code + 3 && stack.savePC() == 0,
          "the current frame can reuse a saved return slot at capacity");
    stack.unwindToDepth(1);
    check(stack.savePC() == 200,
          "unwinding a frame releases its saved return address capacity");
  }

  // #25: after an uncaught exception unwinds the last frame, frame accessors
  // must fail with a VM exception instead of reading freed or missing state.
  {
    jcvm::Stack stack;
    push_frame(stack);
    stack.pop_Frame();
    bool guarded = false;
    try {
      (void)stack.getCurrentFrame();
    } catch (jcvm::Exceptions exception) {
      guarded = exception == jcvm::Exceptions::StackUnderflowException;
    }
    check(guarded, "getCurrentFrame on an empty stack raises a VM exception");
    bool push_guarded = false;
    try {
      stack.push_Short(0);
    } catch (jcvm::Exceptions exception) {
      push_guarded = exception == jcvm::Exceptions::StackUnderflowException;
    }
    check(push_guarded, "pushing an operand requires a live frame");
  }

  // REV6-D9 (aggregate D9, RTK-H01/SEC-04): a failed pop leaves the operand
  // pointer at the operand base instead of one word below it, and deep reads
  // past the operand region are refused without forming the pointer first.
  {
    jcvm::Stack stack;
    push_frame(stack);
    bool underflow = false;
    try {
      (void)stack.getCurrentFrame().pop_Value();
    } catch (jcvm::Exceptions exception) {
      underflow = exception == jcvm::Exceptions::StackUnderflowException;
    }
    check(underflow, "pop on an empty operand region raises a VM exception");
    const jcvm::Frame &frame = stack.getCurrentFrame();
    check(frame.getTOS() == frame.getOP(),
          "a failed pop leaves the operand pointer at the operand base");
    stack.push_Short(7);
    bool deep_guarded = false;
    try {
      (void)stack.get_Pushed_ValueKind(2);
    } catch (jcvm::Exceptions exception) {
      deep_guarded = exception == jcvm::Exceptions::StackUnderflowException;
    }
    check(deep_guarded && stack.get_Pushed_ValueKind(1) ==
                              jcvm::Stack::ValueKind::Primitive,
          "a deep read past the operand region is refused; the last word reads");
  }

  // N5: a range boundary between the two halves of an int is refused.
  {
    jcvm::Stack a; push_layout(a, "is");
    check(splits_int([&] { a.dup(2, 0); }), "dup_x copying a high half with a short is refused");
    jcvm::Stack b; push_layout(b, "is");
    check(splits_int([&] { b.dup(1, 2); }), "dup_x inserting under a high half is refused");
    jcvm::Stack c; push_layout(c, "is");
    check(splits_int([&] { c.swap(1, 1); }), "swap_x across an int's halves is refused");
    jcvm::Stack d; push_layout(d, "ii");
    check(!splits_int([&] { d.dup(2, 0); }) && !splits_int([&] { d.dup(2, 4); }),
          "dup_x of a whole int stays legal");
    jcvm::Stack e; push_layout(e, "si");
    check(!splits_int([&] { e.swap(2, 1); }), "swap_x of an int with a short stays legal");
    jcvm::Stack f; push_layout(f, "is");
    check(!splits_int([&] { f.swap(1, 2); }), "swap_x of a short with an int stays legal");
    jcvm::Stack g; push_layout(g, "ii");
    check(!splits_int([&] { g.swap(2, 2); }), "swap_x of two ints stays legal");
  }

  // BCV-12/13/14 (docs/security/admission-map.md): locals are bounded by the
  // frame, start untyped, and keep their value kind.
  {
    const auto raises = [](auto operation, const jcvm::Exceptions expected) {
      try {
        operation();
      } catch (jcvm::Exceptions exception) {
        return exception == expected;
      }
      return false;
    };
    jcvm::Stack stack;
    stack.push_Frame(0, 2, 2, method_code, method_code,
                     method_code + sizeof(method_code));
    check(raises([&] { (void)stack.readLocal_Short(2); },
                 jcvm::Exceptions::StackOverflowException) &&
              raises([&] { stack.writeLocal_Short(2, 1); },
                     jcvm::Exceptions::StackOverflowException),
          "BCV-12 a local index past the frame's locals is refused");
    check(raises([&] { (void)stack.readLocal_Short(0); },
                 jcvm::Exceptions::SecurityException) &&
              raises([&] { (void)stack.readLocal_Reference(1); },
                     jcvm::Exceptions::SecurityException),
          "BCV-13 reading a local before any write is refused");
    stack.writeLocal_Reference(0, jcvm::jref_t(0x1234));
    stack.writeLocal_Short(1, 7);
    check(raises([&] { (void)stack.readLocal_Short(0); },
                 jcvm::Exceptions::SecurityException) &&
              raises([&] { (void)stack.readLocal_Reference(1); },
                     jcvm::Exceptions::SecurityException),
          "BCV-14 a reference local cannot be read as a short or the reverse");
    check(stack.readLocal_Short(1) == 7 &&
              stack.readLocal_Reference(0) == jcvm::jref_t(0x1234),
          "BCV-14 positive control: locals read back with their own kind");

    // A nested frame ending at the backing stack boundary has one operand word.
    jcvm::Stack nested;
    nested.push_Frame(0, 254, 0, method_code, method_code,
                      method_code + sizeof(method_code));
    nested.writeLocal_Short(253, 9);
    nested.push_Frame(0, 1, 1, method_code, method_code,
                      method_code + sizeof(method_code));
    nested.writeLocal_Short(0, 17);
    const jcvm::Frame &frame = nested.getCurrentFrame();
    check(raises([&] { nested.push_Int(0x12345678); },
                 jcvm::Exceptions::StackOverflowException) &&
              frame.getTOS() == frame.getOP() &&
              nested.readLocal_Short(0) == 17,
          "RV-03 a wide push with one word free leaves the frame intact");
    check(raises([&] { (void)nested.get_Pushed_Element(0); },
                 jcvm::Exceptions::StackUnderflowException) &&
              raises([&] { (void)nested.get_Pushed_Reference(0); },
                     jcvm::Exceptions::StackUnderflowException) &&
              raises([&] { (void)nested.get_Pushed_ReferenceOwner(0); },
                     jcvm::Exceptions::StackUnderflowException) &&
              raises([&] { (void)nested.get_Pushed_ReferenceValue(0); },
                     jcvm::Exceptions::StackUnderflowException) &&
              raises([&] { (void)nested.get_Pushed_ValueKind(0); },
                     jcvm::Exceptions::StackUnderflowException) &&
              raises([&] {
                nested.set_Pushed_Element(0, jcvm::jref_t(0x1234));
              }, jcvm::Exceptions::StackUnderflowException) &&
              frame.getTOS() == frame.getOP() &&
              nested.readLocal_Short(0) == 17,
          "RV-03 zero-depth operand accesses fail without a release write");
    check(raises([&] { (void)nested.get_Pushed_Element(1); },
                 jcvm::Exceptions::StackUnderflowException) &&
              raises([&] { (void)nested.get_Pushed_Reference(1); },
                     jcvm::Exceptions::StackUnderflowException) &&
              raises([&] { (void)nested.get_Pushed_ReferenceOwner(1); },
                     jcvm::Exceptions::StackUnderflowException) &&
              raises([&] { (void)nested.get_Pushed_ReferenceValue(1); },
                     jcvm::Exceptions::StackUnderflowException) &&
              raises([&] { (void)nested.get_Pushed_ValueKind(1); },
                     jcvm::Exceptions::StackUnderflowException) &&
              raises([&] {
                nested.set_Pushed_Element(1, jcvm::jref_t(0x1234));
              }, jcvm::Exceptions::StackUnderflowException) &&
              frame.getTOS() == frame.getOP() &&
              nested.readLocal_Short(0) == 17,
          "RV-03 empty depth-one operand accesses preserve the caller local");
    nested.pop_Frame();
    check(nested.readLocal_Short(253) == 9,
          "RV-03 the caller local survives a rejected wide push");

    // The nested frame starts at word one and ends at the backing stack limit.
    jcvm::Stack high_locals;
    high_locals.push_Frame(0, 1, 0, method_code, method_code,
                           method_code + sizeof(method_code));
    const auto *expected_base = high_locals.getCurrentFrame().getTOS();
    high_locals.push_Frame(0, 255, 0, method_code, method_code,
                           method_code + sizeof(method_code));
    const jcvm::Frame &high_frame = high_locals.getCurrentFrame();
    high_locals.writeLocal_Short(254, 0x4321);
    check(high_frame.getFP() == expected_base &&
              high_locals.readLocal_Short(254) == 0x4321 &&
              raises([&] { (void)high_locals.readLocal_Short(255); },
                     jcvm::Exceptions::StackOverflowException) &&
              raises([&] { high_locals.writeLocal_Short(255, 1); },
                     jcvm::Exceptions::StackOverflowException) &&
              high_locals.readLocal_Short(254) == 0x4321,
          "RV-03 local 254 at a nonzero base fits; local 255 is refused");
    high_locals.writeLocal_Int(253, 0x12345678);
    check(high_locals.readLocal_Int(253) == 0x12345678 &&
              raises([&] { (void)high_locals.readLocal_Int(254); },
                     jcvm::Exceptions::StackOverflowException) &&
              raises([&] { high_locals.writeLocal_Int(254, 0x0BADF00D); },
                     jcvm::Exceptions::StackOverflowException) &&
              high_locals.readLocal_Int(253) == 0x12345678,
          "RV-03 a wide local at the exact edge is atomic on rejection");

    jcvm::Stack single;
    single.push_Frame(0, 0, 2, method_code, method_code,
                      method_code + sizeof(method_code));
    single.push_Short(11);
    single.push_Short(22);
    check(raises([&] { single.push_Short(33); },
                 jcvm::Exceptions::StackOverflowException) &&
              single.pop_Short() == 22 && single.pop_Short() == 11 &&
              raises([&] { (void)single.pop_Short(); },
                     jcvm::Exceptions::StackUnderflowException) &&
              single.getCurrentFrame().getTOS() ==
                  single.getCurrentFrame().getOP(),
          "RV-03 single-word push/pop exact-fit and rejection preserve depth");

    jcvm::Stack wide;
    wide.push_Frame(0, 0, 2, method_code, method_code,
                    method_code + sizeof(method_code));
    wide.push_Int(0x12345678);
    check(raises([&] { wide.push_Short(1); },
                 jcvm::Exceptions::StackOverflowException) &&
              wide.pop_Int() == 0x12345678 &&
              raises([&] { (void)wide.pop_Int(); },
                     jcvm::Exceptions::StackUnderflowException) &&
              wide.getCurrentFrame().getTOS() == wide.getCurrentFrame().getOP(),
          "RV-03 wide push/pop exact-fit and rejection preserve depth");

    jcvm::Stack dup_fit;
    dup_fit.push_Frame(0, 0, 4, method_code, method_code,
                       method_code + sizeof(method_code));
    dup_fit.push_Int(0x12345678);
    dup_fit.dup(2, 0);
    check(dup_fit.pop_Int() == 0x12345678 &&
              dup_fit.pop_Int() == 0x12345678 &&
              dup_fit.getCurrentFrame().getTOS() ==
                  dup_fit.getCurrentFrame().getOP(),
          "RV-03 dup_x succeeds at exact input depth and output capacity");

    jcvm::Stack dup_under;
    dup_under.push_Frame(0, 0, 4, method_code, method_code,
                         method_code + sizeof(method_code));
    dup_under.push_Short(7);
    check(raises([&] { dup_under.dup(2, 0); },
                 jcvm::Exceptions::StackUnderflowException) &&
              dup_under.getCurrentFrame().getTOS() ==
                  dup_under.getCurrentFrame().getOP() + 1 &&
              dup_under.pop_Short() == 7,
          "RV-03 dup_x one-word underflow preserves the operand");

    jcvm::Stack dup_over;
    dup_over.push_Frame(0, 0, 3, method_code, method_code,
                        method_code + sizeof(method_code));
    dup_over.push_Int(0x12345678);
    check(raises([&] { dup_over.dup(2, 0); },
                 jcvm::Exceptions::StackOverflowException) &&
              dup_over.getCurrentFrame().getTOS() ==
                  dup_over.getCurrentFrame().getOP() + 2 &&
              dup_over.pop_Int() == 0x12345678,
          "RV-03 dup_x one-word overflow preserves both operand words");

    jcvm::Stack swap_fit;
    swap_fit.push_Frame(0, 0, 2, method_code, method_code,
                        method_code + sizeof(method_code));
    swap_fit.push_Short(1);
    swap_fit.push_Short(2);
    swap_fit.swap(1, 1);
    check(swap_fit.pop_Short() == 1 && swap_fit.pop_Short() == 2 &&
              swap_fit.getCurrentFrame().getTOS() ==
                  swap_fit.getCurrentFrame().getOP(),
          "RV-03 swap_x succeeds at exact operand depth");

    jcvm::Stack swap_under;
    swap_under.push_Frame(0, 0, 3, method_code, method_code,
                          method_code + sizeof(method_code));
    swap_under.push_Short(9);
    check(raises([&] { swap_under.swap(1, 1); },
                 jcvm::Exceptions::StackUnderflowException) &&
              swap_under.getCurrentFrame().getTOS() ==
                  swap_under.getCurrentFrame().getOP() + 1 &&
              swap_under.pop_Short() == 9,
          "RV-03 swap_x one-word underflow preserves the operand");
  }

  std::printf("TEST:SUMMARY pass=%u fail=%u\n", passes, failures);
  return failures == 0 ? 0 : 1;
}
