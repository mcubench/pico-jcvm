// Review findings #4 and #25 (docs/review_claude_20261127.md).
#include "exceptions.hpp"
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

} // namespace

int main() {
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

  std::printf("TEST:SUMMARY pass=%u fail=%u\n", passes, failures);
  return failures == 0 ? 0 : 1;
}
