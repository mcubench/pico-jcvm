#ifndef JCVM_NATIVE_REENTRY_HPP
#define JCVM_NATIVE_REENTRY_HPP

#include "context.hpp"
#include "interpretor_entry.hpp"
#include "jc_handlers/package.hpp"
#include "jc_types/jref_t.hpp"
#include "stack.hpp"

namespace jcvm {

// INV-03 re-entry (docs/design_inv03_native_exceptions_reentry.md §2): a native
// ROM method that must call an overridable virtual method of its receiver.
struct RomVirtualTarget {
  jpackage_ID_t package_id = 0;
  uint16_t method_offset = 0;
  // True when the receiver's class does not override the ROM method, so the
  // native caller may apply the ROM behaviour directly.
  bool rom_default = false;
};

// Resolve `rom_class_index`'s public virtual method `token` in the ROM package
// for `receiver`, exactly as invokevirtual from ROM bytecode would.
RomVirtualTarget resolveRomVirtual(Context &context, jref_t receiver,
                                   jpackage_ID_t rom_package,
                                   jclass_index_t rom_class_index,
                                   uint8_t token);

// Resolve `rom_interface_token`'s method `method_token` for `receiver`, as
// invokeinterface from ROM bytecode of `rom_package` would. Only a receiver of
// the caller's own context is accepted: an interface call through a shareable
// proxy needs a Shareable interface, which the callers' interfaces are not,
// so the firewall would raise SecurityException for it too.
RomVirtualTarget resolveRomInterface(Context &context, jref_t receiver,
                                     jpackage_ID_t rom_package,
                                     uint8_t rom_interface_token,
                                     uint8_t method_token);

// Run the resolved method on the active context in a nested interpreter with
// `receiver` and `arguments`. Returns the root return value of kind
// `expected` (a compact reference for Reference, which must belong to the
// caller's context or be global). An uncaught Java exception is rethrown from the caller's frame
// (NativeJavaThrow); a VM-level failure is rethrown as Exceptions.
uint32_t invokeRomVirtual(Context &context, jref_t receiver,
                          const RomVirtualTarget &target,
                          const InterpretorInitialLocal *arguments,
                          uint8_t argument_count, Stack::ReturnKind expected);

} // namespace jcvm

#endif
