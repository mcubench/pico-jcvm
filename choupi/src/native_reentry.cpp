// INV-03 native re-entry into overridable bytecode methods.
// See docs/design_inv03_native_exceptions_reentry.md §2.

#include "native_reentry.hpp"

#include "exceptions.hpp"
#include "heap.hpp"
#include "interpretor.hpp"
#include "jc_handlers/flashmemory.hpp"
#include "jc_handlers/jc_class.hpp"
#include "jc_handlers/jc_cp.hpp"
#include "jc_handlers/jc_export.hpp"
#include "jc_utils.hpp"
#include "jc_handlers/jc_method.hpp"
#include "native_throw.hpp"

namespace jcvm {

RomVirtualTarget resolveRomVirtual(Context &context, const jref_t receiver,
                                   const jpackage_ID_t rom_package,
                                   const jclass_index_t rom_class_index,
                                   const uint8_t token) {
  if (receiver.isNullPointer()) throw Exceptions::NullPointerException;
  if (receiver.isArray() || (token & 0x80) != 0) {
    throw Exceptions::SecurityException;
  }
  Package package(rom_package);
  const jc_cap_virtual_method_ref_info reference{
      ConstantPool_Handler(package).getClassRefFromClassIndex(rom_class_index),
      token};
  Class_Handler class_handler(package);
  const auto declared = class_handler.getMethodOffset(reference);
  const auto instance = context.getHeap().getInstance(receiver);
  // Same resolution as invokevirtual from ROM bytecode: a dynamic receiver
  // class keeps its override table in the importing CAP's token order.
  const bool dynamic_receiver =
      FlashMemory_Handler::isDynamicPackageID(instance->getPackageID());
  const auto resolved = class_handler.getMethodOffset(
      reference, instance->getPackageID(), instance->getClassIndex(),
      dynamic_receiver);
  Method_Handler declared_handler(context);
  declared_handler.setPackage(declared.first);
  Method_Handler resolved_handler(context);
  resolved_handler.setPackage(resolved.first);
  if (resolved_handler.getArgumentCount(resolved.second) !=
      declared_handler.getArgumentCount(declared.second)) {
    throw Exceptions::SecurityException;
  }
  RomVirtualTarget target;
  target.package_id = resolved.first.getPackageID();
  target.method_offset = resolved.second;
  target.rom_default = resolved.first.getPackageID() ==
                           declared.first.getPackageID() &&
                       resolved.second == declared.second;
  return target;
}

RomVirtualTarget resolveRomInterface(Context &context, const jref_t receiver,
                                     const jpackage_ID_t rom_package,
                                     const uint8_t rom_interface_token,
                                     const uint8_t method_token) {
  if (receiver.isNullPointer()) throw Exceptions::NullPointerException;
  // Arrays implement no interface; proxies need a Shareable interface.
  if (receiver.isArray() || context.isShareableProxy(receiver) ||
      context.isStaleShareableProxy(receiver)) {
    throw Exceptions::SecurityException;
  }
  Package package(rom_package);
  const auto interface_index = static_cast<jclass_index_t>(
      HTONS(Export_Handler(package).getExportedClassOffset(rom_interface_token)));
  const jc_cap_class_ref interface_ref =
      ConstantPool_Handler(package).getClassRefFromClassIndex(interface_index);
  const auto instance = context.getHeap().getInstance(receiver);
  if (!instance) throw Exceptions::NullPointerException;
  const auto class_ref = ConstantPool_Handler(instance->getPackageID())
                             .getClassRefFromClassIndex(instance->getClassIndex());
  // Same resolution as bc_invokeinterface for an instance receiver: the
  // receiver's class is resolved in its own package. A class that does not
  // implement the interface raises SecurityException there.
  Class_Handler receiver_classes(Package(instance->getPackageID()));
  const auto resolved = receiver_classes.getImplementedInterfaceMethodOffset(
      class_ref, interface_ref, method_token, false, package);
  RomVirtualTarget target;
  target.package_id = resolved.first.getPackageID();
  target.method_offset = resolved.second;
  target.rom_default = false;
  return target;
}

uint32_t invokeRomVirtual(Context &context, const jref_t receiver,
                          const RomVirtualTarget &target,
                          const InterpretorInitialLocal *arguments,
                          const uint8_t argument_count,
                          const Stack::ReturnKind expected) {
  constexpr uint8_t kMaxArguments = 8;
  if (argument_count >= kMaxArguments) throw Exceptions::SecurityException;
  InterpretorInitialLocal locals[kMaxArguments]{};
  locals[0] = {InterpretorLocalType::Reference, receiver.compact()};
  for (uint8_t index = 0; index < argument_count; ++index) {
    locals[index + 1] = arguments[index];
  }
  const uint8_t local_count = static_cast<uint8_t>(argument_count + 1);
  Method_Handler handler(context);
  handler.setPackage(Package(target.package_id));
  if (!interpretorEntryFillsArguments(
          handler.getArgumentCount(target.method_offset), 0, locals,
          local_count)) {
    throw Exceptions::SecurityException;
  }
  Interpretor nested(context, target.method_offset, target.package_id, locals,
                     local_count, true);
  if (nested.run() != 0x9000) {
    const uint16_t uncaught = nested.lastUncaughtExceptionReference();
    if (uncaught != 0) {
      // The nested run reports an applet-ID owner; the caller's doThrow takes
      // the current or global marker. The receiver belongs to this context
      // (invokevirtual on a foreign object is refused by the firewall), so
      // only this context's own objects and runtime-owned ones are accepted.
      const uint8_t owner = nested.lastUncaughtExceptionOwner();
      if (owner == Stack::kGlobalReferenceOwner) {
        throw NativeJavaThrow{jref_t(uncaught), Stack::kGlobalReferenceOwner};
      }
      if (owner == static_cast<uint8_t>(context.getAppletID())) {
        throw NativeJavaThrow{jref_t(uncaught), Stack::kCurrentReferenceOwner};
      }
    }
    throw Exceptions::SecurityException;
  }
  uint32_t value = 0;
  if (expected == Stack::ReturnKind::Reference) {
    // Only a reference of the caller's context or a global one may come back
    // to the native caller, which resolves it in the caller's heap.
    jref_t reference;
    if (!context.getStack().getRootCurrentReferenceReturnValue(reference)) {
      throw Exceptions::SecurityException;
    }
    return reference.compact();
  }
  if (!context.getStack().getRootReturnValueOfKind(expected, value)) {
    throw Exceptions::SecurityException;
  }
  return value;
}

} // namespace jcvm
