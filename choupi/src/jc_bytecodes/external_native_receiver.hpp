#ifndef CHOUPI_EXTERNAL_NATIVE_RECEIVER_HPP
#define CHOUPI_EXTERNAL_NATIVE_RECEIVER_HPP

#include "../context.hpp"
#include "../heap.hpp"
#include "../jc_handlers/flashmemory.hpp"
#include "../jc_types/jc_instance.hpp"
#include "../stack.hpp"

namespace jcvm {

struct ExternalNativeReceiver {
  jref_t reference;
  Heap *heap;
  Context *native_context;
};

inline ExternalNativeReceiver resolveExternalNativeReceiver(
    Context &caller, const Stack::ReferenceValue value) {
  ExternalNativeReceiver resolved{value.reference, &caller.getHeap(), nullptr};
  if (value.owner == Stack::kCurrentReferenceOwner ||
      value.owner == Stack::kGlobalReferenceOwner) {
    return resolved;
  }
  if (value.reference.isArray()) throw Exceptions::SecurityException;
  resolved.native_context = Context::findRetainedPackageContext(value.owner);
  if (resolved.native_context == nullptr) throw Exceptions::SecurityException;
  resolved.heap = &resolved.native_context->getHeap();
  const auto instance = resolved.heap->getInstance(value.reference);
  if (instance == nullptr ||
      FlashMemory_Handler::isDynamicPackageID(instance->getPackageID()) ||
      !instance->hasExternalAccess()) {
    throw Exceptions::SecurityException;
  }
  return resolved;
}

} // namespace jcvm

#endif
