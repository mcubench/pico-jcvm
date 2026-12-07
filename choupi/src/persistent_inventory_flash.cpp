#include "persistent_inventory.hpp"

#include "context.hpp"
#include "heap.hpp"
#include "jc_handlers/flashmemory.hpp"
#include "jc_handlers/package.hpp"
#include "jc_utils.hpp"

#include <cstring>

namespace jcvm {
namespace PersistentInventory {
namespace {

struct StaticRootReadContext {
  Heap *heap;
  StaticRootVisitor visitor;
  void *visitor_context;
};

bool readPersistentStaticReference(const uint8_t package_id,
                                   const uint16_t offset,
                                   uint16_t &compact_reference,
                                   void *opaque) {
  auto &context = *static_cast<StaticRootReadContext *>(opaque);
  jref_t reference;
  if (!context.heap->getStaticReferenceRoot(package_id, offset, reference)) {
    const fs::Tag tag =
        FlashMemory_Handler::getStaticFieldTag(package_id, offset);
    try {
      reference =
          FlashMemory_Handler::getPersistentField_ReferenceStrict(tag,
                                                                  *context.heap);
      const uint8_t owner =
          FlashMemory_Handler::getPersistentField_ReferenceOwner(tag,
                                                                 package_id);
      context.heap->setStaticReferenceRoot(package_id, offset, reference,
                                           owner);
    } catch (...) {
      return false;
    }
  }
  compact_reference = reference.compact();
  return true;
}

bool visitPersistentStaticRoot(const uint8_t package_id,
                              const uint16_t offset,
                              const uint16_t reference, void *opaque) {
  const auto &context = *static_cast<StaticRootReadContext *>(opaque);
  return context.visitor(package_id, offset, reference,
                         context.visitor_context);
}

struct AppletRootReadContext {
  uint8_t owner;
  Heap *heap;
  AppletRootVisitor visitor;
  void *visitor_context;
  VisitResult failure = VisitResult::Complete;
};

bool visitAppletRootTag(const Tag &tag, void *opaque) {
  auto &context = *static_cast<AppletRootReadContext *>(opaque);
  if (!isAppletInstanceRootTag(tag, context.owner)) {
    return true;
  }

  AppletRootTag root{};
  if (!decodeAppletRootTag(tag, context.owner, root)) {
    context.failure = VisitResult::InvalidTag;
    return false;
  }

  fs::Tag flash_tag{};
  flash_tag.len = tag.len;
  std::memcpy(flash_tag.value, tag.value, tag.len);
  try {
    const jref_t reference = FlashMemory_Handler::getPersistentField_ReferenceStrict(
        flash_tag, *context.heap);
    if (reference.isNullPointer() || reference.isArray()) {
      context.failure = VisitResult::InvalidTag;
      return false;
    }
    const auto instance = context.heap->getInstance(reference);
    if (instance->getPackageID() != root.package_id ||
        instance->getClassIndex() != root.class_index) {
      context.failure = VisitResult::InvalidTag;
      return false;
    }
    return context.visitor(root.owner, root.package_id, root.class_index,
                           reference.compact(), context.visitor_context);
  } catch (...) {
    context.failure = VisitResult::ReadFailure;
    return false;
  }
}

} // namespace

VisitResult visitPersistentPackageStaticRoots(
    const uint8_t package_id, const uint16_t image_size,
    const uint16_t reference_count, Heap &heap,
    const StaticRootVisitor visitor, void *context) {
  if (visitor == nullptr) {
    return VisitResult::InvalidArgument;
  }
  StaticRootReadContext read_context{&heap, visitor, context};
  return visitPackageStaticRoots(package_id, image_size, reference_count,
                                 readPersistentStaticReference,
                                 visitPersistentStaticRoot, &read_context);
}

VisitResult visitInstalledPackageStaticRoots(
    const uint8_t package_id, Heap &heap, const StaticRootVisitor visitor,
    void *context) {
  try {
    const JC_Cap cap = Package(package_id).getCap();
    const auto *static_fields = cap.getStaticField();
    if (static_fields == nullptr) {
      // A valid CAP may have no Static Field component. It has no serialized
      // package static roots to contribute to the heap walk.
      return VisitResult::Complete;
    }
    return visitPersistentPackageStaticRoots(
        package_id, NTOHS(static_fields->image_size),
        NTOHS(static_fields->reference_count), heap, visitor, context);
  } catch (...) {
    return VisitResult::InvalidStaticLayout;
  }
}

bool clearStaticReferencesOwnedBy(const uint8_t owner_package) {
  struct Scan {
    uint8_t owner;
    uint8_t package;
    uint16_t offset;
    bool ok;
  } scan{owner_package, 0, 0, true};
  const auto visitor = [](const Tag &tag, void *opaque) {
    auto &s = *static_cast<Scan *>(opaque);
    const uint16_t offset = s.offset;
    s.offset = static_cast<uint16_t>(s.offset + 2);
    fs::Tag flash_tag{};
    flash_tag.len = tag.len;
    std::memcpy(flash_tag.value, tag.value, tag.len);
    try {
      if (FlashMemory_Handler::clearForeignReferenceOwnedBy(flash_tag,
                                                            s.owner)) {
        Context::invalidateStaticReferenceRoot(s.package, offset, nullptr);
      }
    } catch (...) {
      s.ok = false;
      return false;
    }
    return true;
  };
  for (uint8_t package_id = 0; package_id < JCVM_MAX_PACKAGES; ++package_id) {
    if (package_id == owner_package ||
        !FlashMemory_Handler::isPackageExist(package_id)) {
      continue;
    }
    try {
      const JC_Cap cap = Package(package_id).getCap();
      const auto *static_fields = cap.getStaticField();
      if (static_fields == nullptr) continue;
      scan.package = package_id;
      scan.offset = 0;
      const VisitResult result = visitPackageStaticReferenceSlots(
          package_id, NTOHS(static_fields->image_size),
          NTOHS(static_fields->reference_count), visitor, &scan);
      if (!scan.ok || result == VisitResult::InvalidTag ||
          result == VisitResult::InvalidStaticLayout ||
          result == VisitResult::InvalidArgument) {
        return false;
      }
    } catch (...) {
      return false;
    }
  }
  return true;
}

VisitResult visitAppletInstanceRoots(const uint8_t applet_owner, Heap &heap,
                                     const AppletRootVisitor visitor,
                                     void *context) {
  if (visitor == nullptr) {
    return VisitResult::InvalidArgument;
  }
  AppletRootReadContext root_context{applet_owner, &heap, visitor, context};
  const VisitResult result =
      visitApplet(applet_owner, visitAppletRootTag, &root_context);
  return root_context.failure == VisitResult::Complete ? result
                                                       : root_context.failure;
}

} // namespace PersistentInventory
} // namespace jcvm
