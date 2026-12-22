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

#include "context.hpp"
#include "exceptions.hpp"
#include "jc_types/jc_array.hpp"
#include "persistent_inventory.hpp"
#include "../../src/short_apdu.hpp"
#include "../../src/vm_diagnostics.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <utility>

namespace jcvm {

namespace {
Context *active_context = nullptr;
std::array<Context *, 40> retained_contexts{};
// H1 follow-up (daily review 2026-12-17, INV-07/15): an applet's object-deletion
// request lives in its Context, which INSTALL destroys when install() returns
// (and cache eviction may destroy later). Keep a pending request by owner
// until that applet instance is active again, so it is serviced, not dropped.
// The entry is bound to the package and instance AID, so an unrelated applet
// that later reuses the owner ID does not inherit it (2026-12-19 review).
struct CarriedDeletionRequest {
  bool pending = false;
  jpackage_ID_t package_id = 0;
  uint8_t aid_length = 0;
  std::array<uint8_t, 16> aid{};
};
std::array<CarriedDeletionRequest, 256> carried_object_deletion_requests{};

void adopt_carried_object_deletion_request(const japplet_ID_t owner,
                                           const uint8_t *aid,
                                           const uint8_t aid_length,
                                           bool &requested) noexcept {
  CarriedDeletionRequest &entry = carried_object_deletion_requests[owner];
  if (!entry.pending) return;
  if (aid == nullptr || aid_length != entry.aid_length ||
      !std::equal(aid, aid + aid_length, entry.aid.begin())) {
    return;
  }
  entry.pending = false;
  requested = true;
}
}

Context::SensitiveResultKind Context::sensitive_result_kind =
    Context::SensitiveResultKind::Unassigned;
bool Context::sensitive_result_boolean = false;
jshort_t Context::sensitive_result_short = 0;
Stack::ReferenceValue Context::sensitive_result_object{};

Context *Context::setActiveContext(Context *context) noexcept {
  Context *previous = active_context;
  if (context != nullptr && context != previous) {
    context->previous_context_aid.fill(0);
    context->previous_context_aid_length = 0;
    if (previous != nullptr && previous->activeAppletInstance().aid_length >= 5 &&
        previous->activeAppletInstance().aid_length <= previous->activeAppletInstance().aid.size()) {
      context->previous_context_aid = previous->activeAppletInstance().aid;
      context->previous_context_aid_length = previous->activeAppletInstance().aid_length;
    }
  }
  active_context = context;
  return previous;
}

Context::ActiveScope::ActiveScope(Context &context) noexcept
    : entered(context), saved_caller_aid(context.previous_context_aid),
      saved_caller_aid_length(context.previous_context_aid_length),
      previous(Context::setActiveContext(&context)) {}

Context::ActiveScope::~ActiveScope() noexcept {
  // A reentrant call can temporarily replace a suspended context's caller.
  entered.previous_context_aid = saved_caller_aid;
  entered.previous_context_aid_length = saved_caller_aid_length;
  active_context = previous;
}

Context &Context::getActiveContext() {
  if (active_context == nullptr) {
    throw Exceptions::RuntimeException;
  }
  return *active_context;
}

Context *Context::findRetainedPackageContext(
    const jpackage_ID_t package_id) noexcept {
  if (active_context != nullptr &&
      active_context->getAppletPackageID() == package_id) {
    return active_context;
  }
  Context *match = nullptr;
  for (Context *context : retained_contexts) {
    if (context == nullptr || context->getAppletPackageID() != package_id)
      continue;
    if (context == active_context) return context;
    if (match != nullptr && match != context) return nullptr;
    match = context;
  }
  return match;
}

void Context::invalidateStaticReferenceRoot(const jpackage_ID_t package_id,
                                            const uint16_t field_number,
                                            const Heap *writer) noexcept {
  for (Context *context : retained_contexts) {
    if (context != nullptr) {
      context->heap.eraseStaticReferenceRoot(package_id, field_number, writer);
    }
  }
  if (active_context != nullptr) {
    active_context->heap.eraseStaticReferenceRoot(package_id, field_number,
                                                  writer);
  }
}

Heap *Context::findRetainedAppletHeap(const jpackage_ID_t package_id,
                                      const japplet_ID_t owner) noexcept {
  Context *context = findRetainedPackageContext(package_id);
  if (context == nullptr) return nullptr;
  for (auto &instance : context->applet_instances) {
    if (instance.owner == owner && instance.owner_heap) {
      return instance.owner_heap.get();
    }
  }
  return nullptr;
}

bool Context::appendRetainedRootsForPackage(
    const jpackage_ID_t package_id,
    std::vector<jref_t> &references) const {
  const auto append_reference = [](const jref_t reference, void *opaque) {
    static_cast<std::vector<jref_t> *>(opaque)->push_back(reference);
  };
  return this->visitRetainedRootsForPackage(package_id, append_reference,
                                             &references);
}

bool Context::visitRetainedRootsForPackage(
    const jpackage_ID_t package_id, const Heap::ReferenceVisitor visitor,
    void *visitor_context) const {
  if (visitor == nullptr) return false;
  const Context *target_context = nullptr;
  for (const Context *context : retained_contexts) {
    if (context == nullptr || context->getAppletPackageID() != package_id) {
      continue;
    }
    if (target_context != nullptr && target_context != context) return false;
    target_context = context;
  }
  if (target_context != this) return false;

  for (const Context *context : retained_contexts) {
    if (context == nullptr) continue;
    context->heap.visitStaticReferenceRootsForPackage(
        package_id, visitor, visitor_context);
    Stack::ReferenceValue root_return{};
    if (context->stack.getRootReferenceReturnValue(root_return) &&
        root_return.owner == package_id &&
        !root_return.reference.isNullPointer()) {
      // A saved foreign result roots its target in the owner's heap, not the
      // retaining context's heap where the same compact handle may differ.
      visitor(root_return.reference, visitor_context);
    }
    for (const auto &instance : context->applet_instances) {
      for (const auto &proxy : instance.shareable_proxies) {
        if (proxy.server_package_id == package_id &&
            !proxy.server_reference.isNullPointer()) {
          visitor(proxy.server_reference, visitor_context);
        }
      }
    }
  }
  return true;
}

Heap::ReachabilitySummary Context::collectRetainedHeaps() {
  std::array<Context *, 40> contexts{};
  std::size_t context_count = 0;
  for (Context *context : retained_contexts) {
    if (context != nullptr) contexts[context_count++] = context;
  }
  if (active_context != nullptr) {
    bool active_is_retained = false;
    for (std::size_t index = 0; index < context_count; ++index) {
      active_is_retained = active_is_retained || contexts[index] == active_context;
    }
    if (!active_is_retained) {
      if (context_count == contexts.size()) {
        Heap::ReachabilitySummary failure;
        failure.complete = false;
        failure.root_enumeration_failures = 1;
        return failure;
      }
      contexts[context_count++] = active_context;
    }
  }
  return collectHeaps(contexts.data(), context_count);
}

Heap::ReachabilitySummary Context::collectHeaps(
    Context *const *requested_contexts, const std::size_t requested_count) {
  Heap::ReachabilitySummary result;
  if ((requested_contexts == nullptr && requested_count != 0) ||
      requested_count > 40) {
    result.complete = false;
    result.root_enumeration_failures = 1;
    return result;
  }
  std::array<Context *, 40> contexts{};
  std::array<Heap *, 40> heaps{};
  std::array<uint32_t, 40> previous_arrays{};
  std::array<uint32_t, 40> previous_instances{};
  std::size_t context_count = 0;

  for (std::size_t request_index = 0; request_index < requested_count;
       ++request_index) {
    Context *context = requested_contexts[request_index];
    if (context == nullptr) continue;
    for (std::size_t index = 0; index < context_count; ++index) {
      if (contexts[index] == context) {
        context = nullptr;
        break;
      }
      if (contexts[index]->getAppletPackageID() ==
          context->getAppletPackageID()) {
        result.complete = false;
        result.root_enumeration_failures = 1;
        return result;
      }
    }
    if (context == nullptr) continue;
    if (context_count >= contexts.size()) {
      result.complete = false;
      result.root_enumeration_failures = 1;
      return result;
    }
    contexts[context_count] = context;
    heaps[context_count] = &context->getHeap();
    ++context_count;
  }
  for (std::size_t index = 0; index < context_count; ++index) {
    if (!contexts[index]->stack.empty()) {
      result.complete = false;
      result.root_enumeration_failures = 1;
      return result;
    }
  }
  if (!Heap::foreignReferenceSourcesCoveredBy(heaps.data(), context_count)) {
    result.complete = false;
    result.root_enumeration_failures = 1;
    return result;
  }

  Heap::resetForeignSourceReachabilityMarks();
  struct RootContext {
    const Context *context;
  };
  const auto enumerate_base_roots = [](Heap::ReferenceVisitor visitor,
                                       void *visitor_context,
                                       void *opaque) {
    const auto &roots = *static_cast<RootContext *>(opaque);
    roots.context->visitRootReferences(visitor, visitor_context, false);
    return roots.context->visitRetainedRootsForPackage(
        roots.context->getAppletPackageID(), visitor, visitor_context);
  };
  for (std::size_t index = 0; index < context_count; ++index) {
    RootContext roots{contexts[index]};
    const auto summary = heaps[index]->traceReachableFrom(
        enumerate_base_roots, &roots);
    if (!summary.complete) {
      result.complete = false;
      result.invalid_references += summary.invalid_references;
      result.edge_load_failures += summary.edge_load_failures;
      result.root_enumeration_failures += summary.root_enumeration_failures;
      return result;
    }
    previous_arrays[index] = summary.arrays_reachable;
    previous_instances[index] = summary.instances_reachable;
  }

  struct ForeignValidationContext {
    Context *const *contexts;
    std::size_t context_count;
    bool complete;
  } validation{contexts.data(), context_count, true};
  const auto validate_foreign_target = [](const jpackage_ID_t package_id,
                                          const jref_t,
                                          void *opaque) {
    auto &state = *static_cast<ForeignValidationContext *>(opaque);
    bool found = false;
    for (std::size_t index = 0; index < state.context_count; ++index) {
      if (state.contexts[index]->getAppletPackageID() == package_id) {
        found = true;
        break;
      }
    }
    if (!found) state.complete = false;
  };

  struct ForeignRootContext {
    jpackage_ID_t package_id;
    Heap::ReferenceVisitor visitor;
    void *visitor_context;
  };
  const auto enumerate_foreign_roots = [](Heap::ReferenceVisitor visitor,
                                          void *visitor_context,
                                          void *opaque) {
    auto &roots = *static_cast<ForeignRootContext *>(opaque);
    ForeignRootContext routed{roots.package_id, visitor, visitor_context};
    return Heap::visitReachableForeignReferences(
        [](const jpackage_ID_t package_id, const jref_t reference,
           void *route_context) {
          auto &target = *static_cast<ForeignRootContext *>(route_context);
          if (package_id == target.package_id) {
            target.visitor(reference, target.visitor_context);
          }
        },
        &routed);
  };

  bool reached_fixed_point = context_count == 0;
  for (std::size_t pass = 0; pass <= context_count; ++pass) {
    validation.complete = true;
    if (!Heap::visitReachableForeignReferences(validate_foreign_target,
                                                &validation) ||
        !validation.complete) {
      result.complete = false;
      result.root_enumeration_failures = 1;
      return result;
    }
    bool changed = false;
    for (std::size_t index = 0; index < context_count; ++index) {
      ForeignRootContext roots{contexts[index]->getAppletPackageID(),
                               nullptr, nullptr};
      const auto summary = heaps[index]->extendReachableFrom(
          enumerate_foreign_roots, &roots);
      if (!summary.complete) {
        result.complete = false;
        result.invalid_references += summary.invalid_references;
        result.edge_load_failures += summary.edge_load_failures;
        result.root_enumeration_failures +=
            summary.root_enumeration_failures;
        return result;
      }
      if (summary.arrays_reachable > previous_arrays[index] ||
          summary.instances_reachable > previous_instances[index]) {
        changed = true;
      }
      previous_arrays[index] = summary.arrays_reachable;
      previous_instances[index] = summary.instances_reachable;
    }
    if (!changed) {
      reached_fixed_point = true;
      break;
    }
  }
  if (!reached_fixed_point) {
    result.complete = false;
    result.root_enumeration_failures = 1;
    return result;
  }

  for (std::size_t index = 0; index < context_count; ++index) {
    const auto summary = heaps[index]->collectUnreachableMarked();
    if (!summary.complete) {
      result.complete = false;
      return result;
    }
    result.arrays_total += summary.arrays_total;
    result.arrays_reachable += summary.arrays_reachable;
    result.instances_total += summary.instances_total;
    result.instances_reachable += summary.instances_reachable;
    result.arrays_reclaimed += summary.arrays_reclaimed;
    result.instances_reclaimed += summary.instances_reclaimed;
    result.persistent_tagged_arrays += summary.persistent_tagged_arrays;
    result.persistent_tagged_instances += summary.persistent_tagged_instances;
  }
  return result;
}

bool Context::isAppletAIDActive(const uint8_t *aid,
                                const uint8_t aid_length) noexcept {
  if (aid == nullptr || aid_length < 5 || aid_length > 16) return false;
  const auto has_active_instance = [aid, aid_length](const Context *context) {
    if (context == nullptr) return false;
    for (const auto &instance : context->applet_instances) {
      if (instance.aid_length != aid_length ||
          !std::equal(aid, aid + aid_length, instance.aid.begin())) {
        continue;
      }
      const bool registered = instance.registered || instance.restored;
      if (registered && (instance.active || instance.installation_active)) {
        return true;
      }
    }
    return false;
  };
  // Installation can run in a short-lived Context that is not retained.
  if (has_active_instance(active_context)) return true;
  for (const Context *context : retained_contexts) {
    if (context != active_context && has_active_instance(context)) return true;
  }
  return false;
}

Context::AppletInstanceState &Context::activeAppletInstance() noexcept {
  return this->applet_instances[this->active_applet_index];
}

const Context::AppletInstanceState &Context::activeAppletInstance() const noexcept {
  return this->applet_instances[this->active_applet_index];
}

bool Context::hasAppletInstance(const japplet_ID_t owner, const uint8_t *aid,
                                const uint8_t aid_length) const noexcept {
  if (aid == nullptr || aid_length < 5 || aid_length > 16) return false;
  for (const auto &instance : this->applet_instances) {
    if (instance.owner == owner && instance.aid_length == aid_length &&
        std::equal(aid, aid + aid_length, instance.aid.begin())) {
      return true;
    }
  }
  return false;
}

bool Context::setActiveAppletIndex(const std::size_t index) noexcept {
  if (index >= this->applet_instances.size()) return false;
  this->active_applet_index = index;
  return true;
}

bool Context::activateAppletInstance(const japplet_ID_t owner,
                                     const uint8_t *aid,
                                     const uint8_t aid_length) noexcept {
  if (aid == nullptr || aid_length < 5 || aid_length > 16) return false;
  for (std::size_t index = 0; index < this->applet_instances.size(); ++index) {
    const auto &instance = this->applet_instances[index];
    if (instance.owner == owner && instance.aid_length == aid_length &&
        std::equal(aid, aid + aid_length, instance.aid.begin())) {
      this->active_applet_index = index;
      adopt_carried_object_deletion_request(
          owner, aid, aid_length,
          this->applet_instances[index].object_deletion_requested);
      return true;
    }
  }
  try {
    AppletInstanceState instance;
    instance.owner = owner;
    std::copy_n(aid, aid_length, instance.aid.begin());
    instance.aid_length = aid_length;
    instance.owner_heap = std::make_shared<Heap>(owner, this->heap);
    this->applet_instances.push_back(std::move(instance));
    this->active_applet_index = this->applet_instances.size() - 1;
    adopt_carried_object_deletion_request(
        owner, aid, aid_length,
        this->applet_instances.back().object_deletion_requested);
    return true;
  } catch (...) {
    return false;
  }
}

bool Context::forgetAppletInstance(const uint8_t *aid,
                                   const uint8_t aid_length) noexcept {
  if (aid == nullptr || aid_length < 5 || aid_length > 16) return false;
  auto deleted_aid = std::array<uint8_t, 16>{};
  std::copy_n(aid, aid_length, deleted_aid.begin());
  // A client context can cache a proxy for an applet in a different package,
  // so it may not contain an AppletInstanceState whose AID matches the deleted
  // server. Invalidate those routes independently of whether this Context
  // owns the deleted applet. Otherwise reinstalling the same AID can reuse the
  // old owner/handle pair and make a stale proxy alias the new instance.
  bool changed = false;
  for (auto &instance : this->applet_instances) {
    for (auto &proxy : instance.shareable_proxies) {
      if (proxy.server_aid_length == aid_length &&
          std::equal(deleted_aid.begin(),
                     deleted_aid.begin() + aid_length,
                     proxy.server_aid.begin())) {
        proxy = ShareableProxyEntry{};
        changed = true;
      }
    }
  }
  for (auto &instance : this->applet_instances) {
    if (instance.aid_length != aid_length ||
        !std::equal(aid, aid + aid_length, instance.aid.begin())) {
      continue;
    }
    instance.aid.fill(0);
    instance.aid_length = 0;
    instance.aid_object_ref = jref_t{};
    instance.registered = false;
    instance.installation_active = false;
    instance.registered_applet_ref = jref_t{};
    instance.restored = false;
    instance.restored_applet_ref = jref_t{};
    instance.active = false;
    instance.remote_objects = {};
    instance.shareable_proxies = {};
    instance.shareable_object_roots.fill(jref_t{});
    instance.next_remote_object_id = 1;
    changed = true;
    return true;
  }
  return changed;
}

void Context::pruneForgottenAppletInstances() noexcept {
  for (std::size_t index = this->applet_instances.size(); index > 0;) {
    --index;
    if (index == this->active_applet_index ||
        this->applet_instances[index].aid_length != 0 ||
        (this->applet_instances[index].owner_heap &&
         this->applet_instances[index].owner_heap->hasLiveObjects())) {
      continue;
    }
    this->applet_instances.erase(this->applet_instances.begin() + index);
    if (index < this->active_applet_index) --this->active_applet_index;
  }
}

bool Context::isAppletOwnerRetained(const japplet_ID_t owner) noexcept {
  this->pruneForgottenAppletInstances();
  for (const auto &instance : this->applet_instances) {
    if (instance.owner == owner &&
        (instance.aid_length != 0 ||
         (instance.owner_heap && instance.owner_heap->hasLiveObjects()))) {
      return true;
    }
  }
  return false;
}

bool Context::hasForeignArrayReferenceToAppletOwner(
    const japplet_ID_t owner) noexcept {
  for (auto &instance : this->applet_instances) {
    if (instance.owner != owner || !instance.owner_heap) continue;
    return Heap::hasForeignArrayReferenceToAppletOwner(
        this->applet_package_ID, owner, *instance.owner_heap);
  }
  return false;
}


/**
 * Default constructor
 *
 * @param[packageID] Starting package ID.
 */
Context::Context(const japplet_ID_t appletID,
                 const jpackage_ID_t packageID)
    : applet_instances(1), applet_package_ID(packageID), stack(), heap(appletID) {
  this->activeAppletInstance().owner = appletID;
  this->activeAppletInstance().owner_heap =
      std::make_shared<Heap>(appletID, this->heap);
  for (Context *&context : retained_contexts) {
    if (context != nullptr) continue;
    context = this;
    return;
  }
  throw Exceptions::RuntimeException;
}

namespace {
struct TransactionAllocation {
  Context *context;
  jref_t reference;
};
std::vector<TransactionAllocation> transaction_allocations;

// JCRE 7.6.3: references to objects created in an aborted transaction become
// null. Persistent fields were rolled back already; null the typed stack slots
// and transient reference arrays, which no record snapshot covers.
// shortcut: bytecode, makeTransient* and buildKey allocations are tracked;
// extend noteTransactionAllocation callers if an applet relies on other cases.
void on_applet_transaction_end(const bool aborted) {
  if (aborted) {
    for (const auto &allocation : transaction_allocations) {
      allocation.context->getStack().nullReference(
          allocation.reference, allocation.context->getAppletPackageID());
      for (Context *context : retained_contexts) {
        if (context != nullptr && context != allocation.context) {
          context->getStack().nullReference(
              allocation.reference, allocation.context->getAppletPackageID(),
              false);
        }
      }
      allocation.context->getHeap().nullTransientReferences(allocation.reference);
      // B9: other contexts may hold it in volatile arrays or fields.
      Heap::nullAbortedForeignReferences(allocation.context->getAppletPackageID(),
                                         allocation.reference);
    }
  }
  transaction_allocations.clear();
}

const bool transaction_end_hook_registered = [] {
  FlashMemory_Handler::setAppletTransactionEndHook(&on_applet_transaction_end);
  return true;
}();
} // namespace

void Context::noteTransactionAllocation(const jref_t reference) {
  if (FlashMemory_Handler::appletWriteTransactionActive()) {
    transaction_allocations.push_back({this, reference});
  }
}

#ifdef CHOUPI_ENABLE_OBJECT_DELETION
extern "C" void choupi_forget_object_deletion_request_context(
    const Context *context) noexcept;
#endif

Context::~Context() noexcept {
  // The pinned global APDU buffer lives as long as its context (finding #2).
  if (this->apdu_object_ref.isGlobalInstance()) {
    Heap::releaseGlobalInstance(this->apdu_object_ref);
  }
  if (this->apdu_buffer_ref.isGlobalArray()) {
    Heap::releaseGlobalArray(this->apdu_buffer_ref);
  }
  transaction_allocations.erase(
      std::remove_if(transaction_allocations.begin(), transaction_allocations.end(),
                     [this](const TransactionAllocation &allocation) {
                       return allocation.context == this;
                     }),
      transaction_allocations.end());
  for (Context *&context : retained_contexts) {
    if (context == this) context = nullptr;
  }
  // RES-17 (v0.4.1 review F-04): a peer's saved foreign root result into this
  // heap dangles once the heap is gone (package DELETE, or a context rebuilt
  // with a new handle table), and would make every coordinated collection
  // incomplete. Readers use the slot only right after a fresh run sets it.
  for (Context *context : retained_contexts) {
    if (context == nullptr) continue;
    Stack::ReferenceValue peer_root{};
    if (context->stack.getRootReferenceReturnValue(peer_root) &&
        peer_root.owner == this->applet_package_ID) {
      context->stack.clearRootReturnValue();
    }
  }
  if (active_context == this) active_context = nullptr;
  for (const AppletInstanceState &instance : this->applet_instances) {
    if (!instance.object_deletion_requested || instance.aid_length < 5 ||
        instance.aid_length > instance.aid.size()) {
      continue;
    }
    CarriedDeletionRequest &entry = carried_object_deletion_requests[instance.owner];
    entry.pending = true;
    entry.package_id = this->applet_package_ID;
    entry.aid_length = instance.aid_length;
    entry.aid = instance.aid;
  }
#ifdef CHOUPI_ENABLE_OBJECT_DELETION
  choupi_forget_object_deletion_request_context(this);
#endif
}

/**
 * Get current context ID.
 *
 * @return current context ID
 */
jpackage_ID_t Context::getCurrentPackageID() noexcept {
  jpackage_ID_t package_id = this->applet_package_ID;
  this->stack.getCurrentPackageID(package_id);
  return package_id;
}

/**
 * Get applet class ID.
 *
 * @return current applet class ID
 */
jpackage_ID_t Context::getAppletID() const noexcept {
  return this->activeAppletInstance().owner;
}

jpackage_ID_t Context::getAppletPackageID() const noexcept {
  return this->applet_package_ID;
}

bool Context::setAppletAID(const uint8_t *aid,
                           const uint8_t aid_length) noexcept {
  this->activeAppletInstance().aid.fill(0);
  this->activeAppletInstance().aid_length = 0;
  this->activeAppletInstance().aid_object_ref = jref_t();
  if (aid == nullptr || aid_length < 5 || aid_length > this->activeAppletInstance().aid.size()) {
    return false;
  }
  std::copy(aid, aid + aid_length, this->activeAppletInstance().aid.begin());
  this->activeAppletInstance().aid_length = aid_length;
  return true;
}

bool Context::copyAppletAID(uint8_t aid[16],
                            uint8_t &aid_length) const noexcept {
  aid_length = this->activeAppletInstance().aid_length;
  if (aid == nullptr || aid_length < 5 || aid_length > this->activeAppletInstance().aid.size()) {
    aid_length = 0;
    return false;
  }
  std::copy_n(this->activeAppletInstance().aid.begin(), aid_length, aid);
  return true;
}

bool Context::copyPreviousContextAID(uint8_t aid[16],
                                     uint8_t &aid_length) const noexcept {
  aid_length = this->previous_context_aid_length;
  if (aid == nullptr || aid_length < 5 ||
      aid_length > this->previous_context_aid.size()) {
    aid_length = 0;
    return false;
  }
  std::copy_n(this->previous_context_aid.begin(), aid_length, aid);
  return true;
}

jref_t Context::getAppletAIDObjectRef() const noexcept {
  return this->activeAppletInstance().aid_object_ref;
}

void Context::setAppletAIDObjectRef(const jref_t reference) noexcept {
  this->activeAppletInstance().aid_object_ref = reference;
}

void Context::markAppletRegistered(const jref_t applet_ref) noexcept {
  this->activeAppletInstance().registered_applet_ref = applet_ref;
  this->activeAppletInstance().registered = true;
}

bool Context::wasAppletRegistered() const noexcept {
  return this->activeAppletInstance().registered;
}

jref_t Context::getRegisteredAppletRef() const noexcept {
  return this->activeAppletInstance().registered_applet_ref;
}

void Context::setAppletInstallationActive(const bool active) noexcept {
  this->activeAppletInstance().installation_active = active;
}

bool Context::isAppletInstallationActive() const noexcept {
  return this->activeAppletInstance().installation_active;
}

bool Context::restoreAppletInstance(const jpackage_ID_t package_id,
                                   const jclass_index_t class_index) noexcept {
  this->activeAppletInstance().restored = false;
  this->activeAppletInstance().restored_applet_ref = jref_t();
  try {
    const fs::Tag tag = FlashMemory_Handler::getAppletInstanceTag(
        this->activeAppletInstance().owner, package_id, class_index);
    const jref_t reference =
        FlashMemory_Handler::getPersistentField_Reference(tag, this->getHeap());
    if (reference.isNullPointer() || reference.isArray()) {
#ifdef CHOUPI_ENABLE_TELEMETRY
      std::printf("CHOUPI:RESTORE_REF null=%u array=%u package=%u class=%04X\r\n",
                  reference.isNullPointer() ? 1u : 0u,
                  reference.isArray() ? 1u : 0u,
                  static_cast<unsigned>(package_id),
                  static_cast<unsigned>(class_index));
      std::fflush(stdout);
#endif
      return false;
    }
    const auto instance = this->getHeap().getInstance(reference);
    if (instance->getPackageID() != package_id ||
        instance->getClassIndex() != class_index) {
#ifdef CHOUPI_ENABLE_TELEMETRY
      std::printf("CHOUPI:RESTORE_MISMATCH got=%u/%04X want=%u/%04X\r\n",
                  static_cast<unsigned>(instance->getPackageID()),
                  static_cast<unsigned>(instance->getClassIndex()),
                  static_cast<unsigned>(package_id),
                  static_cast<unsigned>(class_index));
      std::fflush(stdout);
#endif
      return false;
    }
    (void)instance->getFields();
    this->activeAppletInstance().restored_applet_ref = reference;
    this->activeAppletInstance().restored = true;
    adopt_carried_object_deletion_request(
        this->activeAppletInstance().owner,
        this->activeAppletInstance().aid.data(),
        this->activeAppletInstance().aid_length,
        this->activeAppletInstance().object_deletion_requested);
    return true;
  } catch (Exceptions exception) {
#ifdef CHOUPI_ENABLE_TELEMETRY
    std::printf("CHOUPI:RESTORE_EXCEPTION id=%u\r\n",
                static_cast<unsigned>(exception));
#ifndef PC_VERSION
    uint8_t recorded = 0;
    uint16_t failed_package = 0;
    uint16_t failed_class = 0;
    uint16_t failed_field = 0;
    uint8_t failed_type = 0;
    uint8_t failed_stage = 0;
    uint8_t failed_exception = 0;
    choupi_vm_persistent_restore_failure_state(
        &recorded, &failed_package, &failed_class, &failed_field,
        &failed_type, &failed_stage, &failed_exception);
    if (recorded != 0) {
      std::printf("CHOUPI:RESTORE_FIELD_FAIL package=%u class=%04X field=%u "
                  "type=%u stage=%u exception=%u\r\n",
                  static_cast<unsigned>(failed_package),
                  static_cast<unsigned>(failed_class),
                  static_cast<unsigned>(failed_field),
                  static_cast<unsigned>(failed_type),
                  static_cast<unsigned>(failed_stage),
                  static_cast<unsigned>(failed_exception));
    }
#endif
    std::fflush(stdout);
#endif
    return false;
  } catch (...) {
#ifdef CHOUPI_ENABLE_TELEMETRY
    std::printf("CHOUPI:RESTORE_EXCEPTION id=unknown\r\n");
    std::fflush(stdout);
#endif
    return false;
  }
}

bool Context::hasRestoredAppletInstance() const noexcept {
  return this->activeAppletInstance().restored;
}

jref_t Context::getRestoredAppletRef() const noexcept {
  return this->activeAppletInstance().restored_applet_ref;
}

void Context::setAppletActive(const bool active) noexcept {
  this->activeAppletInstance().active = active;
  if (active) {
    return;
  }
  for (auto &entry : this->activeAppletInstance().remote_objects) {
    entry.session_reference = false;
    if (!entry.exported) {
      entry.reference = jref_t();
      entry.object_id = 0xffff;
    }
  }
}

bool Context::isAppletActive() const noexcept {
  return this->activeAppletInstance().active;
}

void Context::discardCarriedObjectDeletionRequests(
    const jpackage_ID_t package_id, const uint8_t *aid,
    const uint8_t aid_length) noexcept {
  for (CarriedDeletionRequest &entry : carried_object_deletion_requests) {
    if (!entry.pending) continue;
    const bool package_match = package_id != 0 && entry.package_id == package_id;
    const bool aid_match =
        aid != nullptr && aid_length == entry.aid_length &&
        std::equal(aid, aid + aid_length, entry.aid.begin());
    if (package_match || aid_match) entry = CarriedDeletionRequest{};
  }
}

void Context::requestObjectDeletion() noexcept {
  this->activeAppletInstance().object_deletion_requested = true;
}

bool Context::isObjectDeletionRequested() const noexcept {
  return this->activeAppletInstance().object_deletion_requested;
}

void Context::clearObjectDeletionRequest() noexcept {
  this->activeAppletInstance().object_deletion_requested = false;
}

bool Context::canAllocateDeselectTransientArray() const noexcept {
  for (const auto &instance : this->applet_instances) {
    if (instance.active || instance.installation_active) return true;
  }
  return false;
}

void Context::clearShareableSessionState() noexcept {
  for (auto &instance : this->applet_instances) {
    instance.shareable_proxies = {};
    instance.shareable_object_roots.fill(jref_t{});
  }
}

uint16_t Context::exportRemoteObject(const jref_t reference) {
  for (auto &entry : this->activeAppletInstance().remote_objects) {
    if (entry.object_id != 0xffff && entry.reference == reference) {
      entry.exported = true;
      return entry.object_id;
    }
  }

  RemoteObjectEntry *free_entry = nullptr;
  for (auto &entry : this->activeAppletInstance().remote_objects) {
    if (entry.object_id == 0xffff) {
      free_entry = &entry;
      break;
    }
  }
  if (free_entry == nullptr) {
    return 0xffff;
  }

  for (uint32_t attempt = 0; attempt < 0xffffu; ++attempt) {
    const uint16_t candidate = this->activeAppletInstance().next_remote_object_id++;
    if (this->activeAppletInstance().next_remote_object_id == 0xffff) {
      this->activeAppletInstance().next_remote_object_id = 1;
    }
    bool in_use = false;
    for (const auto &entry : this->activeAppletInstance().remote_objects) {
      if (entry.object_id == candidate) {
        in_use = true;
        break;
      }
    }
    if (!in_use && candidate != 0xffff) {
      free_entry->reference = reference;
      free_entry->object_id = candidate;
      free_entry->exported = true;
      return candidate;
    }
  }
  return 0xffff;
}

void Context::unexportRemoteObject(const jref_t reference) noexcept {
  for (auto &entry : this->activeAppletInstance().remote_objects) {
    if (entry.object_id != 0xffff && entry.reference == reference) {
      entry.exported = false;
      if (!this->activeAppletInstance().active || !entry.session_reference) {
        entry.reference = jref_t();
        entry.object_id = 0xffff;
        entry.session_reference = false;
      }
      return;
    }
  }
}

bool Context::retainRemoteObjectForSession(const jref_t reference) noexcept {
  for (auto &entry : this->activeAppletInstance().remote_objects) {
    if (entry.object_id != 0xffff && entry.reference == reference &&
        entry.exported) {
      entry.session_reference = true;
      return true;
    }
  }
  return false;
}

uint16_t Context::remoteObjectId(const jref_t reference) const noexcept {
  for (const auto &entry : this->activeAppletInstance().remote_objects) {
    if (entry.object_id != 0xffff && entry.reference == reference &&
        entry.exported) {
      return entry.object_id;
    }
  }
  return 0xffff;
}

bool Context::remoteObject(const uint16_t object_id,
                           jref_t &reference) const noexcept {
  if (object_id == 0xffff) {
    return false;
  }
  for (const auto &entry : this->activeAppletInstance().remote_objects) {
    if (entry.object_id == object_id &&
        (entry.exported ||
         (this->activeAppletInstance().active && entry.session_reference))) {
      reference = entry.reference;
      return true;
    }
  }
  return false;
}

jref_t Context::findShareableProxy(const uint8_t *server_aid,
                                   const uint8_t server_aid_length,
                                   const jref_t server_reference) const noexcept {
  if (server_aid == nullptr || server_aid_length < 5 ||
      server_aid_length > 16 || server_reference.isNullPointer() ||
      server_reference.isArray()) {
    return jref_t{};
  }
  for (const auto &entry : this->activeAppletInstance().shareable_proxies) {
    if (entry.proxy_reference.isNullPointer() ||
        entry.server_aid_length != server_aid_length ||
        entry.server_reference != server_reference) {
      continue;
    }
    if (std::equal(server_aid, server_aid + server_aid_length,
                   entry.server_aid.begin())) {
      return entry.proxy_reference;
    }
  }
  return jref_t{};
}

bool Context::isShareableProxy(const jref_t proxy_reference) const noexcept {
  if (proxy_reference.isNullPointer() || proxy_reference.isArray()) return false;
  for (const auto &entry : this->activeAppletInstance().shareable_proxies) {
    if (entry.proxy_reference == proxy_reference &&
        !entry.proxy_reference.isNullPointer()) {
      return true;
    }
  }
  return false;
}

bool Context::isStaleShareableProxy(const jref_t reference) noexcept {
  if (this->isShareableProxy(reference) || reference.isNullPointer() ||
      reference.isArray() || reference.isGlobalInstance()) {
    return false;
  }
  try {
    const auto instance = this->getHeap().getInstance(reference);
    return instance->isShareableProxyPlaceholder();
  } catch (...) {
    return false;
  }
}

bool Context::registerShareableProxy(const jref_t proxy_reference,
                                     const uint8_t *server_aid,
                                     const uint8_t server_aid_length,
                                     const jref_t server_reference,
                                     const jpackage_ID_t server_package_id) noexcept {
  if (proxy_reference.isNullPointer() || proxy_reference.isArray() ||
      server_aid == nullptr || server_aid_length < 5 || server_aid_length > 16 ||
      server_reference.isNullPointer() || server_reference.isArray()) {
    return false;
  }
  try {
    const auto proxy = this->getHeap().getInstance(proxy_reference);
    proxy->setShareableProxyPlaceholder();
  } catch (...) {
    // Keep the registry helper usable in isolated tests with synthetic refs.
    // The VM's production proxy creation path allocates this object in the
    // same heap before registering it.
  }
  for (auto &entry : this->activeAppletInstance().shareable_proxies) {
    if (!entry.proxy_reference.isNullPointer()) {
      if (entry.proxy_reference == proxy_reference) {
        return entry.server_reference == server_reference &&
               entry.server_package_id == server_package_id &&
               entry.server_aid_length == server_aid_length &&
               std::equal(server_aid, server_aid + server_aid_length,
                          entry.server_aid.begin());
      }
      continue;
    }
    entry.proxy_reference = proxy_reference;
    entry.server_reference = server_reference;
    entry.server_package_id = server_package_id;
    std::copy(server_aid, server_aid + server_aid_length,
              entry.server_aid.begin());
    entry.server_aid_length = server_aid_length;
    return true;
  }
  return false;
}

void Context::forgetShareableProxiesForPackage(
    const jpackage_ID_t server_package_id) noexcept {
  for (auto &instance : this->applet_instances) {
    for (auto &proxy : instance.shareable_proxies) {
      if (!proxy.proxy_reference.isNullPointer() &&
          proxy.server_package_id == server_package_id) {
        proxy = ShareableProxyEntry{};
      }
    }
  }
}

bool Context::hasShareableProxyTo(const uint8_t *server_aid,
                                  const uint8_t server_aid_length,
                                  const jpackage_ID_t server_package_id,
                                  const bool whole_package) noexcept {
  // A proxy entry stays registered for the whole card session, even after the
  // client dropped its reference. Count it only while the client can still
  // reach the proxy from its own roots, ignoring the proxy table itself (as
  // JCRE deletion refuses only objects still referenced by another applet).
  std::vector<jref_t> roots;
  bool roots_ready = false;
  for (const auto &instance : this->applet_instances) {
    for (const auto &proxy : instance.shareable_proxies) {
      if (proxy.proxy_reference.isNullPointer()) continue;
      const bool matches =
          whole_package
              ? proxy.server_package_id == server_package_id
              : (server_aid != nullptr &&
                 proxy.server_aid_length == server_aid_length &&
                 std::equal(server_aid, server_aid + server_aid_length,
                            proxy.server_aid.begin()));
      if (!matches) continue;
      try {
        if (!roots_ready) {
          this->appendRootReferences(roots);
          // References stored in other applets' statics (a proxy handed on to
          // a third applet) are retained roots of this package.
          (void)this->appendRetainedRootsForPackage(this->applet_package_ID, roots);
          // Drop one occurrence per proxy-table entry; a proxy that is also a
          // direct root elsewhere (a static field) keeps its other occurrence.
          for (const auto &table_instance : this->applet_instances) {
            for (const auto &entry : table_instance.shareable_proxies) {
              if (entry.proxy_reference.isNullPointer()) continue;
              const auto found =
                  std::find(roots.begin(), roots.end(), entry.proxy_reference);
              if (found != roots.end()) roots.erase(found);
            }
          }
          roots_ready = true;
        }
        if (this->getHeap().isReachableFrom(roots, proxy.proxy_reference)) {
          return true;
        }
      } catch (...) {
        return true; // fail safe: refuse DELETE
      }
    }
  }
  return false;
}

bool Context::getShareableProxy(const jref_t proxy_reference,
                                uint8_t server_aid[16],
                                uint8_t &server_aid_length,
                                jref_t &server_reference) const noexcept {
  server_aid_length = 0;
  server_reference = jref_t{};
  if (proxy_reference.isNullPointer() || proxy_reference.isArray() ||
      server_aid == nullptr) {
    return false;
  }
  for (const auto &entry : this->activeAppletInstance().shareable_proxies) {
    if (entry.proxy_reference != proxy_reference ||
        entry.server_aid_length < 5 || entry.server_aid_length > 16 ||
        entry.server_reference.isNullPointer() ||
        entry.server_reference.isArray()) {
      continue;
    }
    std::copy_n(entry.server_aid.begin(), entry.server_aid_length, server_aid);
    server_aid_length = entry.server_aid_length;
    server_reference = entry.server_reference;
    return true;
  }
  return false;
}

bool Context::retainShareableObjectRoot(const jref_t reference,
                                        bool *newly_retained) noexcept {
  if (newly_retained != nullptr) *newly_retained = false;
  if (reference.isNullPointer() || reference.isArray() ||
      reference.isGlobalInstance()) {
    return false;
  }
  for (auto &existing : this->activeAppletInstance().shareable_object_roots) {
    if (existing == reference) return true;
    if (existing.isNullPointer()) {
      existing = reference;
      if (newly_retained != nullptr) *newly_retained = true;
      return true;
    }
  }
  return false;
}

void Context::releaseShareableObjectRoot(const jref_t reference,
                                          const japplet_ID_t owner) noexcept {
  if (reference.isNullPointer()) return;
  for (auto &instance : this->applet_instances) {
    if (instance.owner != owner) continue;
    for (auto &root : instance.shareable_object_roots) {
      if (root == reference) {
        root = jref_t{};
        return;
      }
    }
    return;
  }
}

void Context::setAPDUBufferRef(const jref_t reference,
                               const uint16_t incoming_length,
                               const uint16_t expected_response_length,
                               const bool has_expected_response_length,
                               const uint8_t data_offset) noexcept {
  this->apdu_buffer_ref = reference;
  this->apdu_incoming_length = incoming_length;
  this->apdu_data_offset = data_offset;
  this->apdu_expected_response_length = expected_response_length;
  this->apdu_has_expected_response_length = has_expected_response_length;
  this->apdu_response_declared_length = 0;
  this->apdu_response_sent_length = 0;
  this->apdu_state = 0;
  this->apdu_outgoing_no_chaining = false;
  this->apdu_response_data.fill(0);
  this->apdu_outgoing_offset = 0;
  this->apdu_outgoing_length = 0;
  this->apdu_outgoing_buffer_ref = reference;
  this->apdu_outgoing_buffer.reset();
}

void Context::setAPDUJavaBuffer(std::shared_ptr<JC_Array> buffer) {
  if (!buffer || buffer->getType() != JAVA_ARRAY_T_BYTE || buffer->size() < 5) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  this->apdu_java_buffer = std::move(buffer);
}

std::shared_ptr<JC_Array> Context::getAPDUJavaBuffer() const noexcept {
  return this->apdu_java_buffer;
}

jref_t Context::getAPDUBufferRefFor(const jref_t receiver) {
  if (!receiver.isGlobalInstance()) {
    throw Exceptions::SecurityException;
  }
  const auto matches = [receiver](const Context *context) {
    return context != nullptr && context->apdu_process_active &&
           context->apdu_object_ref == receiver &&
           context->apdu_buffer_ref.isGlobalArray();
  };
  if (matches(active_context)) {
    return active_context->apdu_buffer_ref;
  }
  // An SIO call may temporarily switch to a different applet context.
  for (const Context *context : retained_contexts) {
    if (matches(context)) {
      return context->apdu_buffer_ref;
    }
  }
  throw Exceptions::SecurityException;
}

jref_t Context::getAPDUBufferRef() const noexcept {
  return this->apdu_buffer_ref;
}

void Context::setAPDUObjectRef(const jref_t reference) noexcept {
  this->apdu_object_ref = reference;
}

jref_t Context::getAPDUObjectRef() const noexcept {
  return this->apdu_object_ref;
}

void Context::setAPDUProcessActive(const bool active) noexcept {
  this->apdu_process_active = active;
}

bool Context::isAPDUProcessActive() const noexcept {
  return this->apdu_process_active;
}

void Context::requireAPDUIncomingState() {
  if (this->apdu_state != 1 && this->apdu_state != 2) {
    this->pending_apdu_exception_reason = 1; // APDUException.ILLEGAL_USE
    throw Exceptions::APDUException;
  }
}

uint16_t Context::getAPDUIncomingLength() {
  this->requireAPDUIncomingState();
  return this->apdu_incoming_length;
}

uint8_t Context::getAPDUDataOffset() {
  this->requireAPDUIncomingState();
  return this->apdu_data_offset;
}

uint16_t Context::getAPDUExpectedResponseLength() const noexcept {
  return this->apdu_has_expected_response_length
             ? this->apdu_expected_response_length
             : 256; // case 3 (no Le): JCMATHLIB-CASE3-OUTGOING
}

uint16_t Context::beginAPDUOutgoing(const bool no_chaining) {
  if (this->getAPDUExpectedResponseLength() == 0 ||
      (this->apdu_state != 0 && this->apdu_state != 1 &&
       this->apdu_state != 2)) {
    this->pending_apdu_exception_reason = 1; // APDUException.ILLEGAL_USE
    throw Exceptions::APDUException;
  }
  // A case-3 command (no Le) may still return data, as on lenient cards
  // (user decision 2026-11-30, JCMATHLIB-CASE3-OUTGOING): report 256, the
  // value used when Le is unknown, and allow that many bytes.
  if (!this->apdu_has_expected_response_length) {
    this->apdu_expected_response_length = 256;
    this->apdu_has_expected_response_length = true;
  }
  this->apdu_outgoing_no_chaining = no_chaining;
  this->apdu_state = 3;
  return this->apdu_expected_response_length;
}

void Context::setAPDUOutgoingLength(const jshort_t length) {
  if (this->apdu_state != 3) {
    this->pending_apdu_exception_reason = 1; // APDUException.ILLEGAL_USE
    throw Exceptions::APDUException;
  }
  // The transport assigns the buffer before any applet call to getBuffer().
  const bool extended = !this->apdu_buffer_ref.isNullPointer() &&
                        this->heap.getArray(this->apdu_buffer_ref)->size() > 260;
  const uint16_t limit = extended
      ? static_cast<uint16_t>(this->apdu_response_data.size()) : 256;
  if (length < 0 || length > limit ||
      (this->apdu_outgoing_no_chaining &&
       (length > pico_jcvm::kCcidMaxIfsd - 2 ||
        length > this->apdu_expected_response_length))) {
    this->pending_apdu_exception_reason = 3; // APDUException.BAD_LENGTH
    throw Exceptions::APDUException;
  }
  this->apdu_response_declared_length = length;
  this->apdu_response_sent_length = 0;
  this->apdu_outgoing_length = 0;
  this->apdu_outgoing_offset = 0;
  this->apdu_state = 4;
}

uint8_t Context::getAPDUState() const noexcept { return this->apdu_state; }

bool Context::isAPDUOutgoingNoChaining() const noexcept {
  return this->apdu_outgoing_no_chaining;
}

void Context::waitAPDUExtension() {
  if (static_cast<jbyte_t>(this->apdu_state) < 0) {
    this->pending_apdu_exception_reason = 4; // APDUException.IO_ERROR
    throw Exceptions::APDUException;
  }
  if (this->apdu_outgoing_no_chaining) {
    this->pending_apdu_exception_reason = 1; // APDUException.ILLEGAL_USE
    throw Exceptions::APDUException;
  }
  // The CCID transport owns command timing while the VM runs synchronously.
}

void Context::markAPDUIncomingReceived() {
  if (this->apdu_state != 0) {
    this->pending_apdu_exception_reason = 1; // APDUException.ILLEGAL_USE
    throw Exceptions::APDUException;
  }
  this->apdu_state = 2;
}

jshort_t Context::receiveAPDUBytes(const jshort_t offset) {
  this->requireAPDUIncomingState();
  if (offset < 0 || this->apdu_buffer_ref.isNullPointer() ||
      static_cast<uint16_t>(offset) >
          this->heap.getArray(this->apdu_buffer_ref)->size()) {
    this->pending_apdu_exception_reason = 2; // APDUException.BUFFER_BOUNDS
    throw Exceptions::APDUException;
  }
  // The transport already buffered all input for setIncomingAndReceive().
  return 0;
}

void Context::setAPDUOutgoing(std::shared_ptr<JC_Array> buffer,
                              const jshort_t offset,
                              const jshort_t length) {
  if (!buffer || buffer->getType() != JAVA_ARRAY_T_BYTE) {
    throw Exceptions::NullPointerException;
  }
  if (this->apdu_state != 4 && this->apdu_state != 5) {
    this->pending_apdu_exception_reason = 1; // APDUException.ILLEGAL_USE
    throw Exceptions::APDUException;
  }
  if (offset < 0 || length < 0 ||
      static_cast<uint32_t>(offset) + length > buffer->size()) {
    this->pending_apdu_exception_reason = 2; // APDUException.BUFFER_BOUNDS
    throw Exceptions::APDUException;
  }
  if (static_cast<uint32_t>(this->apdu_response_sent_length) + length >
      this->apdu_response_declared_length) {
    this->pending_apdu_exception_reason = 1; // APDUException.ILLEGAL_USE
    throw Exceptions::APDUException;
  }
  for (uint16_t index = 0; index < length; ++index) {
    this->apdu_response_data[this->apdu_response_sent_length + index] =
        static_cast<uint8_t>(buffer->getByteEntry(offset + index));
  }
  this->apdu_response_sent_length = static_cast<uint16_t>(
      this->apdu_response_sent_length + length);
  this->apdu_state = this->apdu_response_sent_length ==
                             this->apdu_response_declared_length
                         ? 6
                         : 5;
  this->apdu_outgoing_buffer = std::move(buffer);
  this->apdu_outgoing_offset = offset;
  this->apdu_outgoing_length = this->apdu_response_sent_length;
}

uint8_t Context::getAPDUOutgoingByte(const uint16_t index) const {
  if (index >= this->apdu_response_sent_length) {
    throw Exceptions::ArrayIndexOutOfBoundsException;
  }
  return this->apdu_response_data[index];
}

std::shared_ptr<JC_Array> Context::getAPDUOutgoingBuffer() const noexcept {
  return this->apdu_outgoing_buffer;
}

jref_t Context::getAPDUOutgoingBufferRef() const noexcept {
  return this->apdu_outgoing_buffer_ref;
}

uint16_t Context::getAPDUOutgoingOffset() const noexcept {
  return this->apdu_outgoing_offset;
}

uint16_t Context::getAPDUOutgoingLength() const noexcept {
  return this->apdu_outgoing_length;
}

void Context::resetSensitiveResult() noexcept {
  this->sensitive_result_kind = SensitiveResultKind::Unassigned;
  this->sensitive_result_boolean = false;
  this->sensitive_result_short = 0;
  this->sensitive_result_object = Stack::ReferenceValue{};
}

void Context::setSensitiveResultBoolean(const bool value) noexcept {
  this->sensitive_result_kind = SensitiveResultKind::Boolean;
  this->sensitive_result_boolean = value;
}

void Context::setSensitiveResultShort(const jshort_t value) noexcept {
  this->sensitive_result_kind = SensitiveResultKind::Short;
  this->sensitive_result_short = value;
}

void Context::setSensitiveResultObject(const jref_t value) noexcept {
  this->sensitive_result_kind = SensitiveResultKind::Object;
  this->sensitive_result_object =
      Stack::ReferenceValue{value, this->getAppletPackageID()};
}

void Context::assertSensitiveResultObject(const jref_t value) const {
  if (this->sensitive_result_kind != SensitiveResultKind::Object ||
      !Stack::referencesEqual(
          this->sensitive_result_object,
          Stack::ReferenceValue{value, this->getAppletPackageID()},
          this->getAppletPackageID())) {
    throw Exceptions::SecurityException;
  }
}

void Context::assertSensitiveResultBoolean(const bool value) const {
  if (this->sensitive_result_kind != SensitiveResultKind::Boolean ||
      this->sensitive_result_boolean != value) {
    throw Exceptions::SecurityException;
  }
}

void Context::assertSensitiveResultShort(const jshort_t value,
                                         const uint8_t comparison) const {
  if (this->sensitive_result_kind != SensitiveResultKind::Short) {
    throw Exceptions::SecurityException;
  }
  bool matches = false;
  switch (comparison) {
  case 0:
    matches = this->sensitive_result_short == value;
    break;
  case 1:
    matches = this->sensitive_result_short > value;
    break;
  case 2:
    matches = this->sensitive_result_short < value;
    break;
  default:
    break;
  }
  if (!matches) {
    throw Exceptions::SecurityException;
  }
}

void Context::setPendingSystemExceptionReason(const uint16_t reason) noexcept {
  this->pending_system_exception_reason = reason;
}

uint16_t Context::consumePendingAPDUExceptionReason() noexcept {
  const uint16_t reason = this->pending_apdu_exception_reason;
  this->pending_apdu_exception_reason = 1; // APDUException.ILLEGAL_USE
  return reason;
}

uint16_t Context::consumePendingSystemExceptionReason() noexcept {
  const uint16_t reason = this->pending_system_exception_reason;
  this->pending_system_exception_reason = 1;
  return reason;
}

void Context::setPendingCryptoExceptionReason(const uint16_t reason) noexcept {
  this->pending_crypto_exception_reason = reason;
}

uint16_t Context::consumePendingCryptoExceptionReason() noexcept {
  const uint16_t reason = this->pending_crypto_exception_reason;
  this->pending_crypto_exception_reason = 1;
  return reason;
}

void Context::setPendingTransactionExceptionReason(
    const uint16_t reason) noexcept {
  this->pending_transaction_exception_reason = reason;
}

uint16_t Context::consumePendingTransactionExceptionReason() noexcept {
  const uint16_t reason = this->pending_transaction_exception_reason;
  this->pending_transaction_exception_reason = 4;
  return reason;
}

void Context::adoptPendingExceptionReasonsFrom(Context &source) noexcept {
  this->pending_system_exception_reason =
      source.consumePendingSystemExceptionReason();
  this->pending_apdu_exception_reason = source.consumePendingAPDUExceptionReason();
  this->pending_crypto_exception_reason =
      source.consumePendingCryptoExceptionReason();
  this->pending_util_exception_reason = source.consumePendingUtilExceptionReason();
  this->pending_service_exception_reason =
      source.consumePendingServiceExceptionReason();
  this->pending_pin_exception_reason = source.consumePendingPINExceptionReason();
  this->pending_transaction_exception_reason =
      source.consumePendingTransactionExceptionReason();
}

void Context::appendRootReferences(
    std::vector<jref_t> &references) const {
  const auto append_reference = [](const jref_t reference, void *opaque) {
    static_cast<std::vector<jref_t> *>(opaque)->push_back(reference);
  };
  this->visitRootReferences(append_reference, &references);
}

void Context::visitRootReferences(const Heap::ReferenceVisitor visitor,
                                  void *visitor_context,
                                  const bool include_foreign_references) const {
  this->getHeap().visitRootReferences(visitor, visitor_context, false);
  this->getHeap().visitStaticReferenceRootsForPackage(
      this->applet_package_ID, visitor, visitor_context);
  // A persistent foreign reference whose source heap is not loaded (cold
  // start) is still a root: keep the live in-memory target, including its
  // RAM-only session state. shortcut: a failed scan only drops that state
  // (the persistent record is protected separately and fails closed).
  struct AliasRoots {
    const Heap *heap;
    Heap::ReferenceVisitor visitor;
    void *visitor_context;
  } alias_roots{&this->getHeap(), visitor, visitor_context};
  (void)PersistentInventory::visitForeignAliasTargetsToAppletOwner(
      alias_roots.heap->getOwner(),
      [](const PersistentInventory::Tag &target, void *opaque) {
        auto &state = *static_cast<AliasRoots *>(opaque);
        fs::Tag tag{};
        tag.len = target.len;
        std::memcpy(tag.value, target.value, target.len);
        jref_t loaded;
        if (state.heap->getPersistentReference(tag, loaded) &&
            !loaded.isNullPointer()) {
          state.visitor(loaded, state.visitor_context);
        }
        return true;
      },
      &alias_roots);
  Heap::visitGlobalArrayReferencesForPackage(
      this->applet_package_ID, visitor, visitor_context);
  if (include_foreign_references) {
    Heap::visitForeignArrayReferencesForPackage(
        this->applet_package_ID, visitor, visitor_context);
    Heap::visitForeignInstanceReferencesForPackage(
        this->applet_package_ID, visitor, visitor_context);
    // RES-17 (v0.4.1 review F-04): a per-context sweep must also keep what
    // other retained contexts hold into this package's heap: a saved foreign
    // root result, a cached static root and an SIO proxy's server object. The
    // coordinated collector (include_foreign_references=false) adds these
    // through visitRetainedRootsForPackage instead. A handle that is not this
    // heap's only makes the sweep incomplete, which frees nothing.
    for (const Context *context : retained_contexts) {
      if (context == nullptr || context == this) continue;
      context->heap.visitStaticReferenceRootsForPackage(
          this->applet_package_ID, visitor, visitor_context);
      Stack::ReferenceValue peer_root{};
      if (context->stack.getRootReferenceReturnValue(peer_root) &&
          peer_root.owner == this->applet_package_ID &&
          !peer_root.reference.isNullPointer()) {
        visitor(peer_root.reference, visitor_context);
      }
      for (const auto &instance : context->applet_instances) {
        for (const auto &proxy : instance.shareable_proxies) {
          if (proxy.server_package_id == this->applet_package_ID &&
              !proxy.server_reference.isNullPointer()) {
            visitor(proxy.server_reference, visitor_context);
          }
        }
      }
    }
  }
  for (const auto &instance : this->applet_instances) {
    for (const auto &entry : instance.remote_objects) {
      if (entry.object_id != 0xffff && !entry.reference.isNullPointer()) {
        visitor(entry.reference, visitor_context);
      }
    }
    for (const auto &entry : instance.shareable_proxies) {
      if (!entry.proxy_reference.isNullPointer()) {
        visitor(entry.proxy_reference, visitor_context);
      }
    }
    for (const auto &reference : instance.shareable_object_roots) {
      if (!reference.isNullPointer()) visitor(reference, visitor_context);
    }
    const jref_t instance_roots[] = {
        instance.aid_object_ref, instance.registered_applet_ref,
        instance.restored_applet_ref};
    for (const auto &reference : instance_roots) {
      if (!reference.isNullPointer()) visitor(reference, visitor_context);
    }
  }
  const jref_t direct_roots[] = {this->apdu_buffer_ref, this->apdu_object_ref,
                                 this->apdu_outgoing_buffer_ref};
  for (const jref_t &reference : direct_roots) {
    // Global JCRE objects (the APDU buffer and APDU object, finding #2) live
    // in the global heap and are not collected per applet.
    if (!reference.isNullPointer() && !reference.isGlobalArray() &&
        !reference.isGlobalInstance()) {
      visitor(reference, visitor_context);
    }
  }
  if (this->sensitive_result_kind == SensitiveResultKind::Object &&
      !this->sensitive_result_object.reference.isNullPointer() &&
      !this->sensitive_result_object.reference.isGlobalArray() &&
      !this->sensitive_result_object.reference.isGlobalInstance() &&
      (this->sensitive_result_object.owner == Stack::kCurrentReferenceOwner ||
       this->sensitive_result_object.owner == this->getAppletPackageID())) {
    visitor(this->sensitive_result_object.reference, visitor_context);
  }
  Stack::ReferenceValue root_return_reference{};
  if (this->stack.getRootReferenceReturnValue(root_return_reference) &&
      !root_return_reference.reference.isNullPointer() &&
      (root_return_reference.owner == Stack::kCurrentReferenceOwner ||
       root_return_reference.owner == Stack::kGlobalReferenceOwner ||
       root_return_reference.owner == this->getAppletPackageID())) {
    visitor(root_return_reference.reference, visitor_context);
  }
  const auto append_array_mirror = [&](const std::shared_ptr<JC_Array> &array) {
    // The global APDU buffer (finding #2) is not collected per applet.
    if (!array || array->getOwner().isGlobalHeap()) {
      return;
    }
    jref_t reference;
    if (!this->getHeap().getArrayReference(array.get(), reference)) {
      throw Exceptions::SecurityException;
    }
    visitor(reference, visitor_context);
  };
  append_array_mirror(this->apdu_java_buffer);
  append_array_mirror(this->apdu_outgoing_buffer);
}

/**
 * Get context Java Card stack.
 *
 * @return context Java Card stack.
 */
Stack &Context::getStack() noexcept { return this->stack; }

/**
 * Get context heap.
 *
 * @return context Java Card stack.
 */
Heap &Context::getHeap() noexcept {
  return *this->activeAppletInstance().owner_heap;
}

const Heap &Context::getHeap() const noexcept {
  return *this->activeAppletInstance().owner_heap;
}

/**
 * Get current package.
 *
 * @return current package.
 */
Package Context::getCurrentPackage() {
  return Package(this->getCurrentPackageID());
}

/**
 * Set the package ID for the active frame after an invoke instruction.
 *
 * @param[packageID] new executed package ID.
 */
void Context::changePackageID(const jpackage_ID_t packageID) noexcept {
  this->stack.setCurrentPackageID(packageID);
}

} // namespace jcvm
