#include "jc_handlers/flashmemory.hpp"
#include "heap.hpp"
#include "context.hpp"
#include "persistent_inventory.hpp"
#include "jc_types/jc_array.hpp"
#include "/home/agentdev/projects/pico2-jcvm/choupi/os/src/ffi.h"
#include "/home/agentdev/projects/pico2-jcvm/src/vm_filesystem.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <utility>
#include <vector>

namespace persistent_transaction_test {
void reset_counted_fs_calls();
unsigned int counted_fs_call_count();
void force_cursor_stall_after_one_result(uint8_t applet_owner);
void fail_erase_after(unsigned int successful_erases);
void fail_prefix_erase_after_one();
void fail_package_state_erase_after_one();
extern uint16_t instance_field_count;
std::vector<uint8_t> read(const uint8_t *tag, uint8_t length);
std::vector<uint8_t> read_durable(const uint8_t *tag, uint8_t length);
void seed(const uint8_t *tag, uint8_t tag_length, std::vector<uint8_t> value);
void fail_one_write();
void fail_write_after(unsigned int successful_writes);
std::vector<uint8_t> failed_write_tag();
void fail_one_read();
void fail_one_sync();
void fail_sync_times(unsigned int count);
unsigned int sync_count_value();
void start_array_allocation_tracking();
std::pair<unsigned int, unsigned int> stop_array_allocation_tracking();
bool track_array_allocations = false;
unsigned int tracked_array_allocations = 0;
unsigned int tracked_array_deallocations = 0;
extern bool dynamic_cap_present[8];
}
extern uint16_t persistent_transaction_test_pending_reason;

namespace persistent_transaction_test {
// Allocation fault injection: when >= 0, that many further scalar or array
// operator new calls succeed and the next one throws std::bad_alloc.
long allocations_before_failure = -1;
bool allocation_failure_injected = false;

bool take_injected_allocation_failure() {
  if (allocations_before_failure < 0) return false;
  if (allocations_before_failure == 0) {
    allocations_before_failure = -1;
    allocation_failure_injected = true;
    return true;
  }
  --allocations_before_failure;
  return false;
}
} // namespace persistent_transaction_test

void *operator new(const std::size_t size) {
  if (persistent_transaction_test::take_injected_allocation_failure()) {
    throw std::bad_alloc();
  }
  if (void *memory = std::malloc(size == 0 ? 1 : size)) return memory;
  throw std::bad_alloc();
}

void operator delete(void *memory) noexcept { std::free(memory); }

void operator delete(void *memory, std::size_t) noexcept {
  std::free(memory);
}

void *operator new[](const std::size_t size) {
  if (persistent_transaction_test::take_injected_allocation_failure()) {
    throw std::bad_alloc();
  }
  if (void *memory = std::malloc(size == 0 ? 1 : size)) {
    if (persistent_transaction_test::track_array_allocations)
      ++persistent_transaction_test::tracked_array_allocations;
    return memory;
  }
  throw std::bad_alloc();
}

// The library's nothrow forms (std::stable_sort's temporary buffer) are freed
// through the deletes above, so they must allocate with malloc too.
void *operator new(const std::size_t size, const std::nothrow_t &) noexcept {
  if (persistent_transaction_test::take_injected_allocation_failure()) {
    return nullptr;
  }
  return std::malloc(size == 0 ? 1 : size);
}

void *operator new[](const std::size_t size, const std::nothrow_t &) noexcept {
  if (persistent_transaction_test::take_injected_allocation_failure()) {
    return nullptr;
  }
  void *memory = std::malloc(size == 0 ? 1 : size);
  if (memory != nullptr && persistent_transaction_test::track_array_allocations)
    ++persistent_transaction_test::tracked_array_allocations;
  return memory;
}

void operator delete[](void *memory) noexcept {
  if (persistent_transaction_test::track_array_allocations)
    ++persistent_transaction_test::tracked_array_deallocations;
  std::free(memory);
}

void operator delete[](void *memory, std::size_t) noexcept {
  if (persistent_transaction_test::track_array_allocations)
    ++persistent_transaction_test::tracked_array_deallocations;
  std::free(memory);
}

namespace {
int failures = 0;

void expect(bool condition, const char *name) {
  if (condition) {
    std::printf("TEST:PASS %s\n", name);
  } else {
    std::printf("TEST:FAIL %s\n", name);
    ++failures;
  }
}

// GC tracing skips persistent instances whose package is not installed
// (heap.cpp visitChildReferences), so the fixture models a card on which
// every static package ID is installed.
void install_all_static_packages() {
  const uint8_t package_list_tag[] = {0x00};
  std::vector<uint8_t> package_bits(JCVM_MAX_PACKAGES / 8, 0);
  for (unsigned id = 0; id < jcvm::FlashMemory_Handler::DYNAMIC_PACKAGE_ID_FIRST;
       ++id) {
    package_bits[id / 8] |= static_cast<uint8_t>(1u << (id % 8));
  }
  persistent_transaction_test::seed(package_list_tag, sizeof(package_list_tag),
                                    package_bits);
}

jcvm::fs::Tag make_tag(uint8_t first) {
  jcvm::fs::Tag tag;
  tag.len = 3;
  tag.value[0] = 0xa0;
  tag.value[1] = 0x01;
  tag.value[2] = first;
  return tag;
}

bool array_reference_was_reclaimed(jcvm::Heap &heap,
                                   const jcvm::jref_t reference) {
  try {
    return heap.getArray(reference) == nullptr;
  } catch (jcvm::Exceptions) {
    return true;
  }
}

std::vector<uint8_t> byte_record(uint8_t value) {
  return {static_cast<uint8_t>(jcvm::FieldType::FIELD_TYPE_BYTE), value};
}

struct CandidateTags {
  std::vector<std::vector<uint8_t>> tags;
};

bool collect_candidate(const jcvm::PersistentInventory::Tag &tag,
                       void *opaque) {
  auto &captured = *static_cast<CandidateTags *>(opaque);
  captured.tags.emplace_back(tag.value, tag.value + tag.len);
  return true;
}

struct RootVectorContext {
  const std::vector<jcvm::jref_t> *roots;
};

bool enumerate_root_vector(jcvm::Heap::ReferenceVisitor visitor,
                           void *visitor_context, void *root_context) {
  if (visitor == nullptr || root_context == nullptr) return false;
  const auto &roots = *static_cast<RootVectorContext *>(root_context)->roots;
  for (const auto &root : roots) visitor(root, visitor_context);
  return true;
}
} // namespace


// Reviewer scratch test (SUSPECTED gap after 6fe10a85): a foreign root-return
// slot left in a peer context's stack is never cleared after consumption,
// package DELETE or the per-context instance-DELETE sweep.
static bool live(jcvm::Heap &heap, jcvm::jref_t ref) {
  try { return heap.getInstance(ref) != nullptr; } catch (jcvm::Exceptions) { return false; }
}

int main() {
  install_all_static_packages();
  jcvm::Context client(0x74, 0x34);
  // S1 control: committed foreign root keeps target alive (the 6fe10a85 fix).
  {
    jcvm::Context server(0x73, 0x33);
    const auto r = server.getHeap().addInstance(jcvm::JC_Instance(server.getHeap(), 0x33, 7));
    client.getStack().setRootReferenceReturnValue({r, 0x33});
    jcvm::Context *cs[] = {&server, &client};
    const auto s = server.collectHeaps(cs, 2);
    expect(s.complete && live(server.getHeap(), r), "S1_control_foreign_root_retains_target");

    // S2: instance-DELETE path in main.cpp choupi_vm_forget_deleted_applet_contexts
    // (collect_context) sweeps the server heap with its own roots only.
    std::vector<jcvm::jref_t> roots;
    server.appendRootReferences(roots);
    const auto local = server.getHeap().collectUnreachableFrom(roots);
    const bool swept = !live(server.getHeap(), r);
    std::printf("INFO S2 local_sweep complete=%u instances_reclaimed=%u target_live=%u\n",
                (unsigned)local.complete, (unsigned)local.instances_reclaimed, (unsigned)!swept);
    jcvm::Stack::ReferenceValue rv{};
    const bool still = client.getStack().getRootReferenceReturnValue(rv) && rv.reference == r;
    const auto s2 = server.collectHeaps(cs, 2);
    std::printf("INFO S2 after_local_sweep stale_root_kept=%u coordinated_complete=%u invalid=%u\n",
                (unsigned)still, (unsigned)s2.complete, (unsigned)s2.invalid_references);
    expect(!(swept && still), "S2_local_sweep_does_not_leave_dangling_foreign_root");
    expect(s2.complete, "S2_coordinated_gc_complete_after_local_sweep");
    // Handle reuse: a new unrelated allocation takes the stale handle.
    const auto r2 = server.getHeap().addInstance(jcvm::JC_Instance(server.getHeap(), 0x33, 7));
    std::printf("INFO S2 reused_handle=%u\n", (unsigned)(r2 == r));
  }
  // S3: server package deleted (context destroyed) and a package reinstalled
  // with the same package ID gets a fresh heap.
  {
    jcvm::Context server(0x73, 0x33);
    const auto r = server.getHeap().addInstance(jcvm::JC_Instance(server.getHeap(), 0x33, 7));
    (void)server.getHeap().addInstance(jcvm::JC_Instance(server.getHeap(), 0x33, 7));
    const auto r3 = server.getHeap().addInstance(jcvm::JC_Instance(server.getHeap(), 0x33, 7));
    (void)r;
    client.getStack().setRootReferenceReturnValue({r3, 0x33});
  }
  {
    jcvm::Stack::ReferenceValue rv{};
    const bool still = client.getStack().getRootReferenceReturnValue(rv);
    jcvm::Context reinstalled(0x73, 0x33);
    (void)reinstalled.getHeap().addInstance(jcvm::JC_Instance(reinstalled.getHeap(), 0x33, 7));
    jcvm::Context *cs[] = {&reinstalled, &client};
    const auto s3 = reinstalled.collectHeaps(cs, 2);
    std::printf("INFO S3 stale_root_after_package_delete=%u owner=%u coordinated_complete=%u invalid=%u\n",
                (unsigned)still, (unsigned)rv.owner, (unsigned)s3.complete, (unsigned)s3.invalid_references);
    expect(!still, "S3_package_delete_clears_foreign_root_return");
    expect(s3.complete, "S3_gc_complete_after_reinstall_same_package_id");
  }
  client.getStack().unwind(); // isolate S4 from the S3 stale root
  // S4: a peer heap's cached static root (library package 0x36 static #2)
  // owned by package 0x33, as visitRetainedRootsForPackage enumerates it.
  {
    jcvm::Context server(0x73, 0x33);
    jcvm::Context peer(0x76, 0x37);
    const auto r = server.getHeap().addInstance(jcvm::JC_Instance(server.getHeap(), 0x33, 7));
    peer.getHeap().setStaticReferenceRoot(0x36, 2, r, 0x33);
    jcvm::Context *cs[] = {&server, &peer};
    const auto before = server.collectHeaps(cs, 2);
    std::printf("INFO S4 coordinated_before complete=%u target_live=%u\n",
                (unsigned)before.complete, (unsigned)live(server.getHeap(), r));
    // collect_context_before_applet_delete(server): own roots only.
    std::vector<jcvm::jref_t> roots;
    server.appendRootReferences(roots);
    (void)server.getHeap().collectUnreachableFrom(roots);
    const bool swept = !live(server.getHeap(), r);
    const auto r2 = server.getHeap().addInstance(jcvm::JC_Instance(server.getHeap(), 0x33, 9));
    jcvm::jref_t cached; uint8_t owner = 0;
    const bool still = peer.getHeap().getStaticReferenceRoot(0x36, 2, cached, owner);
    std::printf("INFO S4 per_context_sweep reclaimed=%u peer_cache_kept=%u cached==new_object=%u\n",
                (unsigned)swept, (unsigned)still, (unsigned)(still && cached == r2));
    expect(!swept, "S4_per_context_sweep_respects_peer_static_root");
  }
  std::printf("TEST:SUMMARY fail=%d\n", failures);
  return failures == 0 ? 0 : 1;
}
