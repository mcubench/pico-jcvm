// CAPIN-07: ConstantPool_Handler::resolveClassref must bound the whole class
// record it returns, not only its fixed header. LOAD validation normally
// guarantees record starts, so this harness feeds an internal classref that
// points near the end of a real Class component, where the 10-byte header
// fits but the method tables it declares run past the component.
#include "jc_handlers/flashmemory.hpp"
#include "jc_handlers/jc_cp.hpp"
#include "jc_handlers/jc_export.hpp"
#include "jc_handlers/jc_import.hpp"

#include <cstdio>
#include <fstream>
#include <iterator>
#include <vector>

namespace {
std::vector<uint8_t> image;
}

namespace jcvm {
JC_Cap FlashMemory_Handler::getCap(jpackage_ID_t) {
  return JC_Cap(static_cast<uint16_t>(image.size()), image.data());
}
const jclass_index_t Export_Handler::getExportedClassOffset(const uint16_t) const {
  throw Exceptions::SecurityException;
}
const jc_cap_package_info *Import_Handler::getPackageAID(const uint8_t) {
  throw Exceptions::SecurityException;
}
const jpackage_ID_t Import_Handler::getPackageIndex(const jc_cap_package_info *) {
  throw Exceptions::SecurityException;
}
// IS_INTERFACE names its struct unqualified, as VM code does.
bool isInterfaceRecord(const uint8_t *record) { return IS_INTERFACE(record) != 0; }
uint16_t recordSize(const uint8_t *record, bool cap23) {
  return IS_INTERFACE(record)
             ? reinterpret_cast<const jc_cap_interface_info *>(record)->getSize()
             : reinterpret_cast<const jc_cap_class_info *>(record)->getSize(cap23);
}
} // namespace jcvm

int main(int argc, char **argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: cap_classref_bound_test <load-code.bin>\n");
    return 2;
  }
  std::ifstream input(argv[1], std::ios::binary);
  image.assign(std::istreambuf_iterator<char>(input), {});
  jcvm::Package package(56);
  const jcvm::JC_Cap cap = package.getCap();
  const auto *classes = cap.getClass();
  if (classes == nullptr) return 2;
  const uint16_t size = NTOHS(classes->size);
  const uint8_t *info = classes->claz().data();
  // Find an offset whose class header fits but whose tables do not.
  int failures = 0, cases = 0;
  for (uint16_t offset = size - sizeof(jcvm::jc_cap_class_info);
       offset > size - 64 && cases < 3; --offset) {
    const auto *record = reinterpret_cast<const jcvm::jc_cap_class_info *>(info + offset);
    if (jcvm::isInterfaceRecord(info + offset)) continue;
    const size_t tables = (static_cast<size_t>(record->public_method_table_count) +
                           record->package_method_table_count) * 2;
    if (offset + sizeof(jcvm::jc_cap_class_info) + tables <= size) continue;
    ++cases;
    jcvm::jc_cap_class_ref ref{};
    ref.internal_classref = HTONS(offset);
    bool refused = false;
    try {
      (void)jcvm::ConstantPool_Handler(package).resolveClassref(ref);
    } catch (jcvm::Exceptions error) {
      refused = error == jcvm::Exceptions::SecurityException;
    }
    std::printf("TEST:%s classref_record_past_component offset=%u tables=%zu size=%u\n",
                refused ? "PASS" : "FAIL", offset, tables, size);
    failures += refused ? 0 : 1;
  }
  if (cases == 0) {
    std::printf("TEST:FAIL no_truncated_record_offset_found\n");
    return 1;
  }
  // Every real record start still resolves. CAP 2.1 has no signature pool:
  // records start at 0 (interfaces first); 2.2+ starts after the pool.
  const bool cap23 = cap.getHeader()->minor_version >= 3;
  uint16_t start = cap.getHeader()->minor_version >= 2 ? classes->classInfoStartOffset() : 0;
  unsigned records = 0;
  bool all_resolved = true;
  while (start < size) {
    jcvm::jc_cap_class_ref ref{};
    ref.internal_classref = HTONS(start);
    try {
      all_resolved &= jcvm::ConstantPool_Handler(package).resolveClassref(ref).second != nullptr;
    } catch (...) {
      all_resolved = false;
      std::printf("TEST:INFO record_refused offset=%u\n", start);
    }
    ++records;
    start = static_cast<uint16_t>(start + jcvm::recordSize(info + start, cap23));
  }
  all_resolved &= start == size && records > 0;
  std::printf("TEST:%s all_real_records_resolve records=%u\n", all_resolved ? "PASS" : "FAIL", records);
  failures += all_resolved ? 0 : 1;
  std::printf("TEST:SUMMARY pass=%d fail=%d\n", cases + 1 - failures, failures);
  return failures == 0 ? 0 : 1;
}
