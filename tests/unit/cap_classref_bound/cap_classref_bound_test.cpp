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

namespace {
bool resolves(jcvm::Package &package, uint16_t offset) {
  jcvm::jc_cap_class_ref ref{};
  ref.internal_classref = HTONS(offset);
  try {
    return jcvm::ConstantPool_Handler(package).resolveClassref(ref).second != nullptr;
  } catch (jcvm::Exceptions) {
    return false;
  }
}

// Returns failures; counts truncated cases found.
int checkImage(const char *path, int &truncated_cases) {
  std::ifstream input(path, std::ios::binary);
  image.assign(std::istreambuf_iterator<char>(input), {});
  jcvm::Package package(56);
  const jcvm::JC_Cap cap = package.getCap();
  const auto *classes = cap.getClass();
  if (classes == nullptr || cap.getHeader() == nullptr) {
    std::printf("TEST:FAIL %s has_class_component\n", path);
    return 1;
  }
  const uint8_t minor = cap.getHeader()->minor_version;
  const bool cap23 = minor >= 3;
  const uint16_t size = NTOHS(classes->size);
  const uint8_t *info = classes->claz().data();
  int failures = 0;
  // Every real record resolves (CAP 2.1 starts at 0, 2.2+ after the pool).
  uint16_t start = minor >= 2 ? classes->classInfoStartOffset() : 0;
  unsigned interfaces = 0, plain = 0, remote = 0;
  bool all_resolved = true;
  while (start < size) {
    const bool interface = jcvm::isInterfaceRecord(info + start);
    if (interface) ++interfaces; else if ((info[start] >> 4) & JC_CAP_CLASS_ACC_REMOTE) ++remote; else ++plain;
    if (!resolves(package, start)) {
      all_resolved = false;
      std::printf("TEST:INFO %s record_refused offset=%u\n", path, start);
    }
    start = static_cast<uint16_t>(start + jcvm::recordSize(info + start, cap23));
  }
  all_resolved &= start == size;
  std::printf("TEST:%s all_real_records_resolve cap=2.%u interfaces=%u classes=%u remote=%u image=%s\n",
              all_resolved ? "PASS" : "FAIL", minor, interfaces, plain, remote, path);
  failures += all_resolved ? 0 : 1;
  // Offsets near the end whose fixed header fits but whose declared
  // tables (class) or superinterfaces (interface) run past the component.
  int class_cases = 0, interface_cases = 0;
  for (uint16_t offset = size - 1; offset > 0 && offset + 64 > size; --offset) {
    const bool interface = jcvm::isInterfaceRecord(info + offset);
    size_t need;
    if (interface) {
      if (interface_cases >= 3) continue;
      need = 1 + 2 * static_cast<size_t>(info[offset] & 0x0f);
    } else {
      if (class_cases >= 3 || offset + sizeof(jcvm::jc_cap_class_info) > size) continue;
      const auto *record = reinterpret_cast<const jcvm::jc_cap_class_info *>(info + offset);
      need = sizeof(jcvm::jc_cap_class_info) +
             2 * (static_cast<size_t>(record->public_method_table_count) +
                  record->package_method_table_count);
    }
    if (offset + need <= size) continue;
    (interface ? interface_cases : class_cases)++;
    ++truncated_cases;
    const bool refused = !resolves(package, offset);
    std::printf("TEST:%s %s_record_past_component offset=%u need=%zu size=%u image=%s\n",
                refused ? "PASS" : "FAIL", interface ? "interface" : "class",
                offset, need, size, path);
    failures += refused ? 0 : 1;
  }
  return failures;
}
} // namespace

int main(int argc, char **argv) {
  if (argc < 2) {
    std::fprintf(stderr, "usage: cap_classref_bound_test <load-code.bin>...\n");
    return 2;
  }
  int failures = 0, truncated = 0;
  for (int index = 1; index < argc; ++index) failures += checkImage(argv[index], truncated);
  if (truncated == 0) {
    std::printf("TEST:FAIL no_truncated_record_offset_found\n");
    ++failures;
  }
  std::printf("TEST:SUMMARY images=%d truncated_cases=%d fail=%d\n", argc - 1, truncated, failures);
  return failures == 0 ? 0 : 1;
}
