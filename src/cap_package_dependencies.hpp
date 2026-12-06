#ifndef PICO_JCVM_CAP_PACKAGE_DEPENDENCIES_HPP
#define PICO_JCVM_CAP_PACKAGE_DEPENDENCIES_HPP

#include "cap_execution_policy.hpp"
#include "cap_import_cycle.hpp"
#include "cap_store.hpp"
#include "jc_handlers/flashmemory.hpp"
#include "jc_handlers/jc_import.hpp"
#include "jc_handlers/package.hpp"

#include <cstdint>
#include <cstring>
#include <vector>

namespace cap_package_dependencies {

enum class CheckResult : uint8_t {
  no_dependents,
  dependent_package_exists,
  registry_error,
};

// Append the AIDs of a CAP's Import component. False when it is malformed.
inline bool appendImports(const jcvm::jc_cap_import_component *imports,
                          std::vector<pico_jcvm::CapAid> &out) {
  if (imports == nullptr) return true;
  const size_t component_size = NTOHS(imports->size);
  if (component_size < sizeof(imports->count)) return false;
  const size_t table_size = component_size - sizeof(imports->count);
  size_t pos = 0;
  for (uint8_t index = 0; index < imports->count; ++index) {
    if (table_size - (pos < table_size ? pos : table_size) <
        offsetof(jcvm::jc_cap_package_info, AID)) {
      return false;
    }
    const auto *info = reinterpret_cast<const jcvm::jc_cap_package_info *>(
        &imports->imported_packages[pos]);
    if (info->AID_length < 5 || info->AID_length > 16 ||
        info->size() > table_size - pos) {
      return false;
    }
    pico_jcvm::CapAid aid{};
    aid.length = info->AID_length;
    std::memcpy(aid.bytes, info->AID, aid.length);
    out.push_back(aid);
    pos += info->size();
  }
  return true;
}

// REV6-N2: whether storing this package would close an import cycle with
// packages already on the card. Fails closed on malformed metadata.
inline bool closesImportCycle(const uint8_t *package_aid,
                              const uint8_t package_aid_length,
                              const jcvm::jc_cap_import_component *imports) {
  try {
    pico_jcvm::CapAid self{};
    if (package_aid_length < 5 || package_aid_length > 16) return true;
    self.length = package_aid_length;
    std::memcpy(self.bytes, package_aid, package_aid_length);
    std::vector<pico_jcvm::CapAid> initial;
    if (!appendImports(imports, initial)) return true;
    bool malformed = false;
    const bool cycle = pico_jcvm::closes_import_cycle(
        self, initial.data(), initial.size(),
        [&malformed](const pico_jcvm::CapAid &aid,
                     std::vector<pico_jcvm::CapAid> &work) {
          uint8_t package_id = 0;
          if (!cap_store_find_package(aid.bytes, aid.length, package_id)) return;
          const jcvm::Package stored(package_id);
          if (!appendImports(stored.getCap().getImport(), work)) malformed = true;
        });
    return cycle || malformed;
  } catch (...) {
    return true;
  }
}

inline CheckResult findImporter(const uint8_t package_id) noexcept {
  uint8_t target_aid[16]{};
  uint8_t target_aid_length = 0;
  if (!cap_store_package_aid(package_id, target_aid, target_aid_length) ||
      target_aid_length < 5 || target_aid_length > sizeof(target_aid)) {
    return CheckResult::registry_error;
  }

  try {
    for (uint8_t offset = 0;
         offset < jcvm::cap_execution_policy::kDynamicPackageCount; ++offset) {
      const uint8_t candidate_id = static_cast<uint8_t>(
          jcvm::cap_execution_policy::kFirstDynamicPackageId + offset);
      if (candidate_id == package_id) continue;

      uint32_t candidate_length = 0;
      if (cap_store_data_for_package(candidate_id, &candidate_length) ==
          nullptr) {
        continue;
      }
      if (candidate_length == 0) return CheckResult::registry_error;

      const jcvm::Package candidate(candidate_id);
      const jcvm::JC_Cap cap = candidate.getCap();
      const jcvm::jc_cap_import_component *imports_component = cap.getImport();
      if (imports_component == nullptr) continue;

      jcvm::Import_Handler imports(candidate);
      for (uint8_t index = 0; index < imports_component->count; ++index) {
        const jcvm::jc_cap_package_info *imported =
            imports.getPackageAID(index);
        if (imported == nullptr || imported->AID_length < 5 ||
            imported->AID_length > 16) {
          return CheckResult::registry_error;
        }
        if (imported->AID_length == target_aid_length &&
            std::memcmp(imported->AID, target_aid, target_aid_length) == 0) {
          return CheckResult::dependent_package_exists;
        }
      }
    }
  } catch (...) {
    return CheckResult::registry_error;
  }
  return CheckResult::no_dependents;
}

} // namespace cap_package_dependencies

#endif // PICO_JCVM_CAP_PACKAGE_DEPENDENCIES_HPP
