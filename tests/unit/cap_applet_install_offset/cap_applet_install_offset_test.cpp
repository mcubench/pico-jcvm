// INSTALL-OFFSET-DEFENCE-IN-DEPTH (CAP-06): the stored-CAP install-offset
// lookup must refuse offsets that are never install methods, independently
// of the LOAD/INSTALL validation that normally rejects them first.
#include "cap_applet_install_offset.hpp"

#include <cstdio>
#include <vector>

namespace {
const uint8_t kAid[] = {0xA0, 0x00, 0x00, 0x01, 0x51, 0x00, 0x06, 0x01, 0x01};

std::vector<uint8_t> appletComponent(uint16_t install_offset) {
  std::vector<uint8_t> payload = {1, sizeof(kAid)};
  payload.insert(payload.end(), kAid, kAid + sizeof(kAid));
  payload.push_back(static_cast<uint8_t>(install_offset >> 8));
  payload.push_back(static_cast<uint8_t>(install_offset));
  std::vector<uint8_t> code = {3, 0, static_cast<uint8_t>(payload.size())};
  code.insert(code.end(), payload.begin(), payload.end());
  return code;
}

int check(const char *name, uint16_t install_offset, bool expect_found) {
  const auto code = appletComponent(install_offset);
  uint16_t resolved = 0;
  const bool found = pico_jcvm::cap_applet::find_cap_applet_install_offset(
      code.data(), code.size(), kAid, sizeof(kAid), resolved);
  const bool ok = found == expect_found && (!found || resolved == install_offset);
  std::printf("TEST:%s %s\n", ok ? "PASS" : "FAIL", name);
  return ok ? 0 : 1;
}
} // namespace

int main() {
  int failures = 0;
  failures += check("valid_install_offset_resolves", 0x0123, true);
  failures += check("zero_install_offset_rejected", 0x0000, false);
  failures += check("inherited_marker_ffff_rejected", 0xFFFF, false);
  std::printf("TEST:SUMMARY pass=%d fail=%d\n", 3 - failures, failures);
  return failures == 0 ? 0 : 1;
}
