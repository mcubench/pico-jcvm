// C7 (user decision 2026-11-29): once PUT KEY has changed the SCP03 keys,
// losing the keyset record must not fall back to the default 40..4F key.
#include "scp03.hpp"

#include <cstdio>
#include <map>
#include <string>
#include <vector>

#include "ffi.h"

namespace {
std::map<std::string, std::vector<uint8_t>> store;
std::string key(const uint8_t *tag, uint8_t length) {
  return std::string(reinterpret_cast<const char *>(tag), length);
}
int failures = 0;
void check(bool ok, const char *name) {
  std::printf("TEST:%s %s\n", ok ? "PASS" : "FAIL", name);
  failures += ok ? 0 : 1;
}
bool initialize_update() {
  Scp03Session session;
  const uint8_t apdu[] = {0x80, 0x50, 0x00, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00};
  uint8_t response[64];
  size_t length = 0;
  return session.initializeUpdate(apdu, sizeof(apdu), response, sizeof(response),
                                  length);
}
const std::string kKeyset("\x02\xfe" "GPKEYS", 8);
const std::string kMarker("\x02\xfe" "GPPERS", 8);
}  // namespace

// In-memory stand-ins for the filesystem calls scp03.cpp uses.
extern "C" {
uint8_t fs_length(const uint8_t *tag, uint8_t taglen, uint32_t *length) {
  auto it = store.find(key(tag, taglen));
  if (it == store.end()) return FS_STATUS_NO_SUCH_TAG;
  *length = static_cast<uint32_t>(it->second.size());
  return FS_STATUS_OK;
}
uint8_t fs_read(const uint8_t *tag, uint8_t taglen, uint8_t *data, uint32_t length) {
  auto it = store.find(key(tag, taglen));
  if (it == store.end() || it->second.size() != length) return FS_STATUS_NO_SUCH_TAG;
  std::copy(it->second.begin(), it->second.end(), data);
  return FS_STATUS_OK;
}
uint8_t fs_write(const uint8_t *tag, uint8_t taglen, const uint8_t *data, uint32_t length) {
  store[key(tag, taglen)].assign(data, data + length);
  return FS_STATUS_OK;
}
uint8_t fs_erase(const uint8_t *tag, uint8_t taglen) {
  store.erase(key(tag, taglen));
  return FS_STATUS_OK;
}
uint8_t fs_commit_tag(const uint8_t *, uint8_t) { return FS_STATUS_OK; }
uint8_t fs_read_1b_at(const uint8_t *tag, uint8_t taglen, uint32_t offset,
                      uint8_t *data) {
  auto it = store.find(key(tag, taglen));
  if (it == store.end() || offset >= it->second.size()) return FS_STATUS_NO_SUCH_TAG;
  *data = it->second[offset];
  return FS_STATUS_OK;
}
}

int main() {
  store.clear();
  check(initialize_update(), "empty store uses the default test key");

  store.clear();
  store[kMarker] = {1};
  check(!initialize_update(), "keys changed but keyset lost: fail closed");

  store.clear();
  store[kMarker] = {1};
  std::vector<uint8_t> keyset(49, 0x11);
  keyset[0] = 0x01;
  store[kKeyset] = keyset;
  check(initialize_update(), "changed keyset present: INITIALIZE UPDATE works");

  std::printf("TEST:SUMMARY pass=%d fail=%d\n", 3 - failures, failures);
  return failures == 0 ? 0 : 1;
}
