// C7 (user decision 2026-11-29): once PUT KEY has changed the SCP03 keys,
// losing the keyset record must not fall back to the default 40..4F key.
// SEC_INV_022 (SEC-INTEGRATION-GP03): every EXTERNAL AUTHENTICATE attempt is
// charged durably before its cryptogram is compared.
// Included, not linked, so the test can build host cryptograms with the same
// KDF and CMAC.
#include "../../../src/scp03.cpp"

#include <algorithm>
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
int passes = 0;
int failures = 0;
bool fail_writes = false;
bool fail_commits = false;
// REV6-B7: fs_write succeeds this many times, then fails (-1 = never fails).
int writes_until_failure = -1;
int failure_counter_writes = 0;
void check(bool ok, const char *name) {
  std::printf("TEST:%s %s\n", ok ? "PASS" : "FAIL", name);
  ++(ok ? passes : failures);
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
const std::string kFailures("\x02\xfe" "GPFAIL", 8);
constexpr uint8_t kNoDataCommandHeader[] = {0x84, 0xF2, 0x80, 0x02, 0x08};

// INITIALIZE UPDATE then EXTERNAL AUTHENTICATE at `level` (default C-MAC)
// with the default key. `correct` false sends a wrong host cryptogram.
bool authenticate(Scp03Session &session, bool correct, uint8_t level = 0x01,
                  std::array<uint8_t, 16> *next_command_mac = nullptr) {
  const uint8_t init[] = {0x80, 0x50, 0x00, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00};
  uint8_t response[64];
  size_t length = 0;
  if (!session.initializeUpdate(init, sizeof(init), response, sizeof(response),
                                length)) {
    return false;
  }
  uint8_t context[16];
  std::memcpy(context, init + 5, 8);
  std::memcpy(context + 8, response + 13, 8);
  uint8_t mac_key[16], cryptogram[16], mac[16];
  scp03_kdf(kStaticKey, 0x06, context, 128, mac_key);
  scp03_kdf(mac_key, 0x01, context, 64, cryptogram);
  if (!correct) cryptogram[0] ^= 1;
  uint8_t apdu[21] = {0x84, 0x82, level, 0x00, 0x10};
  std::memcpy(apdu + 5, cryptogram, 8);
  uint8_t input[29]{};  // zero chaining value || header || cryptogram
  std::memcpy(input + 16, apdu, 13);
  aes_cmac(mac_key, input, sizeof(input), mac);
  std::memcpy(apdu + 13, mac, 8);
  if (next_command_mac) {
    uint8_t command_input[sizeof(mac) + sizeof(kNoDataCommandHeader)];
    std::memcpy(command_input, mac, sizeof(mac));
    std::memcpy(command_input + sizeof(mac), kNoDataCommandHeader,
                sizeof(kNoDataCommandHeader));
    if (!aes_cmac(mac_key, command_input, sizeof(command_input),
                  next_command_mac->data())) {
      return false;
    }
  }
  return session.externalAuthenticate(apdu, sizeof(apdu));
}
uint16_t stored_failures() {
  auto it = store.find(kFailures);
  return it == store.end() ? 0 : static_cast<uint16_t>((it->second[0] << 8) | it->second[1]);
}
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
  if (fail_writes) return FS_STATUS_NO_SUCH_TAG;  // any non-OK status
  if (writes_until_failure == 0) return FS_STATUS_NO_SUCH_TAG;
  if (writes_until_failure > 0) --writes_until_failure;
  if (key(tag, taglen) == kFailures) ++failure_counter_writes;
  store[key(tag, taglen)].assign(data, data + length);
  return FS_STATUS_OK;
}
uint8_t fs_erase(const uint8_t *tag, uint8_t taglen) {
  store.erase(key(tag, taglen));
  return FS_STATUS_OK;
}
uint8_t fs_commit_tag(const uint8_t *, uint8_t) {
  return fail_commits ? FS_STATUS_NO_SUCH_TAG : FS_STATUS_OK;
}
uint8_t fs_write_committed(const uint8_t *tag, uint8_t taglen,
                           const uint8_t *data, uint32_t length,
                           uint8_t *scratch) {
  const bool existed = fs_read(tag, taglen, scratch, length) == FS_STATUS_OK;
  const uint8_t staged = fs_write(tag, taglen, data, length);
  if (staged != FS_STATUS_OK) return staged;
  const uint8_t committed = fs_commit_tag(tag, taglen);
  if (committed != FS_STATUS_OK) {
    if (existed) {
      std::copy_n(scratch, length, store.at(key(tag, taglen)).begin());
    } else {
      store.erase(key(tag, taglen));
    }
  }
  return committed;
}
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

  store.clear();
  {
    Scp03Session session;
    check(authenticate(session, true), "default key authenticates");
    check(stored_failures() == 0, "success leaves the counter at 0");
  }

  for (const bool with_le : {false, true}) {
    Scp03Session session;
    std::array<uint8_t, 16> mac{};
    const bool authenticated = authenticate(session, true, 0x01, &mac);
    uint8_t command[14]{};
    std::memcpy(command, kNoDataCommandHeader, sizeof(kNoDataCommandHeader));
    std::memcpy(command + sizeof(kNoDataCommandHeader), mac.data(), 8);
    const uint8_t *data = command;
    size_t length = sizeof(command);
    check(authenticated && !session.verifyCommand(command, 12, data, length) &&
              data == nullptr && length == 0,
          "truncated no-data command is rejected without plaintext");
    command[4] = 9;
    check(!session.verifyCommand(command, 13, data, length) &&
              data == nullptr && length == 0,
          "short protected command with inconsistent Lc is rejected");
    command[4] = kNoDataCommandHeader[4];
    check(session.verifyCommand(command, with_le ? 14 : 13, data, length) &&
              data == command + sizeof(kNoDataCommandHeader) && length == 0,
          with_le ? "authenticated no-data command with Le"
                  : "authenticated no-data command without Le");
  }

  {
    Scp03Session session;
    std::array<uint8_t, 16> mac{};
    const bool authenticated = authenticate(session, true, 0x01, &mac);
    uint8_t command[13];
    std::memcpy(command, kNoDataCommandHeader, sizeof(kNoDataCommandHeader));
    std::memcpy(command + sizeof(kNoDataCommandHeader), mac.data(), 8);
    command[sizeof(kNoDataCommandHeader)] ^= 1;
    const uint8_t *data = command;
    size_t length = sizeof(command);
    check(authenticated && !session.verifyCommand(command, sizeof(command), data, length) &&
              !session.active() && data == nullptr && length == 0,
          "bad C-MAC on no-data command terminates the channel");
  }

  // GP-02 (user decision 2026-11-30): key loading needs C-DECRYPTION. At
  // C-MAC-only level PUT KEY is refused before its data is examined.
  store.clear();
  {
    const uint8_t data[4] = {0x02, 0x88, 0x11, 0x10};
    uint8_t response[16];
    size_t length = 0;
    Scp03Session mac_only;
    check(authenticate(mac_only, true, 0x01) &&
              mac_only.putKey(0x00, 0x81, data, sizeof(data), response,
                              sizeof(response), length) == 0x6982 &&
              length == 0,
          "PUT KEY at C-MAC level is refused with 6982");
    Scp03Session mac_rmac;
    check(authenticate(mac_rmac, true, 0x11) &&
              mac_rmac.putKey(0x00, 0x81, data, sizeof(data), response,
                              sizeof(response), length) == 0x6982,
          "PUT KEY at C-MAC+R-MAC level is refused with 6982");
    Scp03Session encrypted;
    check(authenticate(encrypted, true, 0x03) &&
              encrypted.putKey(0x00, 0x81, data, sizeof(data), response,
                               sizeof(response), length) == 0x6a80,
          "PUT KEY at C-DECRYPTION level passes the level check");
  }

  // REV6-B7 (NVM-01, GP-07): a failed commit must discard the replacement
  // without a second ordinary write, which may also fail.
  store.clear();
  {
    Scp03Session session;
    const bool authenticated = authenticate(session, true, 0x03);
    std::vector<uint8_t> stored(kKeysetLength, 0x22);  // version 1, DEK 0x22
    stored[0] = 0x01;
    store[kKeyset] = stored;
    store[kMarker] = {1};
    static constexpr uint8_t kKcvInput[16] = {
        1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
    uint8_t data[1 + 3 * 23]{};
    data[0] = 0x02;
    for (size_t index = 0; index < 3; ++index) {
      uint8_t *block = data + 1 + index * 23;
      uint8_t new_key[16], kcv[16];
      std::memset(new_key, static_cast<int>(0x30 + index), sizeof(new_key));
      block[0] = 0x88;
      block[1] = 0x11;
      block[2] = 0x10;
      block[19] = 0x03;
      const bool built =
          aes_block(stored.data() + kDekOffset, MBEDTLS_AES_ENCRYPT, new_key,
                    block + 3) &&
          aes_block(new_key, MBEDTLS_AES_ENCRYPT, kKcvInput, kcv);
      std::memcpy(block + 20, kcv, 3);
      check(built, "PUT KEY test data built");
    }
    uint8_t response[16];
    size_t length = 0;
    fail_commits = true;
    writes_until_failure = 1;  // the new keyset is written, the restore fails
    const uint16_t status =
        session.putKey(0x00, 0x81, data, sizeof(data), response,
                       sizeof(response), length);
    fail_commits = false;
    writes_until_failure = -1;
    check(authenticated, "PUT KEY restore test: authenticated at C-DECRYPTION");
    check(status == 0x6581, "PUT KEY reports the rolled-back write failure");
    check(store[kKeyset] == stored && length == 0,
          "failed PUT KEY leaves the previous keyset staged for later sync");
  }

  // SEC_INV_022: an attempt that cannot be charged must not be evaluated,
  // even when the failure record does not exist yet and the store is full.
  store.clear();
  {
    Scp03Session session;
    fail_writes = true;
    const bool ok = authenticate(session, true);
    fail_writes = false;
    check(!ok, "uncreatable failure record: attempt refused");
  }

  // GP-03 (user decision 2026-11-30): at the limit card management is
  // locked for good. No attempt is evaluated, not even after a card reset or
  // with the correct key, and a refused attempt writes nothing.
  store.clear();
  store[kFailures] = {0x00, 0x0a};
  {
    Scp03Session session;
    failure_counter_writes = 0;
    check(!authenticate(session, false) && session.lastAuthenticationBlocked(),
          "at limit: attempt refused as locked");
    check(!authenticate(session, true) && session.lastAuthenticationBlocked(),
          "at limit: correct key refused as locked");
    Scp03Session after_reset;
    check(!authenticate(after_reset, true) && after_reset.lastAuthenticationBlocked(),
          "at limit: still locked in a new session (card reset)");
    check(failure_counter_writes == 0 && stored_failures() == 10,
          "at limit: locked attempts write nothing");
    // Review F1: a locked card no longer returns card cryptograms.
    Scp03Session init_only;
    const uint8_t init[] = {0x80, 0x50, 0x00, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00};
    uint8_t response[64];
    size_t length = 0;
    check(!init_only.initializeUpdate(init, sizeof(init), response, sizeof(response),
                                      length) &&
              init_only.lastAuthenticationBlocked() && length == 0,
          "at limit: INITIALIZE UPDATE refused as locked");
  }

  // The tenth failure reaches the lock.
  store.clear();
  store[kFailures] = {0x00, 0x09};
  {
    Scp03Session session;
    check(!authenticate(session, false) && stored_failures() == 10,
          "tenth failure is charged");
    check(!authenticate(session, true) && session.lastAuthenticationBlocked(),
          "after the tenth failure: locked");
  }

  // A write that cannot be committed is not a durable charge.
  store.clear();
  {
    Scp03Session session;
    fail_commits = true;
    const bool ok = authenticate(session, true);
    fail_commits = false;
    check(!ok, "uncommitted charge: attempt refused");
  }

  // GP-LOCKED-CLEANUP (user decision 2026-11-30): the failure that reaches
  // the limit erases the stored SCP03 keyset; the personalisation marker
  // stays, so the card keeps failing closed rather than reverting to 40..4F.
  store.clear();
  store[kMarker] = {1};
  {
    std::vector<uint8_t> keyset(49, 0x22);
    keyset[0] = 0x01;
    store[kKeyset] = keyset;
  }
  store[kFailures] = {0x00, 0x09};
  {
    Scp03Session session;
    const uint8_t init[] = {0x80, 0x50, 0x00, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00};
    uint8_t response[64];
    size_t length = 0;
    session.initializeUpdate(init, sizeof(init), response, sizeof(response), length);
    uint8_t wrong[21] = {0x84, 0x82, 0x01, 0x00, 0x10};
    check(!session.externalAuthenticate(wrong, sizeof(wrong)) &&
              stored_failures() == 10,
          "tenth failure with a changed keyset reaches the limit");
    check(store.count(kKeyset) == 0 && store.count(kMarker) == 1,
          "reaching the limit erases the keyset and keeps the marker");
  }
  // A card already at the limit with a keyset still stored (an erase torn
  // or skipped) erases it on the next refused attempt.
  store.clear();
  store[kMarker] = {1};
  store[kKeyset] = std::vector<uint8_t>(49, 0x33);
  store[kFailures] = {0x00, 0x0a};
  check(!initialize_update() && store.count(kKeyset) == 0,
        "locked card erases a leftover keyset on the next attempt");

  // A malformed counter counts as over the limit: locked (fail closed).
  store.clear();
  store[kFailures] = {0x01};
  {
    Scp03Session session;
    check(!authenticate(session, true) && session.lastAuthenticationBlocked(),
          "malformed counter: locked");
  }

  std::printf("TEST:SUMMARY pass=%d fail=%d\n", passes, failures);
  return failures == 0 ? 0 : 1;
}
