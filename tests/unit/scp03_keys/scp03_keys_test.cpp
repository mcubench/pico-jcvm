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
unsigned full_record_reads = 0;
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
uint8_t last_mac_key[16];
uint8_t last_enc_key[16];  // S-ENC of the last authenticate()
uint8_t last_chain[16];  // C-MAC chaining value after EXTERNAL AUTHENTICATE
const std::string kKeyset("\x02\xfe" "GPKEYS", 8);
const std::string kMarker("\x02\xfe" "GPPERS", 8);
const std::string kFailures("\x02\xfe" "GPFAIL", 8);
constexpr uint8_t kNoDataCommandHeader[] = {0x84, 0xF2, 0x80, 0x02, 0x08};

// INITIALIZE UPDATE then EXTERNAL AUTHENTICATE at `level` (default C-MAC)
// with the default key. `correct` false sends a wrong host cryptogram.
bool authenticate(Scp03Session &session, bool correct, uint8_t level = 0x01,
                  std::array<uint8_t, 16> *next_command_mac = nullptr,
                  int8_t domain_slot = Scp03Session::kIsdDomain,
                  const uint8_t *enc_mac_key = kStaticKey) {
  const uint8_t init[] = {0x80, 0x50, 0x00, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8, 0x00};
  uint8_t response[64];
  size_t length = 0;
  if (!session.initializeUpdate(init, sizeof(init), response, sizeof(response),
                                length, domain_slot)) {
    return false;
  }
  uint8_t context[16];
  std::memcpy(context, init + 5, 8);
  std::memcpy(context + 8, response + 13, 8);
  uint8_t mac_key[16], cryptogram[16], mac[16];
  scp03_kdf(enc_mac_key, 0x06, context, 128, mac_key);
  scp03_kdf(enc_mac_key, 0x04, context, 128, last_enc_key);
  scp03_kdf(mac_key, 0x01, context, 64, cryptogram);
  if (!correct) cryptogram[0] ^= 1;
  uint8_t apdu[21] = {0x84, 0x82, level, 0x00, 0x10};
  std::memcpy(apdu + 5, cryptogram, 8);
  uint8_t input[29]{};  // zero chaining value || header || cryptogram
  std::memcpy(input + 16, apdu, 13);
  aes_cmac(mac_key, input, sizeof(input), mac);
  std::memcpy(apdu + 13, mac, 8);
  std::memcpy(last_mac_key, mac_key, 16);
  std::memcpy(last_chain, mac, 16);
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
  ++full_record_reads;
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
uint8_t fs_erase_committed(const uint8_t *tag, uint8_t tag_length,
                           const uint8_t *previous, uint32_t length) {
  const uint8_t staged = fs_erase(tag, tag_length);
  if (staged != FS_STATUS_OK) return staged;
  const uint8_t committed = fs_commit_tag(tag, tag_length);
  if (committed != FS_STATUS_OK &&
      fs_write(tag, tag_length, previous, length) != FS_STATUS_OK) {

    return FS_STATUS_IO_LOCKED;
  }
  return committed;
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

  // Extended C-MAC (GP Amd D 6.2.4): the MAC covers the header as sent,
  // 00 Lc1 Lc2 with Lc = data + 8. Built here from the spec, not from scp03.cpp.
  for (const size_t body : {size_t{300}, size_t{1014}}) {
    Scp03Session session;
    const bool authenticated = authenticate(session, true);
    std::vector<uint8_t> input(16 + 7 + body);
    std::memcpy(input.data(), last_chain, 16);
    const uint8_t header[7] = {0x84, 0xE8, 0x00, 0x00, 0x00,
                               static_cast<uint8_t>((body + 8) >> 8),
                               static_cast<uint8_t>(body + 8)};
    std::memcpy(input.data() + 16, header, 7);
    for (size_t i = 0; i < body; ++i) input[23 + i] = static_cast<uint8_t>(i * 7);
    uint8_t mac[16];
    aes_cmac(last_mac_key, input.data(), input.size(), mac);
    std::vector<uint8_t> command(input.begin() + 16, input.end());
    command.insert(command.end(), mac, mac + 8);
    const uint8_t *data = nullptr;
    size_t length = 0;
    check(authenticated &&
              session.verifyCommand(command.data(), command.size(), data,
                                    length) &&
              data == command.data() + 7 && length == body,
          "extended C-MAC command verifies");
    // Same command replayed: chain advanced, so MAC must fail and end the session.
    check(!session.verifyCommand(command.data(), command.size(), data, length) &&
              !session.active(),
          "extended C-MAC replay is rejected");
  }
  {
    Scp03Session session;
    const bool authenticated = authenticate(session, true);
    std::vector<uint8_t> command(7 + 300 + 8, 0x55);  // Lc says 1023: invalid
    const uint8_t header[7] = {0x84, 0xE8, 0x00, 0x00, 0x00, 0x03, 0xFF};
    std::memcpy(command.data(), header, 7);
    const uint8_t *data = nullptr;
    size_t length = 0;
    check(authenticated &&
              !session.verifyCommand(command.data(), command.size(), data, length),
          "extended command above 1022 data bytes is rejected");
  }

  {
    // Random extended/short garbage under ASan/UBSan: never accepted, never a
    // crash (a random 8-byte MAC cannot verify).
    uint32_t seed = 0x5c903;
    bool none_accepted = true;
    for (int i = 0; i < 2000; ++i) {
      Scp03Session session;
      if (!authenticate(session, true, 0x03)) { none_accepted = false; break; }
      std::vector<uint8_t> junk(4 + (seed = seed * 1664525u + 1013904223u) % 1100);
      for (auto &b : junk) b = static_cast<uint8_t>(seed = seed * 1664525u + 1013904223u);
      junk[0] = 0x84;
      if (junk.size() > 7 && (i & 1)) { junk[4] = 0; junk[5] = (junk.size() - 7 - 8) >> 8; junk[6] = junk.size() - 7 - 8; }
      const uint8_t *d = nullptr;
      size_t n = 0;
      none_accepted = none_accepted && !session.verifyCommand(junk.data(), junk.size(), d, n);
    }
    check(none_accepted, "random extended/short garbage is rejected safely");
  }

  {
    // KAT cross-checked with python `cryptography` 38.0.4 (AES-CMAC over
    // chain || 84 E8 00 00 [00 Lc1 Lc2 | Lc] || data), key 00..0F, chain 10..1F,
    // data[i] = 3i+1 mod 256. Not computed by scp03.cpp helpers.
    uint8_t key_bytes[16], chain[16], data[300];
    for (int i = 0; i < 16; ++i) { key_bytes[i] = i; chain[i] = 0x10 + i; }
    for (int i = 0; i < 300; ++i) data[i] = static_cast<uint8_t>(3 * i + 1);
    const uint8_t expected_ext[16] = {0x04, 0xdd, 0x8d, 0x45, 0xfc, 0x7f, 0x5a, 0xdf,
                                      0x29, 0xff, 0x2b, 0x9a, 0x27, 0xd2, 0x9d, 0x98};
    const uint8_t expected_short[16] = {0xb7, 0x7d, 0xbd, 0x9d, 0x6d, 0x23, 0x7d, 0xd4,
                                        0xb2, 0xc1, 0xe2, 0xbc, 0xe7, 0x6d, 0xfd, 0x51};
    std::vector<uint8_t> input(16 + 7 + 300);
    size_t length = 0;
    uint8_t mac[16];
    check(make_cmac_input(0x84, 0xE8, 0, 0, data, 300, chain, input.data(),
                          input.size(), length, true) &&
              aes_cmac(key_bytes, input.data(), length, mac) &&
              std::memcmp(mac, expected_ext, 16) == 0,
          "extended C-MAC known answer (python cryptography)");
    check(make_cmac_input(0x84, 0xE8, 0, 0, data, 20, chain, input.data(),
                          input.size(), length, false) &&
              aes_cmac(key_bytes, input.data(), length, mac) &&
              std::memcmp(mac, expected_short, 16) == 0,
          "short C-MAC known answer (python cryptography)");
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


  // ---- Supplementary Security Domains (GP-05 DAP plan, step 2) ----------
  // Each SD has its own SCP03 keyset, key version, failure counter and
  // personalisation state, all in its one record. None of it touches the ISD.
  const auto sd_tag = [](uint8_t slot) {
    std::string tag("\x02\xfe" "GPSD", 6);
    tag.push_back(static_cast<char>(slot));
    return tag;
  };
  const auto put_sd = [&](uint8_t slot, std::vector<uint8_t> keyset,
                          uint8_t failures = 0, uint8_t lifecycle = 0x07) {
    gp::SecurityDomainRecord record{};
    record.aid_length = 6;
    std::memset(record.aid, slot + 1, 6);
    record.privileges = {0xc1, 0, 0};
    record.lifecycle = lifecycle;
    std::memcpy(record.keyset, keyset.data(), gp::kSdKeysetLength);
    record.auth_failures = failures;
    uint8_t raw[gp::kSdRecordLength];
    gp::sd_record_encode(record, raw);
    store[sd_tag(slot)].assign(raw, raw + sizeof(raw));
  };
  // v0.4.1 review I-06: the SD failure counter has its own 1-byte record, so
  // an authentication never rewrites the SD record with its keys.
  const auto counter_tag = [](uint8_t slot) {
    std::string tag("\x02\xfe" "GPSC", 6);
    tag.push_back(static_cast<char>(slot));
    return tag;
  };
  const auto counter_is = [&](uint8_t slot, uint8_t value) {
    auto it = store.find(counter_tag(slot));
    return it != store.end() && it->second == std::vector<uint8_t>{value};
  };
  const auto get_sd = [&](uint8_t slot, gp::SecurityDomainRecord &record) {
    auto it = store.find(sd_tag(slot));
    return it != store.end() &&
           gp::sd_record_decode(it->second.data(), it->second.size(), record);
  };
  std::vector<uint8_t> default_keyset(49, 0);
  for (size_t i = 1; i < 49; ++i) default_keyset[i] = kStaticKey[(i - 1) % 16];

  store.clear();
  put_sd(0, default_keyset);
  {
    const std::vector<uint8_t> record_before = store[sd_tag(0)];
    Scp03Session session;
    check(authenticate(session, true, 0x03, nullptr, 0),
          "SD: default keyset authenticates through its record");
    check(stored_failures() == 0, "SD: ISD failure counter untouched");
    check(Scp03Session::keyVersion(0) == 0x00, "SD: key version 0 for the default keyset");
    Scp03Session wrong;
    check(!authenticate(wrong, false, 0x01, nullptr, 0) && stored_failures() == 0,
          "SD: wrong cryptogram refused, ISD counter still 0");
    check(counter_is(0, 1) && store[sd_tag(0)] == record_before,
          "SD: failed attempt charged in the SD counter record, not the SD record");
    Scp03Session good;
    check(authenticate(good, true, 0x01, nullptr, 0), "SD: success after a failure");
    check(counter_is(0, 0), "SD: success clears the SD counter");
    check(store[sd_tag(0)] == record_before,
          "SD: authentication never rewrites the SD record (keys)");
  }

  // A record from before the counter record keeps its counter (migration).
  store.clear();
  put_sd(0, default_keyset, 9);
  {
    Scp03Session wrong;
    check(!authenticate(wrong, false, 0x01, nullptr, 0) && counter_is(0, 10),
          "SD: a legacy in-record counter is carried into the counter record");
    Scp03Session locked;
    check(!authenticate(locked, true, 0x01, nullptr, 0) &&
              locked.lastAuthenticationBlocked(),
          "SD: the migrated counter locks at the limit");
    store[counter_tag(0)] = {1, 2};
    Scp03Session damaged;
    check(!authenticate(damaged, true, 0x01, nullptr, 0) &&
              damaged.lastAuthenticationBlocked(),
          "SD: a malformed counter record fails closed (locked)");
  }

  store.clear();
  put_sd(0, default_keyset);
  put_sd(2, default_keyset);
  {
    Scp03Session session;
    check(!authenticate(session, true, 0x01, nullptr, 1), "SD: absent slot refused");
    check(!authenticate(session, true, 0x01, nullptr, 4), "SD: slot above the maximum refused");
    check(!authenticate(session, true, 0x01, nullptr, -2), "SD: negative slot other than ISD refused");
    store[sd_tag(2)][0] = 9;
    check(!authenticate(session, true, 0x01, nullptr, 2), "SD: malformed record fails closed");
  }

  store.clear();
  put_sd(0, default_keyset, 10);
  {
    Scp03Session sd_session;
    check(!authenticate(sd_session, true, 0x01, nullptr, 0) &&
              sd_session.lastAuthenticationBlocked(),
          "SD: at the limit the SD is locked");
    Scp03Session isd_session;
    check(authenticate(isd_session, true), "SD lock leaves the ISD usable");
  }

  // PUT KEY into an SD: wrapped under the SD's DEK, stored in the SD record.
  store.clear();
  put_sd(0, default_keyset);
  put_sd(1, default_keyset);
  {
    static constexpr uint8_t kKcvInput[16] = {1, 1, 1, 1, 1, 1, 1, 1,
                                               1, 1, 1, 1, 1, 1, 1, 1};
    uint8_t data[1 + 3 * 23]{};
    data[0] = 0x05;
    uint8_t new_keys[3][16];
    for (size_t index = 0; index < 3; ++index) {
      uint8_t *block = data + 1 + index * 23;
      uint8_t kcv[16];
      std::memset(new_keys[index], 0x50 + static_cast<int>(index), 16);
      block[0] = 0x88; block[1] = 0x11; block[2] = 0x10; block[19] = 0x03;
      aes_block(kStaticKey, MBEDTLS_AES_ENCRYPT, new_keys[index], block + 3);
      aes_block(new_keys[index], MBEDTLS_AES_ENCRYPT, kKcvInput, kcv);
      std::memcpy(block + 20, kcv, 3);
    }
    uint8_t response[16];
    size_t length = 0;
    Scp03Session mac_only;
    check(authenticate(mac_only, true, 0x01, nullptr, 0) &&
              mac_only.putKey(0x00, 0x81, data, sizeof(data), response,
                              sizeof(response), length) == 0x6982,
          "SD PUT KEY needs C-DECRYPTION (GP-02)");
    Scp03Session session;
    check(authenticate(session, true, 0x03, nullptr, 0), "SD: authenticated at C-DECRYPTION");
    const uint16_t status = session.putKey(0x00, 0x81, data, sizeof(data), response,
                                           sizeof(response), length);
    check(status == 0x9000 && length == 10 && response[0] == 0x05, "SD PUT KEY accepted");
    gp::SecurityDomainRecord record;
    check(get_sd(0, record) && record.keyset[0] == 0x05 &&
              std::memcmp(record.keyset + 1, new_keys[0], 16) == 0 &&
              std::memcmp(record.keyset + 17, new_keys[1], 16) == 0 &&
              std::memcmp(record.keyset + 33, new_keys[2], 16) == 0 &&
              record.lifecycle == gp::kSdPersonalized,
          "SD PUT KEY stores the keyset and PERSONALIZED in one record");
    check(store.count(kKeyset) == 0 && store.count(kMarker) == 0,
          "SD PUT KEY leaves the ISD keyset and marker alone");
    check(get_sd(1, record) && record.keyset[0] == 0x00 && record.lifecycle == 0x07,
          "SD PUT KEY leaves the other SD alone");
    full_record_reads = 0;
    check(Scp03Session::keyVersion(0) == 0x05 && Scp03Session::keyVersion() == 0x00,
          "SD key version follows the SD record, the ISD stays at 0");
    check(full_record_reads == 0, "CRY-12: key version reads no full record");
    std::array<uint8_t, 16> new_enc_mac{};
    Scp03Session again;
    check(!authenticate(again, true, 0x01, nullptr, 0), "SD: old default key refused after PUT KEY");
    // The DEK in the replaced keyset is the new one: a second PUT KEY wrapped
    // under the old DEK now fails its key check value.
    Scp03Session stale;
    check(authenticate(stale, true, 0x03, nullptr, 0, new_keys[1]) &&
              stale.putKey(0x05, 0x81, data, sizeof(data), response,
                           sizeof(response), length) == 0x6a80,
          "SD: PUT KEY wrapped under the previous DEK is refused");
    Scp03Session wrong_version;
    check(authenticate(wrong_version, true, 0x03, nullptr, 0, new_keys[1]) &&
              wrong_version.putKey(0x09, 0x81, data, sizeof(data), response,
                                   sizeof(response), length) == 0x6a88,
          "SD: PUT KEY with a wrong KVN is refused");
  }

  // Registry helpers over the same record store.
  store.clear();
  {
    const uint8_t aid1[] = {5, 5, 5, 5, 5, 5};
    const uint8_t aid2[] = {6, 6, 6, 6, 6, 6};
    gp::SecurityDomainRecord record;
    uint8_t slot = 0xff;
    check(gp::sd_find(aid1, 6, slot, record) == gp::SdLookup::Absent, "registry: empty");
    check(gp::sd_create(aid1, 6, {0xc1, 0, 0}) == 0x9000, "registry: create SD 1");
    check(gp::sd_find(aid1, 6, slot, record) == gp::SdLookup::Found && slot == 0 &&
              record.lifecycle == 0x07 && record.keyset[0] == 0 &&
              std::memcmp(record.keyset + 1, kStaticKey, 16) == 0 &&
              std::memcmp(record.keyset + 17, kStaticKey, 16) == 0 &&
              std::memcmp(record.keyset + 33, kStaticKey, 16) == 0,
          "registry: new SD has the default keyset");
    check(gp::sd_create(aid1, 6, {0xc1, 0, 0}) == 0x6a80, "registry: duplicate AID refused");
    check(gp::sd_create(aid2, 6, {0x80, 0, 0}) == 0x9000, "registry: create SD 2");
    bool mandated = false;
    check(gp::sd_any_mandated_dap(mandated) && mandated, "registry: Mandated DAP seen");
    // 4 SDs at most.
    uint8_t other[6] = {7, 7, 7, 7, 7, 7};
    check(gp::sd_create(other, 6, {0x80, 0, 0}) == 0x9000, "registry: create SD 3");
    other[0] = 8;
    check(gp::sd_create(other, 6, {0x80, 0, 0}) == 0x9000, "registry: create SD 4");
    other[0] = 9;
    check(gp::sd_create(other, 6, {0x80, 0, 0}) == 0x6a84, "registry: fifth SD refused");
    // F-06 (user decision 2026-12-20): a Mandated-DAP SD cannot be deleted.
    check(gp::sd_delete(aid1, 6) == 0x6985 &&
              gp::sd_find(aid1, 6, slot, record) == gp::SdLookup::Found &&
              gp::sd_any_mandated_dap(mandated) && mandated,
          "registry: a Mandated-DAP SD cannot be deleted (6985), its rule stays");
    const auto previous_sd = store.at(sd_tag(1));
    fail_commits = true;
    check(gp::sd_delete(aid2, 6) == 0x6581 &&
              gp::sd_find(aid2, 6, slot, record) == gp::SdLookup::Found &&
              store.at(sd_tag(1)) == previous_sd,
          "GP-05: failed SD DELETE preserves the complete record");
    fail_commits = false;
    check(gp::sd_delete(aid2, 6) == 0x9000 &&
              gp::sd_find(aid2, 6, slot, record) == gp::SdLookup::Absent,
          "registry: an SD without Mandated DAP is deleted");
    check(gp::sd_delete(aid2, 6) == 0x6a88, "registry: second delete is not found");
    store[counter_tag(1)] = {9};
    check(gp::sd_create(aid2, 6, {0x80, 0, 0}) == 0x9000 &&
              gp::sd_find(aid2, 6, slot, record) == gp::SdLookup::Found && slot == 1,
          "registry: the freed slot is reused");
    check(store.find(counter_tag(1)) == store.end(),
          "registry: a new SD never inherits a stale failure counter");
    store[counter_tag(1)] = {3};
    check(gp::sd_delete(aid2, 6) == 0x9000 && store.find(counter_tag(1)) == store.end() &&
              gp::sd_create(aid2, 6, {0x80, 0, 0}) == 0x9000,
          "registry: delete removes the SD counter record");
    store[sd_tag(1)][0] = 7;
    check(gp::sd_find(aid2, 6, slot, record) == gp::SdLookup::Fault &&
              !gp::sd_any_mandated_dap(mandated),
          "registry: a malformed record is a fault, never 'no Mandated DAP'");
    check(gp::sd_create(other, 6, {0x80, 0, 0}) == 0x6581,
          "registry: no create while a record is malformed");
    // F-05: a damaged record hides only itself.
    bool fault = false;
    check(gp::sd_find_readable(aid1, 6, slot, record, fault) == gp::SdLookup::Found &&
              slot == 0 && fault,
          "registry: readable SDs are found next to a damaged record");
    const std::vector<uint8_t> damaged = store[sd_tag(1)];
    uint8_t third[6] = {7, 7, 7, 7, 7, 7};
    check(gp::sd_delete(third, 6) == 0x9000 &&
              gp::sd_find_readable(third, 6, slot, record, fault) == gp::SdLookup::Absent,
          "registry: another SD can be deleted next to a damaged record");
    check(store[sd_tag(1)] == damaged, "registry: the damaged record is never modified");
    const uint8_t wildcard[] = {0x4f, 0x00};
    gp::AidSearch search;
    gp::parse_aid_search(wildcard, sizeof(wildcard), search);
    uint8_t page[128];
    size_t length = 0;
    uint16_t matches = 0, emitted = 0;
    check(gp::sd_listing_page(search, 0, page, sizeof(page), length, matches, emitted) == 0x9000 &&
              matches == 2,
          "registry: the listing skips a damaged record and shows the rest");
  }

  // GET STATUS paging of the SD listing and the SD's own view.
  store.clear();
  {
    for (uint8_t index = 0; index < 4; ++index) {
      uint8_t aid[6];
      std::memset(aid, 0x11 * (index + 1), sizeof(aid));
      gp::sd_create(aid, 6, {0x80, 0, 0});
    }
    const uint8_t wildcard[] = {0x4f, 0x00};
    gp::AidSearch search;
    gp::parse_aid_search(wildcard, sizeof(wildcard), search);
    uint8_t page[128];
    size_t length = 0;
    uint16_t matches = 0, emitted = 0;
    check(gp::sd_listing_page(search, 0, page, sizeof(page), length, matches, emitted) == 0x9000 &&
              matches == 4 && emitted == 4 && length == 4 * 19,
          "listing: four SDs fit one page");
    check(gp::sd_listing_page(search, 0, page, 50, length, matches, emitted) == 0x6310 &&
              matches == 4 && emitted == 2 && length == 38,
          "listing: a full page reports the rest and the total");
    check(gp::sd_listing_page(search, 2, page, sizeof(page), length, matches, emitted) == 0x9000 &&
              matches == 4 && emitted == 2 && page[4] == 0x33,
          "listing: the next page resumes at the cursor");
    uint16_t cursor = 0;
    check(gp::sd_context_get_status(1, 0x40, wildcard, sizeof(wildcard), cursor, page,
                                    sizeof(page), length) == 0x9000 &&
              length == 19 && page[4] == 0x22 && cursor == 1,
          "SD context: reports only its own entry under P1=40");
    cursor = 0;
    check(gp::sd_context_get_status(1, 0x80, wildcard, sizeof(wildcard), cursor, page,
                                    sizeof(page), length) == 0x6a88 &&
              gp::sd_context_get_status(1, 0x20, wildcard, sizeof(wildcard), cursor, page,
                                        sizeof(page), length) == 0x6a88 &&
              gp::sd_context_get_status(1, 0x01, wildcard, sizeof(wildcard), cursor, page,
                                        sizeof(page), length) == 0x6a86,
          "SD context: ISD and load-file queries find nothing");
    cursor = 1;
    check(gp::sd_context_get_status(1, 0x40, wildcard, sizeof(wildcard), cursor, page,
                                    sizeof(page), length) == 0x6a88,
          "SD context: nothing after its own entry");
  }

  // RSA public key into an SD.
  store.clear();
  {
    const uint8_t aid1[] = {5, 5, 5, 5, 5, 5};
    const uint8_t aid2[] = {6, 6, 6, 6, 6, 6};
    gp::sd_create(aid1, 6, {0xc1, 0, 0});
    gp::sd_create(aid2, 6, {0x80, 0, 0});
    gp::RsaPublicKey key{};
    key.kvn = 0x73;
    key.modulus_length = 128;
    std::memset(key.modulus, 0xc3, 128);
    key.exponent_length = 3;
    key.exponent[0] = 1; key.exponent[2] = 1;
    uint8_t slot = 0;
    gp::SecurityDomainRecord record;
    gp::sd_find(aid2, 6, slot, record);
    check(gp::sd_put_dap_key(slot, 0x00, key) == 0x6985, "DAP key refused without the DAP privilege");
    gp::sd_find(aid1, 6, slot, record);
    check(gp::sd_put_dap_key(slot, 0x00, key) == 0x9000, "DAP key added (P1=00)");
    check(gp::sd_find(aid1, 6, slot, record) == gp::SdLookup::Found && record.has_dap_key &&
              record.dap.kvn == 0x73 && record.lifecycle == gp::kSdPersonalized,
          "DAP key stored, SD PERSONALIZED");
    check(gp::sd_put_dap_key(slot, 0x00, key) == 0x6a80, "second add (P1=00) refused");
    check(gp::sd_put_dap_key(slot, 0x74, key) == 0x6a88, "replace of an unknown KVN refused");
    key.modulus[5] ^= 1;
    check(gp::sd_put_dap_key(slot, 0x73, key) == 0x9000, "replace by KVN accepted");
    gp::sd_find(aid1, 6, slot, record);
    check(record.dap.modulus[5] == (0xc3 ^ 1), "replacement stored");
  }
  // A tear while an SD record is committed leaves the old record.
  store.clear();
  {
    const uint8_t aid1[] = {5, 5, 5, 5, 5, 5};
    gp::sd_create(aid1, 6, {0xc1, 0, 0});
    gp::RsaPublicKey key{};
    key.kvn = 0x73; key.modulus_length = 128;
    std::memset(key.modulus, 0xc3, 128);
    key.exponent_length = 1; key.exponent[0] = 3;
    fail_commits = true;
    writes_until_failure = 1;
    const uint16_t status = gp::sd_put_dap_key(0, 0x00, key);
    fail_commits = false;
    writes_until_failure = -1;
    gp::SecurityDomainRecord record;
    check(status == 0x6581 && get_sd(0, record) && !record.has_dap_key,
          "failed commit keeps the previous SD record");
  }

  // v0.4.1 review F-03 (GP-02): key loading, also of a DAP key, needs
  // C-DECRYPTION.
  store.clear();
  {
    Scp03Session mac_only;
    Scp03Session encrypted;
    check(Scp03Session{}.keyLoadingStatus() == 0x6982,
          "key loading refused without a session");
    check(authenticate(mac_only, true, 0x01) && mac_only.keyLoadingStatus() == 0x6982,
          "key loading refused at C-MAC only");
    check(authenticate(encrypted, true, 0x03) && encrypted.keyLoadingStatus() == 0x9000,
          "key loading allowed at C-DECRYPTION");
  }

  // v0.4.1 review F-02: C-DECRYPTION of extended commands up to the declared
  // 1022-byte limit (1008 ciphertext bytes + 8 MAC bytes).
  const auto check_extended = [](uint8_t level, size_t plain) {
    store.clear();
    Scp03Session session;
    if (!authenticate(session, true, level)) {
      check(false, "extended C-DECRYPTION: authenticated");
      return;
    }
    std::vector<uint8_t> body(plain);
    for (size_t index = 0; index < plain; ++index)
      body[index] = static_cast<uint8_t>(index * 13 + 1);
    std::vector<uint8_t> cipher(body);
    cipher.push_back(0x80);
    while (cipher.size() % 16 != 0) cipher.push_back(0);
    uint8_t counter[16]{};
    counter[15] = 1;
    uint8_t icv[16];
    aes_block(last_enc_key, MBEDTLS_AES_ENCRYPT, counter, icv);
    aes_cbc(last_enc_key, MBEDTLS_AES_ENCRYPT, icv, cipher.data(), cipher.size());
    const size_t lc = cipher.size() + 8;
    std::vector<uint8_t> command = {0x84, 0xE2, 0x00, 0x00, 0x00,
                                    static_cast<uint8_t>(lc >> 8),
                                    static_cast<uint8_t>(lc)};
    command.insert(command.end(), cipher.begin(), cipher.end());
    std::vector<uint8_t> mac_input(last_chain, last_chain + 16);
    mac_input.insert(mac_input.end(), command.begin(), command.end());
    uint8_t mac[16];
    aes_cmac(last_mac_key, mac_input.data(), mac_input.size(), mac);
    command.insert(command.end(), mac, mac + 8);
    const uint8_t *data = nullptr;
    size_t length = 0;
    const bool ok = session.verifyCommand(command.data(), command.size(), data, length) &&
                    length == plain && std::memcmp(data, body.data(), plain) == 0 &&
                    session.active();
    char name[96];
    std::snprintf(name, sizeof(name),
                  "extended C-DECRYPTION level=%02X plaintext=%zu keeps the session", level, plain);
    check(ok, name);
  };
  for (const uint8_t level : {0x03, 0x13, 0x33}) {
    for (const size_t plain : {239, 240, 500, 1005}) check_extended(level, plain);
  }

  std::printf("TEST:SUMMARY pass=%d fail=%d\n", passes, failures);
  return failures == 0 ? 0 : 1;
}
