#include "sensitive_buffer.hpp"
#include "scp03.hpp"
#include "short_apdu.hpp"

#include <array>
#include <cstring>

#include "ffi.h"
#include "vm_filesystem.h"
#include "mbedtls/aes.h"
#include "mbedtls/platform_util.h"
#include "native_selftest_state.hpp"
#include "gp_security_domain.hpp"

#ifndef PC_VERSION
extern "C" void mbedtls_platform_zeroize(void *buffer, size_t length) {
  auto *bytes = static_cast<volatile unsigned char *>(buffer);
  while (length-- != 0) *bytes++ = 0;
}
#endif

namespace {
constexpr uint8_t kStaticKey[16] = {
    0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f};
constexpr size_t kMacLength = 8;
constexpr size_t kKeyLength = 16;
// Persistent keyset record set by PUT KEY: KVN || ENC || MAC || DEK. Absent
// means the default test key (INV-12) under KVN 0. One record, so a torn
// write leaves either the old or the new keyset.
constexpr uint8_t kKeysetTag[] = {0x02, 0xfe, 'G', 'P', 'K', 'E', 'Y', 'S'};
constexpr size_t kKeysetLength = 1 + 3 * kKeyLength;
// C7 (user decision 2026-11-29): written once, after the first PUT KEY commit.
// If it exists and the keyset does not, the changed keys were lost and the
// card refuses to fall back to the default key (fail closed). Written after
// the keyset, so a tear in between leaves changed keys without a marker,
// never a card locked out of card management.
constexpr uint8_t kPersonalizedTag[] = {0x02, 0xfe, 'G', 'P', 'P', 'E', 'R', 'S'};
// GP-03: consecutive failed EXTERNAL AUTHENTICATE attempts, 2 bytes big-endian.
// Absent means 0; a malformed record counts as over the limit (fail closed).
constexpr uint8_t kAuthFailureTag[] = {0x02, 0xfe, 'G', 'P', 'F', 'A', 'I', 'L'};
constexpr uint16_t kAuthenticationFailureLimit = 10;

uint16_t load_auth_failures() noexcept {
  uint32_t length = 0;
  const uint8_t status =
      fs_length(kAuthFailureTag, sizeof(kAuthFailureTag), &length);
  if (status == FS_STATUS_NO_SUCH_TAG) return 0;
  uint8_t record[2]{};
  if (status != FS_STATUS_OK || length != sizeof(record) ||
      fs_read(kAuthFailureTag, sizeof(kAuthFailureTag), record,
              sizeof(record)) != FS_STATUS_OK) {
    return UINT16_MAX;
  }
  return static_cast<uint16_t>((record[0] << 8) | record[1]);
}

// Durable before return: the attempt is charged before the cryptogram is
// compared, so a tear after the result is visible cannot undo it
// (SEC_INV_022).
bool store_auth_failures(uint16_t count) noexcept {
  const uint8_t record[2] = {static_cast<uint8_t>(count >> 8),
                             static_cast<uint8_t>(count)};
  return fs_write(kAuthFailureTag, sizeof(kAuthFailureTag), record,
                  sizeof(record)) == FS_STATUS_OK &&
         fs_commit_tag(kAuthFailureTag, sizeof(kAuthFailureTag)) ==
             FS_STATUS_OK;
}
// GP-LOCKED-CLEANUP (user decision 2026-11-30): a locked card erases its
// stored SCP03 keyset. The personalisation marker stays, so the card keeps
// failing closed instead of reverting to the default key. Only writes while
// the record exists, so a locked card takes at most one erase.
void erase_keyset_of_locked_card() noexcept {
  uint32_t length = 0;
  if (fs_length(kKeysetTag, sizeof(kKeysetTag), &length) ==
      FS_STATUS_NO_SUCH_TAG) {
    return;
  }
  if (fs_erase(kKeysetTag, sizeof(kKeysetTag)) == FS_STATUS_OK) {
    (void)fs_commit_tag(kKeysetTag, sizeof(kKeysetTag));
  }
}
constexpr size_t kEncOffset = 1;
constexpr size_t kMacOffset = kEncOffset + kKeyLength;
constexpr size_t kDekOffset = kMacOffset + kKeyLength;

// Load the keyset into `record`. A present but malformed record fails closed
// rather than falling back to the default key.
bool load_keyset(uint8_t record[kKeysetLength]) noexcept {
  uint32_t length = 0;
  const uint8_t status = fs_length(kKeysetTag, sizeof(kKeysetTag), &length);
  if (status == FS_STATUS_NO_SUCH_TAG) {
    uint32_t marker_length = 0;
    if (fs_length(kPersonalizedTag, sizeof(kPersonalizedTag),
                  &marker_length) != FS_STATUS_NO_SUCH_TAG) {
      return false;
    }
    record[0] = 0x00;
    for (size_t offset = kEncOffset; offset < kKeysetLength;
         offset += kKeyLength) {
      std::memcpy(record + offset, kStaticKey, kKeyLength);
    }
    return true;
  }
  return status == FS_STATUS_OK && length == kKeysetLength &&
         fs_read(kKeysetTag, sizeof(kKeysetTag), record, kKeysetLength) ==
             FS_STATUS_OK;
}

// Constant-time comparison for cryptograms and MACs (C4). Local, because
// mbedtls constant_time.c is not linked in every build profile.
int constant_time_differs(const uint8_t *left, const uint8_t *right,
                          size_t length) noexcept {
  volatile uint8_t difference = 0;
  for (size_t index = 0; index < length; ++index)
    difference |= static_cast<uint8_t>(left[index] ^ right[index]);
  return difference;
}

bool aes_cmac(const uint8_t key[16], const uint8_t *input, size_t input_length,
              uint8_t output[16]) noexcept {
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  if (mbedtls_aes_setkey_enc(&aes, key, 128) != 0) {
    mbedtls_aes_free(&aes);
    return false;
  }

  uint8_t zero[16]{};
  uint8_t l[16];
  uint8_t k1[16];
  uint8_t k2[16];
  // CMAC subkeys derive from the session or static key.
  jcvm::SensitiveBytesGuard lWipe(l, sizeof(l)), k1Wipe(k1, sizeof(k1)),
      k2Wipe(k2, sizeof(k2));
  uint8_t state[16]{};
  uint8_t block[16]{};
  if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, zero, l) != 0) {
    mbedtls_aes_free(&aes);
    return false;
  }
  auto double_block = [](const uint8_t source[16], uint8_t destination[16]) {
    uint8_t carry = 0;
    for (int index = 15; index >= 0; --index) {
      const uint8_t next_carry = source[index] >> 7;
      destination[index] = static_cast<uint8_t>((source[index] << 1) | carry);
      carry = next_carry;
    }
    if (carry != 0) destination[15] ^= 0x87;
  };
  double_block(l, k1);
  double_block(k1, k2);

  const size_t block_count = input_length == 0 ? 1 : (input_length + 15) / 16;
  const bool complete_last_block = input_length != 0 && input_length % 16 == 0;
  for (size_t block_index = 0; block_index + 1 < block_count; ++block_index) {
    for (size_t byte = 0; byte < 16; ++byte) {
      block[byte] = static_cast<uint8_t>(state[byte] ^ input[block_index * 16 + byte]);
    }
    if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, block, state) != 0) {
      mbedtls_aes_free(&aes);
      return false;
    }
  }

  const size_t last_offset = (block_count - 1) * 16;
  const size_t last_length = input_length > last_offset ? input_length - last_offset : 0;
  std::memset(block, 0, sizeof(block));
  if (last_length != 0) std::memcpy(block, input + last_offset, last_length);
  if (!complete_last_block) block[last_length] = 0x80;
  const uint8_t *subkey = complete_last_block ? k1 : k2;
  for (size_t byte = 0; byte < 16; ++byte) {
    block[byte] ^= static_cast<uint8_t>(state[byte] ^ subkey[byte]);
  }
  const bool success =
      mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, block, output) == 0;
  mbedtls_aes_free(&aes);
  return success;
}

bool aes_block(const uint8_t key[16], int mode, const uint8_t input[16],
               uint8_t output[16]) noexcept {
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  const bool success =
      (mode == MBEDTLS_AES_ENCRYPT ? mbedtls_aes_setkey_enc(&aes, key, 128)
                                   : mbedtls_aes_setkey_dec(&aes, key, 128)) ==
          0 &&
      mbedtls_aes_crypt_ecb(&aes, mode, input, output) == 0;
  mbedtls_aes_free(&aes);
  return success;
}

// AES-CBC over whole blocks, in place. SCP03 derives each ICV from the
// encryption counter, so the caller passes it.
bool aes_cbc(const uint8_t key[16], int mode, const uint8_t icv[16],
             uint8_t *data, size_t length) noexcept {
  if (length % 16 != 0) return false;
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  bool success = (mode == MBEDTLS_AES_ENCRYPT
                      ? mbedtls_aes_setkey_enc(&aes, key, 128)
                      : mbedtls_aes_setkey_dec(&aes, key, 128)) == 0;
  uint8_t chain[16];
  std::memcpy(chain, icv, sizeof(chain));
  for (size_t offset = 0; success && offset < length; offset += 16) {
    uint8_t *block = data + offset;
    uint8_t next_chain[16];
    if (mode == MBEDTLS_AES_ENCRYPT) {
      for (size_t byte = 0; byte < 16; ++byte) block[byte] ^= chain[byte];
      success = mbedtls_aes_crypt_ecb(&aes, mode, block, block) == 0;
      std::memcpy(chain, block, sizeof(chain));
    } else {
      std::memcpy(next_chain, block, sizeof(next_chain));
      success = mbedtls_aes_crypt_ecb(&aes, mode, block, block) == 0;
      for (size_t byte = 0; byte < 16; ++byte) block[byte] ^= chain[byte];
      std::memcpy(chain, next_chain, sizeof(chain));
    }
  }
  mbedtls_aes_free(&aes);
  return success;
}

bool scp03_kdf(const uint8_t key[16], uint8_t constant,
               const uint8_t context[16], size_t output_bits,
               uint8_t output[16]) noexcept {
  // SCP03 counter KDF input: label || derivation constant || separator ||
  // requested output bit length || counter || context. Session keys use 128
  // bits; card and host cryptograms use 64 bits.
  uint8_t input[32]{};
  input[11] = constant;
  input[13] = static_cast<uint8_t>((output_bits >> 8) & 0xff);
  input[14] = static_cast<uint8_t>(output_bits & 0xff);
  input[15] = 0x01; // one-byte counter
  std::memcpy(input + 16, context, 16);
  return aes_cmac(key, input, sizeof(input), output);
}

bool make_cmac_input(uint8_t cla, uint8_t ins, uint8_t p1, uint8_t p2,
                     const uint8_t *data, size_t data_length,
                     const uint8_t chaining_value[16], uint8_t *input,
                     size_t input_capacity, size_t &input_length,
                     bool extended) noexcept {
  // The MAC covers the header as sent: Lc+8 in one byte, or 00 Lc1 Lc2.
  const size_t header = extended ? 23 : 21;
  if (data_length > (extended ? pico_jcvm::kMaxExtendedApduData - kMacLength
                              : 247) ||
      input_capacity < header + data_length) {
    return false;
  }
  std::memcpy(input, chaining_value, 16);
  input[16] = cla;
  input[17] = ins;
  input[18] = p1;
  input[19] = p2;
  const size_t lc = data_length + kMacLength;
  if (extended) {
    input[20] = 0x00;
    input[21] = static_cast<uint8_t>(lc >> 8);
    input[22] = static_cast<uint8_t>(lc);
  } else {
    input[20] = static_cast<uint8_t>(lc);
  }
  if (data_length != 0) {
    std::memcpy(input + header, data, data_length);
  }
  input_length = header + data_length;
  return true;
}
} // namespace

void Scp03Session::reset() noexcept {
  initialized_ = false;
  active_ = false;
  std::memset(host_challenge_, 0, sizeof(host_challenge_));
  std::memset(card_challenge_, 0, sizeof(card_challenge_));
  wrap_pending_ = false;
  security_level_ = 0;
  mbedtls_platform_zeroize(session_enc_key_, sizeof(session_enc_key_));
  mbedtls_platform_zeroize(session_mac_key_, sizeof(session_mac_key_));
  mbedtls_platform_zeroize(session_rmac_key_, sizeof(session_rmac_key_));
  std::memset(chaining_value_, 0, sizeof(chaining_value_));
  std::memset(encryption_counter_, 0, sizeof(encryption_counter_));
  mbedtls_platform_zeroize(command_data_, sizeof(command_data_));
}

// The key source is the ISD keyset record or one SD record. A malformed or
// absent SD record fails closed.
bool Scp03Session::loadDomainKeyset(uint8_t keyset[kKeysetLength]) const noexcept {
  if (domain_slot_ == kIsdDomain) return load_keyset(keyset);
  gp::SecurityDomainRecord record;
  if (domain_slot_ < 0 ||
      gp::sd_load_slot(static_cast<uint8_t>(domain_slot_), record) !=
          gp::SdLookup::Found) {
    return false;
  }
  std::memcpy(keyset, record.keyset, kKeysetLength);
  return true;
}

// SD counter (GP-03 per domain): over the limit on any fault, like the ISD's.
// Kept in the SD's own counter record (v0.4.1 review I-06), so neither
// charging nor clearing it rewrites the SD record and its keys.
uint16_t Scp03Session::domainAuthFailures() const noexcept {
  gp::SecurityDomainRecord record;
  if (domain_slot_ < 0 ||
      gp::sd_load_slot(static_cast<uint8_t>(domain_slot_), record) !=
          gp::SdLookup::Found) {
    return UINT16_MAX;
  }
  const uint8_t legacy = record.auth_failures;
  uint16_t failures = 0;
  return gp::sd_load_auth_failures(static_cast<uint8_t>(domain_slot_), legacy,
                                   failures)
             ? failures
             : UINT16_MAX;
}

// Durable before return (SEC_INV_022).
bool Scp03Session::storeDomainAuthFailures(uint16_t count) const noexcept {
  return domain_slot_ >= 0 && count <= UINT8_MAX &&
         gp::sd_store_auth_failures(static_cast<uint8_t>(domain_slot_),
                                    static_cast<uint8_t>(count));
}

bool Scp03Session::initializeUpdate(const uint8_t *apdu, size_t apdu_length,
                                   uint8_t *response,
                                   size_t response_capacity,
                                   size_t &response_length,
                                   int8_t domain_slot) noexcept {
  reset();
  response_length = 0;
  if (domain_slot < kIsdDomain ||
      domain_slot >= static_cast<int8_t>(gp::kMaxSecurityDomains)) {
    return false;
  }
  domain_slot_ = domain_slot;
  const bool isd = domain_slot_ == kIsdDomain;
  // GP-03: a locked card returns no card cryptograms (re-review F1). An SD
  // locks on its own counter and keeps its keyset.
  auth_blocked_ =
      (isd ? load_auth_failures() : domainAuthFailures()) >=
      kAuthenticationFailureLimit;
  if (auth_blocked_) {
    if (isd) erase_keyset_of_locked_card();
    return false;
  }
  // Short case-4 INITIALIZE UPDATE, key version 0 (any) or the stored
  // version, key ID 0, S8 challenge.
  uint8_t keyset[kKeysetLength];
  if (apdu == nullptr || apdu_length != 14 || response == nullptr ||
      response_capacity < 29 || apdu[0] != 0x80 || apdu[1] != 0x50 ||
      apdu[3] != 0x00 || apdu[4] != 0x08 || apdu[13] != 0x00 ||
      !loadDomainKeyset(keyset) || (apdu[2] != 0x00 && apdu[2] != keyset[0])) {
    mbedtls_platform_zeroize(keyset, sizeof(keyset));
    return false;
  }
  std::memcpy(host_challenge_, apdu + 5, sizeof(host_challenge_));

  // Review findings #11/C: the card challenge comes from the shared checked
  // generator, so a failed RNG health check also refuses INITIALIZE UPDATE.
  if (jcvm::selftest::randomBytes(nullptr, card_challenge_,
                                  sizeof(card_challenge_)) != 0) {
    mbedtls_platform_zeroize(keyset, sizeof(keyset));
    return false;
  }

  uint8_t context[16];
  std::memcpy(context, host_challenge_, 8);
  std::memcpy(context + 8, card_challenge_, 8);
  uint8_t card_cryptogram[16];
  const bool derived = scp03_kdf(keyset + kEncOffset, 0x04, context, 128,
                                 session_enc_key_) &&
                       scp03_kdf(keyset + kMacOffset, 0x06, context, 128,
                                 session_mac_key_) &&
                       scp03_kdf(keyset + kMacOffset, 0x07, context, 128,
                                 session_rmac_key_) &&
                       scp03_kdf(session_mac_key_, 0x00, context, 64,
                                 card_cryptogram);
  const uint8_t key_version = keyset[0];
  mbedtls_platform_zeroize(keyset, sizeof(keyset));
  if (!derived) {
    reset();
    return false;
  }

  std::memset(response, 0, 10); // no key diversification data
  response[10] = key_version;   // key version number
  response[11] = 0x03;          // SCP03
  // i: S8, random challenge, R-MAC (b6) and R-ENC (b7) supported.
  response[12] = 0x60;
  std::memcpy(response + 13, card_challenge_, 8);
  std::memcpy(response + 21, card_cryptogram, kMacLength);
  response_length = 29;
  initialized_ = true;
  return true;
}

bool Scp03Session::verifyAndAdvance(uint8_t cla, uint8_t ins, uint8_t p1,
                                    uint8_t p2, const uint8_t *data,
                                    size_t data_length,
                                    const uint8_t *received_mac,
                                    bool extended) noexcept {
  if (received_mac == nullptr) {
    return false;
  }
  std::array<uint8_t, 16 + 7 + pico_jcvm::kMaxExtendedApduData> input{};
  // Holds plaintext command data when C-DECRYPTION is off (CRY-12).
  jcvm::SensitiveBytesGuard input_wipe(input.data(), input.size());
  size_t input_length = 0;
  if (!make_cmac_input(cla, ins, p1, p2, data, data_length, chaining_value_,
                       input.data(), input.size(), input_length, extended)) {
    return false;
  }
  uint8_t mac[16];
  if (!aes_cmac(session_mac_key_, input.data(), input_length, mac) ||
      constant_time_differs(mac, received_mac, kMacLength) != 0) {
    return false;
  }
  std::memcpy(chaining_value_, mac, sizeof(chaining_value_));
  return true;
}

bool Scp03Session::externalAuthenticate(const uint8_t *apdu,
                                       size_t apdu_length) noexcept {
  if (!initialized_ || active_ || apdu == nullptr ||
      (apdu_length != 21 && apdu_length != 22) ||
      apdu[0] != 0x84 || apdu[1] != 0x82 || apdu[3] != 0x00 ||
      apdu[4] != 0x10 ||
      (apdu_length == 22 && apdu[21] != 0x00)) {
    return false;
  }
  // C-MAC, optionally C-DECRYPTION and R-MAC; R-ENC needs both (Amd D 1.1.1+).
  const uint8_t level = apdu[2];
  if (level != 0x01 && level != 0x03 && level != 0x11 && level != 0x13 &&
      level != 0x33) {
    return false;
  }
  auth_blocked_ = false;
  const bool isd = domain_slot_ == kIsdDomain;
  const int8_t slot = domain_slot_;
  const uint16_t failures = isd ? load_auth_failures() : domainAuthFailures();
  // GP-03 (user decision 2026-11-30): at the limit card management is locked
  // for good, also across card resets. Refused attempts write nothing, so a
  // host cannot cause flash wear once the card is locked.
  if (failures >= kAuthenticationFailureLimit) {
    auth_blocked_ = true;
    if (isd) erase_keyset_of_locked_card();
    reset();
    return false;
  }
  // SEC_INV_022: every attempt that proceeds is charged before the
  // comparison; an attempt that cannot be charged is refused.
  const uint16_t charged = static_cast<uint16_t>(failures + 1);
  if (!(isd ? store_auth_failures(charged) : storeDomainAuthFailures(charged))) {
    reset();
    return false;
  }
  uint8_t context[16];
  std::memcpy(context, host_challenge_, 8);
  std::memcpy(context + 8, card_challenge_, 8);
  uint8_t expected_host_cryptogram[16];
  if (!scp03_kdf(session_mac_key_, 0x01, context, 64,
                 expected_host_cryptogram) ||
      constant_time_differs(expected_host_cryptogram, apdu + 5, kMacLength) != 0 ||
      !verifyAndAdvance(apdu[0], apdu[1], apdu[2], apdu[3], apdu + 5,
                        kMacLength, apdu + 5 + kMacLength, false)) {
    // GP: a failed EXTERNAL AUTHENTICATE ends the attempt; the challenge
    // cannot be retried. The failure that reaches the limit locks the card.
    if (isd && failures + 1u >= kAuthenticationFailureLimit) {
      erase_keyset_of_locked_card();
    }
    reset();
    return false;
  }
  if (!(isd ? store_auth_failures(0) : storeDomainAuthFailures(0))) {
    reset();
    return false;
  }
  domain_slot_ = slot; // reset() above only runs on the failure paths
  ++session_serial_;
  active_ = true;
  initialized_ = false;
  security_level_ = level;
  std::memset(encryption_counter_, 0, sizeof(encryption_counter_));
  return true;
}

bool Scp03Session::verifyCommand(const uint8_t *apdu, size_t apdu_length,
                                 const uint8_t *&data,
                                 size_t &data_length) noexcept {
  wrap_pending_ = false;
  data = nullptr;
  data_length = 0;
  pico_jcvm::ShortApduCommand parsed;
  if (!active_ || apdu == nullptr || apdu_length > 0xffff ||
      apdu[0] != 0x84 ||
      !pico_jcvm::parse_applet_apdu(apdu, static_cast<uint16_t>(apdu_length),
                                    parsed) ||
      parsed.incoming_length < kMacLength) {
    return false;
  }
  const size_t offset = parsed.data_offset;
  const size_t body_length = parsed.incoming_length - kMacLength;
  if (!verifyAndAdvance(apdu[0], apdu[1], apdu[2], apdu[3], apdu + offset,
                        body_length, apdu + offset + body_length,
                        parsed.extended)) {
    // GP: a C-MAC verification failure terminates the secure channel.
    reset();
    return false;
  }
  data = apdu + offset;
  data_length = body_length;
  if ((security_level_ & 0x02) != 0) {
    // Amendment D 6.2.6: the counter advances for every command, with or
    // without data, and seeds the ICV as AES(S-ENC, counter).
    for (int index = 15; index >= 0 && ++encryption_counter_[index] == 0;
         --index) {
    }
    if (body_length != 0) {
      uint8_t icv[16];
      size_t plain_length = body_length;
      bool decrypted =
          body_length % 16 == 0 && body_length <= sizeof(command_data_) &&
          aes_block(session_enc_key_, MBEDTLS_AES_ENCRYPT, encryption_counter_,
                    icv);
      if (decrypted) {
        std::memcpy(command_data_, apdu + offset, body_length);
        decrypted = aes_cbc(session_enc_key_, MBEDTLS_AES_DECRYPT, icv,
                            command_data_, body_length);
      }
      // Remove ISO/IEC 9797-1 method 2 padding: 80 then zero bytes.
      while (decrypted && plain_length != 0 &&
             command_data_[plain_length - 1] == 0x00) {
        --plain_length;
      }
      if (!decrypted || plain_length == 0 ||
          command_data_[plain_length - 1] != 0x80 ||
          body_length - plain_length >= 16) {
        // A MAC-valid command that does not decrypt breaks the session.
        reset();
        data = nullptr;
        data_length = 0;
        return false;
      }
      data = command_data_;
      data_length = plain_length - 1;
    }
  }
  wrap_pending_ = true;
  return true;
}

size_t Scp03Session::responseDataLimit(size_t limit) const noexcept {
  if (!active_ || (security_level_ & 0x10) == 0) return limit;
  if (limit < kMacLength) return 0;
  limit -= kMacLength;
  if ((security_level_ & 0x20) == 0) return limit;
  // R-ENC always pads with at least 0x80, to whole blocks.
  return limit < 16 ? 0 : (limit / 16) * 16 - 1;
}

void Scp03Session::wrapResponse(uint8_t *response, size_t &response_length,
                                size_t response_capacity) noexcept {
  const bool pending = wrap_pending_;
  wrap_pending_ = false;
  if (!pending || (security_level_ & 0x10) == 0 || response == nullptr ||
      response_length < 2 || response_length > response_capacity) {
    return;
  }
  const uint8_t sw1 = response[response_length - 2];
  const uint8_t sw2 = response[response_length - 1];
  size_t data_length = response_length - 2;
  // Amendment D 6.2.5: only 9000 and 62xx/63xx warnings are protected.
  if (!(sw1 == 0x90 && sw2 == 0x00) && sw1 != 0x62 && sw1 != 0x63) {
    response[0] = sw1;
    response[1] = sw2;
    response_length = 2;
    return;
  }
  bool success = true;
  if ((security_level_ & 0x20) != 0 && data_length != 0) {
    const size_t padded = (data_length / 16 + 1) * 16;
    uint8_t icv_input[16];
    uint8_t icv[16];
    std::memcpy(icv_input, encryption_counter_, sizeof(icv_input));
    icv_input[0] = 0x80;
    success = padded + kMacLength + 2 <= response_capacity &&
              aes_block(session_enc_key_, MBEDTLS_AES_ENCRYPT, icv_input, icv);
    if (success) {
      response[data_length] = 0x80;
      std::memset(response + data_length + 1, 0, padded - data_length - 1);
      success = aes_cbc(session_enc_key_, MBEDTLS_AES_ENCRYPT, icv, response,
                        padded);
      data_length = padded;
    }
  }
  std::array<uint8_t, 16 + pico_jcvm::kMaxExtendedApduData +
                         pico_jcvm::kMaxSecureResponseOverhead + 2>
      input{};
  uint8_t mac[16];
  success = success && data_length + kMacLength + 2 <= response_capacity &&
            16 + data_length + 2 <= input.size();
  if (success) {
    std::memcpy(input.data(), chaining_value_, 16);
    std::memcpy(input.data() + 16, response, data_length);
    input[16 + data_length] = sw1;
    input[17 + data_length] = sw2;
    success = aes_cmac(session_rmac_key_, input.data(), 18 + data_length, mac);
  }
  if (!success) {
    // Cannot protect this response: report an error, which SCP03 leaves bare.
    response[0] = 0x6f;
    response[1] = 0x00;
    response_length = 2;
    return;
  }
  std::memcpy(response + data_length, mac, kMacLength);
  response[data_length + kMacLength] = sw1;
  response[data_length + kMacLength + 1] = sw2;
  response_length = data_length + kMacLength + 2;
}

uint8_t Scp03Session::keyVersion(int8_t domain_slot) noexcept {
  if (domain_slot != kIsdDomain) {
    if (domain_slot < 0 || static_cast<size_t>(domain_slot) >= gp::kMaxSecurityDomains)
      return 0x00;
    const auto tag = gp::sd_tag(static_cast<uint8_t>(domain_slot));
    uint32_t length = 0;
    uint8_t version = 0;
    if (fs_length(tag.bytes, sizeof(tag.bytes), &length) != FS_STATUS_OK ||
        length != gp::kSdRecordLength ||
        fs_read_1b_at(tag.bytes, sizeof(tag.bytes), 0, &version) != FS_STATUS_OK ||
        version != gp::kSdRecordVersion ||
        fs_read_1b_at(tag.bytes, sizeof(tag.bytes), gp::kSdKeysetOffset,
                      &version) != FS_STATUS_OK) return 0x00;
    return version;
  }
  uint8_t version = 0;
  // A malformed record reads as the default version; INITIALIZE UPDATE still
  // fails closed on it.
  return fs_read_1b_at(kKeysetTag, sizeof(kKeysetTag), 0, &version) ==
                 FS_STATUS_OK
             ? version
             : 0x00;
}

uint16_t Scp03Session::putKey(uint8_t p1, uint8_t p2, const uint8_t *data,
                              size_t data_length, uint8_t *response,
                              size_t response_capacity,
                              size_t &response_length) noexcept {
  // GPC 2.3 11.8 / Amendment D: new KVN, then ENC, MAC, DEK as
  // 88 11 10 <AES-CBC(DEK, zero IV) key> 03 <KCV>.
  constexpr size_t kKeyBlockLength = 3 + kKeyLength + 1 + 3;
  constexpr size_t kDataLength = 1 + 3 * kKeyBlockLength;
  response_length = 0;
  // GP-02 (user decision 2026-11-30): key loading needs C-DECRYPTION.
  const uint16_t allowed = keyLoadingStatus();
  if (allowed != 0x9000) return allowed;
  if (p2 != 0x81) return 0x6a86;
  if (data == nullptr || data_length != kDataLength || response == nullptr ||
      response_capacity < 10) {
    return 0x6a80;
  }
  uint8_t current[kKeysetLength];
  const bool isd = domain_slot_ == kIsdDomain;
  if (!loadDomainKeyset(current)) return 0x6581;
  // The card holds one keyset per domain, so P1=00 ("add") replaces it.
  // Kept on purpose (v0.4.1 review I-05): unchanged GlobalPlatformPro sends
  // P1=00 for --lock and for locking back while the current KVN is 00, and
  // the session is already authenticated with the keyset being replaced.
  if (p1 != 0x00 && p1 != current[0]) {
    mbedtls_platform_zeroize(current, sizeof(current));
    return 0x6a88;
  }
  const uint8_t new_version = data[0];
  // 0 marks the default keyset and 0x80-0xFF are reserved by GlobalPlatform.
  if (new_version == 0x00 || new_version > 0x7f) {
    mbedtls_platform_zeroize(current, sizeof(current));
    return 0x6a80;
  }

  uint8_t keyset[kKeysetLength];
  keyset[0] = new_version;
  response[0] = new_version;
  static constexpr uint8_t kKcvInput[16] = {
      1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1};
  uint16_t status = 0x9000;
  for (size_t index = 0; index < 3 && status == 0x9000; ++index) {
    const uint8_t *block = data + 1 + index * kKeyBlockLength;
    uint8_t *key = keyset + kEncOffset + index * kKeyLength;
    uint8_t kcv[16];
    if (block[0] != 0x88 || block[1] != kKeyLength + 1 ||
        block[2] != kKeyLength || block[3 + kKeyLength] != 0x03) {
      status = 0x6a80;
    } else if (!aes_block(current + kDekOffset, MBEDTLS_AES_DECRYPT,
                          block + 3, key) ||
               !aes_block(key, MBEDTLS_AES_ENCRYPT, kKcvInput, kcv)) {
      status = 0x6f00;
    } else if (std::memcmp(kcv, block + 4 + kKeyLength, 3) != 0) {
      status = 0x6a80; // wrong DEK or corrupted key
    } else {
      std::memcpy(response + 1 + index * 3, kcv, 3);
    }
  }
  if (status == 0x9000 && !isd) {
    // One record carries the new keyset and the PERSONALIZED lifecycle, so a
    // tear leaves the old SD or the new one. The DAP key and counter stay.
    gp::SecurityDomainRecord record;
    if (gp::sd_load_slot(static_cast<uint8_t>(domain_slot_), record) !=
        gp::SdLookup::Found) {
      status = 0x6581;
    } else {
      std::memcpy(record.keyset, keyset, kKeysetLength);
      record.lifecycle = gp::kSdPersonalized;
      const uint8_t stored = gp::sd_store_slot_status(
          static_cast<uint8_t>(domain_slot_), record);
      if (stored != FS_STATUS_OK) status = gp::sd_store_status_word(stored);
    }
  } else if (status == 0x9000) {
    const uint8_t stored = fs_write_committed(kKeysetTag, sizeof(kKeysetTag),
                                              keyset, kKeysetLength, current);
    if (stored != FS_STATUS_OK) {
      status = stored == FS_STATUS_IO_LOCKED ? 0x6f00 : 0x6581;
    }
  }
  if (status == 0x9000 && isd) {
    uint32_t marker_length = 0;
    if (fs_length(kPersonalizedTag, sizeof(kPersonalizedTag), &marker_length) ==
        FS_STATUS_NO_SUCH_TAG) {
      const uint8_t marker = 1;
      // A failed marker write keeps the new keys; only the C7 protection is
      // missing until the next PUT KEY retries it.
      if (fs_write(kPersonalizedTag, sizeof(kPersonalizedTag), &marker, 1) ==
          FS_STATUS_OK) {
        (void)fs_commit_tag(kPersonalizedTag, sizeof(kPersonalizedTag));
      }
    }
  }
  mbedtls_platform_zeroize(current, sizeof(current));
  mbedtls_platform_zeroize(keyset, sizeof(keyset));
  if (status == 0x9000) response_length = 10;
  return status;
}
