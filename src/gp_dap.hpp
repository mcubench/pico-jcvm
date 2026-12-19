#ifndef PICO_JCVM_GP_DAP_HPP
#define PICO_JCVM_GP_DAP_HPP

// GlobalPlatform DAP (Data Authentication Pattern) and Supplementary Security
// Domain data: pure parsers, the SD record codec and the native DAP check. No
// flash access here, so the host unit tests cover every edge.
//
// Supported DAP scheme: RSA-1024 with PKCS#1 v1.5 and SHA-1, over the load
// file data block hash (LFDBH) bytes, as GlobalPlatformPro signs with
// --dap-key. RSA-2048 (PSS) is not supported: its PUT KEY needs extended-length
// APDUs, which the card manager does not accept (INV-11 stays short-APDU).

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "mbedtls/bignum.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha1.h"
#include "mbedtls/sha256.h"

namespace gp {

constexpr size_t kMaxSecurityDomains = 4;
constexpr size_t kMaxDapBlocks = kMaxSecurityDomains;
constexpr size_t kDapModulusLength = 128;
constexpr size_t kDapMaxExponentLength = 4;

using Privileges = std::array<uint8_t, 3>;
// GlobalPlatform 2.3 table 11-7, first byte. DAP Verification is 0xC0 (the
// Security Domain bit plus 0x40); Mandated DAP Verification adds 0x01.
constexpr uint8_t kPrivSecurityDomain = 0x80;
constexpr uint8_t kPrivDapVerification = 0x40;
constexpr uint8_t kPrivMandatedDap = 0x01;
inline bool sd_has_dap(const Privileges &p) noexcept {
  return (p[0] & (kPrivSecurityDomain | kPrivDapVerification)) ==
         (kPrivSecurityDomain | kPrivDapVerification);
}
inline bool sd_is_mandated_dap(const Privileges &p) noexcept {
  return sd_has_dap(p) && (p[0] & kPrivMandatedDap) != 0;
}

// ---- BER-TLV -------------------------------------------------------------

// BER length as CapLoadSession reads it: one byte, 81 xx or 82 xx xx. The
// loader's historical leniency about non-minimal forms is kept, so a load
// without E2 blocks parses exactly as before.
inline bool read_ber_length(const uint8_t *data, size_t length, size_t &offset,
                            size_t &value) noexcept {
  if (offset >= length) return false;
  const uint8_t first = data[offset++];
  if (first < 0x80) {
    value = first;
    return true;
  }
  const size_t count = first & 0x7f;
  if (first == 0x80 || count > 2 || count > length - offset) return false;
  value = 0;
  for (size_t index = 0; index < count; ++index)
    value = (value << 8) | data[offset++];
  return true;
}

// Read `tag`, its BER length and value at `offset`.
inline bool read_tlv(const uint8_t *data, size_t length, size_t &offset,
                     uint8_t tag, const uint8_t *&value,
                     size_t &value_length) noexcept {
  if (offset >= length || data[offset] != tag) return false;
  ++offset;
  if (!read_ber_length(data, length, offset, value_length) ||
      value_length > length - offset) {
    return false;
  }
  value = data + offset;
  offset += value_length;
  return true;
}

// ---- Load file data block (LOAD command data) ---------------------------

struct DapBlock {
  uint8_t aid[16];
  uint8_t aid_length;
  const uint8_t *signature;
  size_t signature_length;
};

struct LoadFile {
  DapBlock blocks[kMaxDapBlocks];
  size_t block_count;
  const uint8_t *code; // value of the C4 element
  size_t code_length;
};

// E2 { 4F <SD AID> C3 <DAP> }* then C4 <code>, and nothing after it. A
// duplicate SD AID, an extra or reordered element, or more E2 blocks than the
// card has SDs is malformed.
inline bool parse_load_file(const uint8_t *data, size_t length,
                            LoadFile &file) noexcept {
  file = {};
  if (data == nullptr) return false;
  size_t offset = 0;
  while (offset < length && data[offset] == 0xe2) {
    const uint8_t *block = nullptr;
    size_t block_length = 0;
    if (file.block_count == kMaxDapBlocks ||
        !read_tlv(data, length, offset, 0xe2, block, block_length)) {
      return false;
    }
    size_t inner = 0;
    const uint8_t *aid = nullptr;
    size_t aid_length = 0;
    const uint8_t *signature = nullptr;
    size_t signature_length = 0;
    if (!read_tlv(block, block_length, inner, 0x4f, aid, aid_length) ||
        aid_length < 5 || aid_length > 16 ||
        !read_tlv(block, block_length, inner, 0xc3, signature,
                  signature_length) ||
        inner != block_length) {
      return false;
    }
    for (size_t index = 0; index < file.block_count; ++index) {
      if (file.blocks[index].aid_length == aid_length &&
          std::memcmp(file.blocks[index].aid, aid, aid_length) == 0) {
        return false;
      }
    }
    DapBlock &slot = file.blocks[file.block_count++];
    std::memcpy(slot.aid, aid, aid_length);
    slot.aid_length = static_cast<uint8_t>(aid_length);
    slot.signature = signature;
    slot.signature_length = signature_length;
  }
  if (!read_tlv(data, length, offset, 0xc4, file.code, file.code_length) ||
      offset != length) {
    file = {};
    return false;
  }
  return true;
}

// ---- LFDBH ---------------------------------------------------------------

// INSTALL [for load] carries no hash, a SHA-1 (20) or a SHA-256 (32) LFDBH.
inline bool lfdbh_length_valid(size_t length) noexcept {
  return length == 0 || length == 20 || length == 32;
}

// Hash of the C4 value, computed natively with mbedTLS. A length other than
// 20 or 32 never matches.
inline bool lfdbh_matches(const uint8_t *hash, size_t hash_length,
                          const uint8_t *code, size_t code_length) noexcept {
  uint8_t digest[32];
  if (hash == nullptr || (code == nullptr && code_length != 0)) return false;
  if (hash_length == 20) {
    if (mbedtls_sha1(code, code_length, digest) != 0) return false;
  } else if (hash_length == 32) {
    if (mbedtls_sha256(code, code_length, digest, 0) != 0) return false;
  } else {
    return false;
  }
  volatile uint8_t difference = 0;
  for (size_t index = 0; index < hash_length; ++index)
    difference |= static_cast<uint8_t>(digest[index] ^ hash[index]);
  return difference == 0;
}

// ---- RSA public key (PUT KEY, P2=01) -------------------------------------

struct RsaPublicKey {
  uint8_t kvn;
  uint8_t modulus_length;
  uint8_t exponent_length;
  uint8_t modulus[kDapModulusLength];
  uint8_t exponent[kDapMaxExponentLength];
};

// KVN, A1 <modulus>, A0 <exponent>, 00 (no key check value). Only a 128-byte
// modulus is accepted: a 256-byte one does not fit a short APDU.
inline bool parse_rsa_put_key(const uint8_t *data, size_t length,
                              RsaPublicKey &key) noexcept {
  key = {};
  if (data == nullptr || length < 1) return false;
  size_t offset = 1;
  const uint8_t *modulus = nullptr;
  const uint8_t *exponent = nullptr;
  size_t modulus_length = 0;
  size_t exponent_length = 0;
  if (data[0] == 0x00 || data[0] > 0x7f ||
      !read_tlv(data, length, offset, 0xa1, modulus, modulus_length) ||
      !read_tlv(data, length, offset, 0xa0, exponent, exponent_length) ||
      offset + 1 != length || data[offset] != 0x00 ||
      modulus_length != kDapModulusLength || (modulus[0] & 0x80) == 0 ||
      (modulus[modulus_length - 1] & 1) == 0 || exponent_length == 0 ||
      exponent_length > kDapMaxExponentLength || exponent[0] == 0 ||
      (exponent[exponent_length - 1] & 1) == 0 ||
      (exponent_length == 1 && exponent[0] < 3)) {
    return false;
  }
  key.kvn = data[0];
  key.modulus_length = static_cast<uint8_t>(modulus_length);
  key.exponent_length = static_cast<uint8_t>(exponent_length);
  std::memcpy(key.modulus, modulus, modulus_length);
  std::memcpy(key.exponent, exponent, exponent_length);
  return true;
}

// ---- DAP verification ----------------------------------------------------

// RSASSA-PKCS1-v1_5 with SHA-1 over `lfdbh` (the hash bytes themselves, as
// GlobalPlatformPro signs them). The public operation uses mbedTLS bignum.
inline bool dap_verify(const RsaPublicKey &key, const uint8_t *lfdbh,
                       size_t lfdbh_length, const uint8_t *signature,
                       size_t signature_length) noexcept {
  if (key.modulus_length != kDapModulusLength || key.exponent_length == 0 ||
      key.exponent_length > kDapMaxExponentLength || lfdbh == nullptr ||
      lfdbh_length == 0 || signature == nullptr ||
      signature_length != kDapModulusLength) {
    return false;
  }
  // EMSA-PKCS1-v1_5 for SHA-1: 00 01 FF..FF 00 DigestInfo SHA1(lfdbh).
  static constexpr uint8_t kSha1DigestInfo[15] = {
      0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
      0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14};
  uint8_t expected[kDapModulusLength];
  constexpr size_t padding = kDapModulusLength - 3 - sizeof(kSha1DigestInfo) - 20;
  expected[0] = 0x00;
  expected[1] = 0x01;
  std::memset(expected + 2, 0xff, padding);
  expected[2 + padding] = 0x00;
  std::memcpy(expected + 3 + padding, kSha1DigestInfo, sizeof(kSha1DigestInfo));
  if (mbedtls_sha1(lfdbh, lfdbh_length,
                   expected + 3 + padding + sizeof(kSha1DigestInfo)) != 0) {
    return false;
  }

  mbedtls_mpi n, e, s, m;
  mbedtls_mpi_init(&n);
  mbedtls_mpi_init(&e);
  mbedtls_mpi_init(&s);
  mbedtls_mpi_init(&m);
  uint8_t recovered[kDapModulusLength]{};
  bool valid =
      mbedtls_mpi_read_binary(&n, key.modulus, key.modulus_length) == 0 &&
      mbedtls_mpi_read_binary(&e, key.exponent, key.exponent_length) == 0 &&
      mbedtls_mpi_read_binary(&s, signature, signature_length) == 0 &&
      mbedtls_mpi_cmp_int(&e, 3) >= 0 && mbedtls_mpi_cmp_mpi(&s, &n) < 0 &&
      mbedtls_mpi_get_bit(&n, 0) == 1 &&
      mbedtls_mpi_exp_mod(&m, &s, &e, &n, nullptr) == 0 &&
      mbedtls_mpi_write_binary(&m, recovered, sizeof(recovered)) == 0;
  mbedtls_mpi_free(&n);
  mbedtls_mpi_free(&e);
  mbedtls_mpi_free(&s);
  mbedtls_mpi_free(&m);
  if (!valid) return false;
  volatile uint8_t difference = 0;
  for (size_t index = 0; index < sizeof(recovered); ++index)
    difference |= static_cast<uint8_t>(recovered[index] ^ expected[index]);
  return difference == 0;
}

// ---- Supplementary Security Domain record --------------------------------

constexpr uint8_t kSdSelectable = 0x07;
constexpr uint8_t kSdPersonalized = 0x0f;
// KVN || ENC || MAC || DEK, the layout of the ISD SCP03 keyset record.
constexpr size_t kSdKeysetLength = 1 + 3 * 16;

struct SecurityDomainRecord {
  uint8_t aid_length;
  uint8_t aid[16];
  Privileges privileges;
  uint8_t lifecycle;
  uint8_t keyset[kSdKeysetLength];
  uint8_t auth_failures;
  bool has_dap_key;
  RsaPublicKey dap;
};

constexpr uint8_t kSdRecordVersion = 1;
constexpr size_t kSdLifecycleOffset = 21;
constexpr size_t kSdKeysetOffset = 22;
constexpr size_t kSdAuthFailuresOffset = kSdKeysetOffset + kSdKeysetLength;
constexpr size_t kSdDapFlagOffset = kSdAuthFailuresOffset + 1;
constexpr size_t kSdDapKvnOffset = kSdDapFlagOffset + 1;
constexpr size_t kSdDapModulusLengthOffset = kSdDapKvnOffset + 1;
constexpr size_t kSdDapModulusOffset = kSdDapModulusLengthOffset + 1;
constexpr size_t kSdDapExponentLengthOffset =
    kSdDapModulusOffset + kDapModulusLength;
constexpr size_t kSdDapExponentOffset = kSdDapExponentLengthOffset + 1;
constexpr size_t kSdRecordLength = kSdDapExponentOffset + kDapMaxExponentLength;

// One fixed-length record per SD, so a tear leaves the old or the new image.
inline void sd_record_encode(const SecurityDomainRecord &record,
                             uint8_t out[kSdRecordLength]) noexcept {
  std::memset(out, 0, kSdRecordLength);
  out[0] = kSdRecordVersion;
  out[1] = record.aid_length;
  std::memcpy(out + 2, record.aid, record.aid_length);
  std::memcpy(out + 18, record.privileges.data(), 3);
  out[kSdLifecycleOffset] = record.lifecycle;
  std::memcpy(out + kSdKeysetOffset, record.keyset, kSdKeysetLength);
  out[kSdAuthFailuresOffset] = record.auth_failures;
  if (!record.has_dap_key) return;
  out[kSdDapFlagOffset] = 1;
  out[kSdDapKvnOffset] = record.dap.kvn;
  out[kSdDapModulusLengthOffset] = record.dap.modulus_length;
  std::memcpy(out + kSdDapModulusOffset, record.dap.modulus,
              record.dap.modulus_length);
  out[kSdDapExponentLengthOffset] = record.dap.exponent_length;
  std::memcpy(out + kSdDapExponentOffset, record.dap.exponent,
              record.dap.exponent_length);
}

// Strict: anything that is not a canonical encoding of a valid record fails,
// and callers treat that as a fault (fail closed), never as "no DAP key".
inline bool sd_record_decode(const uint8_t *data, size_t length,
                             SecurityDomainRecord &record) noexcept {
  record = {};
  if (data == nullptr || length != kSdRecordLength ||
      data[0] != kSdRecordVersion || data[1] < 5 || data[1] > 16 ||
      (data[kSdLifecycleOffset] != kSdSelectable &&
       data[kSdLifecycleOffset] != kSdPersonalized) ||
      data[kSdDapFlagOffset] > 1) {
    return false;
  }
  for (size_t index = 2 + data[1]; index < 18; ++index)
    if (data[index] != 0) return false;
  record.aid_length = data[1];
  std::memcpy(record.aid, data + 2, record.aid_length);
  std::memcpy(record.privileges.data(), data + 18, 3);
  record.lifecycle = data[kSdLifecycleOffset];
  std::memcpy(record.keyset, data + kSdKeysetOffset, kSdKeysetLength);
  record.auth_failures = data[kSdAuthFailuresOffset];
  if (data[kSdDapFlagOffset] == 0) {
    for (size_t index = kSdDapKvnOffset; index < kSdRecordLength; ++index)
      if (data[index] != 0) return false;
    return true;
  }
  const uint8_t exponent_length = data[kSdDapExponentLengthOffset];
  if (data[kSdDapModulusLengthOffset] != kDapModulusLength ||
      exponent_length == 0 || exponent_length > kDapMaxExponentLength) {
    return false;
  }
  for (size_t index = exponent_length; index < kDapMaxExponentLength; ++index)
    if (data[kSdDapExponentOffset + index] != 0) return false;
  record.has_dap_key = true;
  record.dap.kvn = data[kSdDapKvnOffset];
  record.dap.modulus_length = data[kSdDapModulusLengthOffset];
  record.dap.exponent_length = exponent_length;
  std::memcpy(record.dap.modulus, data + kSdDapModulusOffset,
              kDapModulusLength);
  std::memcpy(record.dap.exponent, data + kSdDapExponentOffset, exponent_length);
  return true;
}

// GET STATUS (format 1) entry of a Security Domain: 4F AID, 9F70 lifecycle,
// C5 privileges. GlobalPlatformPro reads Mandated DAP from here.
inline bool append_sd_registry_entry(uint8_t *output, size_t capacity,
                                     size_t &output_length,
                                     const SecurityDomainRecord &record) noexcept {
  output_length = 0;
  const size_t value_length = 2 + record.aid_length + 4 + 5;
  if (output == nullptr || record.aid_length < 5 || record.aid_length > 16 ||
      value_length + 2 > capacity) {
    return false;
  }
  size_t cursor = 0;
  output[cursor++] = 0xe3;
  output[cursor++] = static_cast<uint8_t>(value_length);
  output[cursor++] = 0x4f;
  output[cursor++] = record.aid_length;
  std::memcpy(output + cursor, record.aid, record.aid_length);
  cursor += record.aid_length;
  output[cursor++] = 0x9f;
  output[cursor++] = 0x70;
  output[cursor++] = 0x01;
  output[cursor++] = record.lifecycle;
  output[cursor++] = 0xc5;
  output[cursor++] = 0x03;
  std::memcpy(output + cursor, record.privileges.data(), 3);
  cursor += 3;
  output_length = cursor;
  return true;
}

// ---- INSTALL [for install and make selectable] of an SSD -----------------

constexpr uint8_t kSsdPackageAid[] = {0xa0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50};
constexpr uint8_t kSsdAppletAid[] = {0xa0, 0x00, 0x00, 0x01,
                                     0x51, 0x53, 0x50, 0x41};

struct SsdInstall {
  uint8_t aid_length;
  uint8_t aid[16];
  Privileges privileges;
};

enum class SsdInstallKind : uint8_t { NotSsd, SecurityDomain, Malformed };

// NotSsd means the command is for another package and the CAP path handles
// it. For the GlobalPlatform SD package every other defect is Malformed.
// Install parameters are skipped: the SCP parameters of GlobalPlatformPro are
// accepted and ignored, as the card has SCP03 only.
inline SsdInstallKind parse_ssd_install(const uint8_t *data, size_t length,
                                        SsdInstall &install) noexcept {
  install = {};
  if (data == nullptr || length < 1 + sizeof(kSsdPackageAid) ||
      data[0] != sizeof(kSsdPackageAid) ||
      std::memcmp(data + 1, kSsdPackageAid, sizeof(kSsdPackageAid)) != 0) {
    return SsdInstallKind::NotSsd;
  }
  size_t offset = 1 + sizeof(kSsdPackageAid);
  const auto read_lv = [&](const uint8_t *&value, size_t &value_length) {
    if (offset >= length) return false;
    value_length = data[offset++];
    if (value_length > length - offset) return false;
    value = data + offset;
    offset += value_length;
    return true;
  };
  const uint8_t *value = nullptr;
  size_t value_length = 0;
  if (!read_lv(value, value_length) || value_length != sizeof(kSsdAppletAid) ||
      std::memcmp(value, kSsdAppletAid, sizeof(kSsdAppletAid)) != 0 ||
      !read_lv(value, value_length) || value_length < 5 || value_length > 16) {
    return SsdInstallKind::Malformed;
  }
  install.aid_length = static_cast<uint8_t>(value_length);
  std::memcpy(install.aid, value, value_length);
  if (!read_lv(value, value_length) || (value_length != 1 && value_length != 3) ||
      (value[0] & kPrivSecurityDomain) == 0) {
    return SsdInstallKind::Malformed;
  }
  std::memcpy(install.privileges.data(), value, value_length);
  if (!read_lv(value, value_length)) return SsdInstallKind::Malformed;
  // Optional empty install token.
  if (offset < length &&
      (!read_lv(value, value_length) || value_length != 0)) {
    return SsdInstallKind::Malformed;
  }
  return offset == length ? SsdInstallKind::SecurityDomain
                          : SsdInstallKind::Malformed;
}

} // namespace gp

#endif // PICO_JCVM_GP_DAP_HPP
