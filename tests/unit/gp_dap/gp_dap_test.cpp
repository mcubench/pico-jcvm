#include "gp_dap.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "gp_dap_vectors.hpp"
#include "mbedtls/rsa.h"

static bool force_verify_error;
extern "C" decltype(mbedtls_rsa_pkcs1_verify) __real_mbedtls_rsa_pkcs1_verify;
extern "C" int __wrap_mbedtls_rsa_pkcs1_verify(
    mbedtls_rsa_context *ctx, mbedtls_md_type_t md, unsigned int len,
    const unsigned char *hash, const unsigned char *sig) {
  if (force_verify_error) return MBEDTLS_ERR_RSA_VERIFY_FAILED;
  return __real_mbedtls_rsa_pkcs1_verify(ctx, md, len, hash, sig);
}

namespace {
int checks = 0;
int failures = 0;

void expect(bool condition, const char *name) {
  ++checks;
  if (!condition) {
    ++failures;
    std::printf("TEST:FAIL %s\n", name);
  }
}

using Bytes = std::vector<uint8_t>;

Bytes tlv(uint8_t tag, const Bytes &value) {
  Bytes out{tag};
  if (value.size() < 128) {
    out.push_back(static_cast<uint8_t>(value.size()));
  } else if (value.size() < 256) {
    out.push_back(0x81);
    out.push_back(static_cast<uint8_t>(value.size()));
  } else {
    out.push_back(0x82);
    out.push_back(static_cast<uint8_t>(value.size() >> 8));
    out.push_back(static_cast<uint8_t>(value.size()));
  }
  out.insert(out.end(), value.begin(), value.end());
  return out;
}
Bytes cat(std::initializer_list<Bytes> parts) {
  Bytes out;
  for (const Bytes &part : parts) out.insert(out.end(), part.begin(), part.end());
  return out;
}
const Bytes kSd1 = {0x05, 0x05, 0x05, 0x05, 0x05, 0x05};
const Bytes kSd2 = {0x06, 0x06, 0x06, 0x06, 0x06, 0x06};
Bytes e2(const Bytes &aid, const Bytes &sig) {
  return tlv(0xe2, cat({tlv(0x4f, aid), tlv(0xc3, sig)}));
}


void load_file_parser() {
  const Bytes code = {1, 2, 3, 4, 5};
  const Bytes sig(128, 0xaa);
  gp::LoadFile file;
  expect(gp::parse_load_file(tlv(0xc4, code).data(), tlv(0xc4, code).size(), file) &&
             file.block_count == 0 && file.code_length == 5,
         "load file without DAP block");
  Bytes one = cat({e2(kSd1, sig), tlv(0xc4, code)});
  expect(gp::parse_load_file(one.data(), one.size(), file) &&
             file.block_count == 1 && file.blocks[0].aid_length == 6 &&
             file.blocks[0].signature_length == 128 && file.code_length == 5,
         "one DAP block");
  Bytes two = cat({e2(kSd1, sig), e2(kSd2, sig), tlv(0xc4, code)});
  expect(gp::parse_load_file(two.data(), two.size(), file) &&
             file.block_count == 2,
         "two DAP blocks");
  Bytes dup = cat({e2(kSd1, sig), e2(kSd1, sig), tlv(0xc4, code)});
  expect(!gp::parse_load_file(dup.data(), dup.size(), file), "duplicate SD");
  Bytes no_c4 = e2(kSd1, sig);
  expect(!gp::parse_load_file(no_c4.data(), no_c4.size(), file), "missing C4");
  Bytes trailing = cat({tlv(0xc4, code), Bytes{0x00}});
  expect(!gp::parse_load_file(trailing.data(), trailing.size(), file),
         "trailing byte after C4");
  Bytes after = cat({tlv(0xc4, code), e2(kSd1, sig)});
  expect(!gp::parse_load_file(after.data(), after.size(), file),
         "E2 after C4");
  Bytes missing_sig = tlv(0xe2, tlv(0x4f, kSd1));
  missing_sig = cat({missing_sig, tlv(0xc4, code)});
  expect(!gp::parse_load_file(missing_sig.data(), missing_sig.size(), file),
         "E2 without C3");
  Bytes extra = tlv(0xe2, cat({tlv(0x4f, kSd1), tlv(0xc3, sig), tlv(0x99, {1})}));
  extra = cat({extra, tlv(0xc4, code)});
  expect(!gp::parse_load_file(extra.data(), extra.size(), file),
         "E2 with extra element");
  Bytes swapped = tlv(0xe2, cat({tlv(0xc3, sig), tlv(0x4f, kSd1)}));
  swapped = cat({swapped, tlv(0xc4, code)});
  expect(!gp::parse_load_file(swapped.data(), swapped.size(), file),
         "E2 with swapped elements");
  Bytes short_aid = cat({e2(Bytes{1, 2, 3, 4}, sig), tlv(0xc4, code)});
  expect(!gp::parse_load_file(short_aid.data(), short_aid.size(), file),
         "SD AID below 5 bytes");
  Bytes five = cat({e2(Bytes{1, 1, 1, 1, 1, 1}, sig), e2(Bytes{2, 2, 2, 2, 2, 2}, sig),
                    e2(Bytes{3, 3, 3, 3, 3, 3}, sig), e2(Bytes{4, 4, 4, 4, 4, 4}, sig),
                    e2(Bytes{5, 5, 5, 5, 5, 5}, sig), tlv(0xc4, code)});
  expect(!gp::parse_load_file(five.data(), five.size(), file),
         "more E2 blocks than SDs");
  Bytes whole = cat({e2(kSd1, sig), tlv(0xc4, code)});
  for (size_t cut = 0; cut < whole.size(); ++cut) {
    expect(!gp::parse_load_file(whole.data(), cut, file), "truncated load file");
  }
  // CapLoadSession has always accepted a non-minimal C4 length; keep parity.
  Bytes lax_len = {0xc4, 0x82, 0x00, 0x05, 1, 2, 3, 4, 5};
  expect(gp::parse_load_file(lax_len.data(), lax_len.size(), file) &&
             file.code_length == 5,
         "non-minimal BER length stays accepted");
  Bytes bad_form = {0xc4, 0x83, 0x00, 0x00, 0x05, 1, 2, 3, 4, 5};
  expect(!gp::parse_load_file(bad_form.data(), bad_form.size(), file),
         "3-byte BER length");
  Bytes indefinite = {0xc4, 0x80, 1, 2, 3, 4, 5};
  expect(!gp::parse_load_file(indefinite.data(), indefinite.size(), file),
         "indefinite BER length");
  Bytes overrun = {0xc4, 0x05, 1, 2, 3};
  expect(!gp::parse_load_file(overrun.data(), overrun.size(), file),
         "C4 length beyond data");
  expect(!gp::parse_load_file(nullptr, 0, file), "empty load file");
}

void lfdbh_check() {
  const Bytes code = {'a', 'b', 'c'};
  // SHA-1 and SHA-256 of "abc".
  const uint8_t sha1[20] = {0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
                            0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d};
  const uint8_t sha256[32] = {
      0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
      0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
      0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
  expect(gp::lfdbh_matches(sha1, 20, code.data(), 3), "SHA-1 LFDBH match");
  expect(gp::lfdbh_matches(sha256, 32, code.data(), 3), "SHA-256 LFDBH match");
  uint8_t bad1[20], bad256[32];
  std::memcpy(bad1, sha1, 20);
  std::memcpy(bad256, sha256, 32);
  bad1[19] ^= 1;
  bad256[0] ^= 0x80;
  expect(!gp::lfdbh_matches(bad1, 20, code.data(), 3), "SHA-1 LFDBH mismatch");
  expect(!gp::lfdbh_matches(bad256, 32, code.data(), 3), "SHA-256 LFDBH mismatch");
  expect(!gp::lfdbh_matches(sha1, 19, code.data(), 3), "LFDBH length 19");
  expect(!gp::lfdbh_matches(sha1, 0, code.data(), 3), "LFDBH length 0 is not a hash");
  expect(gp::lfdbh_length_valid(0) && gp::lfdbh_length_valid(20) &&
             gp::lfdbh_length_valid(32) && !gp::lfdbh_length_valid(16) &&
             !gp::lfdbh_length_valid(64),
         "LFDBH length 0/20/32 only");
}

gp::RsaPublicKey good_key() {
  gp::RsaPublicKey key{};
  key.kvn = 0x73;
  key.modulus_length = 128;
  std::memcpy(key.modulus, mod_good, 128);
  key.exponent_length = 3;
  key.exponent[0] = 0x01;
  key.exponent[1] = 0x00;
  key.exponent[2] = 0x01;
  return key;
}

void dap_verify() {
  const gp::RsaPublicKey key = good_key();
  expect(gp::dap_verify(key, lfdbh, sizeof(lfdbh), sig_good, sizeof(sig_good)),
         "RSA-1024 PKCS#1 v1.5 SHA-1 reference signature verifies");
  force_verify_error = true;
  expect(!gp::dap_verify(key, lfdbh, sizeof(lfdbh), sig_good, sizeof(sig_good)),
         "GP-05: Mbed TLS verification failure rejects a valid signature");
  force_verify_error = false;
  auto invalid = key;
  invalid.exponent[2] = 0;
  expect(!gp::dap_verify(invalid, lfdbh, sizeof(lfdbh), sig_good, sizeof(sig_good)),
         "even public exponent rejected");
  uint8_t flipped[128];
  for (size_t bit = 0; bit < 128 * 8; bit += 13) {
    std::memcpy(flipped, sig_good, 128);
    flipped[bit / 8] ^= static_cast<uint8_t>(1u << (bit % 8));
    expect(!gp::dap_verify(key, lfdbh, sizeof(lfdbh), flipped, 128),
           "flipped signature bit rejected");
  }
  expect(!gp::dap_verify(key, lfdbh, sizeof(lfdbh), sig_other, sizeof(sig_other)),
         "signature of another key rejected");
  gp::RsaPublicKey other = good_key();
  std::memcpy(other.modulus, mod_other, 128);
  expect(!gp::dap_verify(other, lfdbh, sizeof(lfdbh), sig_good, sizeof(sig_good)),
         "wrong key rejected");
  expect(gp::dap_verify(other, lfdbh, sizeof(lfdbh), sig_other, sizeof(sig_other)),
         "other key verifies its own signature");
  uint8_t wrong_hash[32];
  std::memcpy(wrong_hash, lfdbh, 32);
  wrong_hash[31] ^= 1;
  expect(!gp::dap_verify(key, wrong_hash, 32, sig_good, 128), "wrong LFDBH rejected");
  expect(!gp::dap_verify(key, lfdbh, 20, sig_good, 128), "truncated LFDBH rejected");
  expect(!gp::dap_verify(key, lfdbh, 32, sig_good, 127), "short signature rejected");
  expect(!gp::dap_verify(key, lfdbh, 32, sig_good, 129), "long signature rejected");
  expect(!gp::dap_verify(key, nullptr, 0, sig_good, 128), "no LFDBH rejected");
  // A signature value that is not below the modulus must fail, not wrap.
  uint8_t above[128];
  std::memset(above, 0xff, sizeof(above));
  expect(!gp::dap_verify(key, lfdbh, 32, above, 128), "signature above modulus");
  uint8_t zero[128]{};
  expect(!gp::dap_verify(key, lfdbh, 32, zero, 128), "zero signature");
  gp::RsaPublicKey no_key{};
  expect(!gp::dap_verify(no_key, lfdbh, 32, sig_good, 128), "empty key rejected");
}

Bytes put_key_data(const Bytes &modulus, const Bytes &exponent, uint8_t kvn = 0x73,
                   uint8_t kcv_length = 0x00) {
  return cat({Bytes{kvn}, tlv(0xa1, modulus), tlv(0xa0, exponent), Bytes{kcv_length}});
}

void rsa_put_key_parser() {
  const Bytes modulus(mod_good, mod_good + 128);
  gp::RsaPublicKey key;
  Bytes ok = put_key_data(modulus, {1, 0, 1});
  expect(gp::parse_rsa_put_key(ok.data(), ok.size(), key) && key.kvn == 0x73 &&
             key.modulus_length == 128 && key.exponent_length == 3 &&
             std::memcmp(key.modulus, mod_good, 128) == 0,
         "RSA-1024 PUT KEY parsed");
  Bytes short_mod(modulus.begin(), modulus.begin() + 127);
  Bytes bad = put_key_data(short_mod, {1, 0, 1});
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key), "127-byte modulus");
  Bytes long_mod(256, 0xc1);
  bad = put_key_data(long_mod, {1, 0, 1});
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key),
         "256-byte modulus not supported (short APDUs)");
  Bytes low_top = modulus;
  low_top[0] = 0x7f;
  bad = put_key_data(low_top, {1, 0, 1});
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key), "modulus top bit clear");
  Bytes even_mod = modulus;
  even_mod[127] &= 0xfe;
  bad = put_key_data(even_mod, {1, 0, 1});
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key), "even modulus");
  bad = put_key_data(modulus, {1, 0, 0});
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key), "even exponent");
  bad = put_key_data(modulus, {1});
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key), "exponent 1");
  bad = put_key_data(modulus, {});
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key), "empty exponent");
  bad = put_key_data(modulus, {1, 0, 0, 0, 1});
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key), "5-byte exponent");
  bad = put_key_data(modulus, {3});
  expect(gp::parse_rsa_put_key(bad.data(), bad.size(), key) && key.exponent_length == 1,
         "exponent 3");
  bad = put_key_data(modulus, {1, 0, 1}, 0x00);
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key), "KVN 0");
  bad = put_key_data(modulus, {1, 0, 1}, 0x80);
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key), "KVN 0x80");
  bad = put_key_data(modulus, {1, 0, 1}, 0x73, 0x03);
  expect(!gp::parse_rsa_put_key(bad.data(), bad.size(), key), "KCV not empty");
  Bytes trailing = ok;
  trailing.push_back(0);
  expect(!gp::parse_rsa_put_key(trailing.data(), trailing.size(), key), "trailing byte");
  Bytes swapped = cat({Bytes{0x73}, tlv(0xa0, {1, 0, 1}), tlv(0xa1, modulus), Bytes{0}});
  expect(!gp::parse_rsa_put_key(swapped.data(), swapped.size(), key), "A0 before A1");
  for (size_t cut = 0; cut < ok.size(); ++cut)
    expect(!gp::parse_rsa_put_key(ok.data(), cut, key), "truncated RSA PUT KEY");
  expect(!gp::parse_rsa_put_key(nullptr, 0, key), "empty RSA PUT KEY");
}

gp::SecurityDomainRecord sample_record() {
  gp::SecurityDomainRecord record{};
  record.aid_length = 6;
  std::memcpy(record.aid, kSd1.data(), 6);
  record.privileges[0] = 0xc1;
  record.lifecycle = gp::kSdSelectable;
  record.keyset[0] = 0x00;
  for (size_t i = 1; i < gp::kSdKeysetLength; ++i)
    record.keyset[i] = static_cast<uint8_t>(0x40 + ((i - 1) % 16));
  return record;
}

void sd_record() {
  gp::SecurityDomainRecord record = sample_record();
  uint8_t raw[gp::kSdRecordLength];
  gp::sd_record_encode(record, raw);
  gp::SecurityDomainRecord back;
  expect(gp::sd_record_decode(raw, sizeof(raw), back) && back.aid_length == 6 &&
             back.privileges[0] == 0xc1 && back.lifecycle == 0x07 &&
             !back.has_dap_key && back.auth_failures == 0 &&
             std::memcmp(back.keyset, record.keyset, gp::kSdKeysetLength) == 0,
         "SD record round trip without DAP key");
  record.has_dap_key = true;
  record.dap = good_key();
  record.lifecycle = gp::kSdPersonalized;
  record.auth_failures = 3;
  gp::sd_record_encode(record, raw);
  expect(gp::sd_record_decode(raw, sizeof(raw), back) && back.has_dap_key &&
             back.dap.kvn == 0x73 && back.dap.modulus_length == 128 &&
             back.dap.exponent_length == 3 && back.lifecycle == 0x0f &&
             back.auth_failures == 3 &&
             std::memcmp(back.dap.modulus, mod_good, 128) == 0,
         "SD record round trip with DAP key");
  expect(!gp::sd_record_decode(raw, sizeof(raw) - 1, back), "record too short");
  uint8_t bad[gp::kSdRecordLength];
  std::memcpy(bad, raw, sizeof(bad));
  bad[0] = 2;
  expect(!gp::sd_record_decode(bad, sizeof(bad), back), "unknown record version");
  std::memcpy(bad, raw, sizeof(bad));
  bad[1] = 4;
  expect(!gp::sd_record_decode(bad, sizeof(bad), back), "AID length 4");
  std::memcpy(bad, raw, sizeof(bad));
  bad[1] = 17;
  expect(!gp::sd_record_decode(bad, sizeof(bad), back), "AID length 17");
  std::memcpy(bad, raw, sizeof(bad));
  bad[gp::kSdLifecycleOffset] = 0x01;
  expect(!gp::sd_record_decode(bad, sizeof(bad), back), "invalid lifecycle");
  std::memcpy(bad, raw, sizeof(bad));
  bad[gp::kSdDapFlagOffset] = 2;
  expect(!gp::sd_record_decode(bad, sizeof(bad), back), "invalid DAP flag");
  std::memcpy(bad, raw, sizeof(bad));
  bad[gp::kSdDapModulusLengthOffset] = 64;
  expect(!gp::sd_record_decode(bad, sizeof(bad), back), "invalid DAP modulus length");
  std::memcpy(bad, raw, sizeof(bad));
  bad[gp::kSdDapExponentLengthOffset] = 0;
  expect(!gp::sd_record_decode(bad, sizeof(bad), back), "invalid DAP exponent length");
  record.has_dap_key = false;
  gp::sd_record_encode(record, raw);
  std::memcpy(bad, raw, sizeof(bad));
  bad[gp::kSdDapModulusOffset] = 1;
  expect(!gp::sd_record_decode(bad, sizeof(bad), back), "stale bytes without DAP key");
}

Bytes ssd_install(const Bytes &pkg, const Bytes &app, const Bytes &inst, const Bytes &privs,
                  const Bytes &params, bool token = true) {
  Bytes out;
  for (const Bytes *field : {&pkg, &app, &inst, &privs}) {
    out.push_back(static_cast<uint8_t>(field->size()));
    out.insert(out.end(), field->begin(), field->end());
  }
  out.push_back(static_cast<uint8_t>(params.size()));
  out.insert(out.end(), params.begin(), params.end());
  if (token) out.push_back(0);
  return out;
}
const Bytes kSsdPkg = {0xa0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50};
const Bytes kSsdApp = {0xa0, 0x00, 0x00, 0x01, 0x51, 0x53, 0x50, 0x41};

void ssd_install_parser() {
  gp::SsdInstall install;
  Bytes data = ssd_install(kSsdPkg, kSsdApp, kSd1, {0xc1, 0x00, 0x00},
                           {0xc9, 0x00});
  expect(gp::parse_ssd_install(data.data(), data.size(), install) == gp::SsdInstallKind::SecurityDomain &&
             install.aid_length == 6 && install.privileges[0] == 0xc1,
         "SSD INSTALL with 3 privilege bytes");
  data = ssd_install(kSsdPkg, kSsdApp, kSd1, {0xc1}, {0xc9, 0x00, 0x81, 0x02, 0x03, 0x70});
  expect(gp::parse_ssd_install(data.data(), data.size(), install) == gp::SsdInstallKind::SecurityDomain &&
             install.privileges[1] == 0 && install.privileges[2] == 0,
         "SSD INSTALL with 1 privilege byte and SCP parameters");
  data = ssd_install(kSsdPkg, kSsdApp, kSd1, {0x00}, {0xc9, 0x00});
  expect(gp::parse_ssd_install(data.data(), data.size(), install) == gp::SsdInstallKind::Malformed,
         "SSD package without the SecurityDomain privilege");
  data = ssd_install({0xa0, 0, 0, 0, 3, 0x53, 0x50}, kSsdApp, kSd1, {0xc1}, {0xc9, 0});
  expect(gp::parse_ssd_install(data.data(), data.size(), install) == gp::SsdInstallKind::NotSsd,
         "other package is not an SSD install");
  data = ssd_install(kSsdPkg, kSsdApp, {1, 2, 3, 4}, {0xc1}, {0xc9, 0});
  expect(gp::parse_ssd_install(data.data(), data.size(), install) == gp::SsdInstallKind::Malformed,
         "SSD AID of 4 bytes");
  data = ssd_install(kSsdPkg, kSsdApp, kSd1, {0xc1, 0x00}, {0xc9, 0});
  expect(gp::parse_ssd_install(data.data(), data.size(), install) == gp::SsdInstallKind::Malformed,
         "2-byte privileges");
  data = ssd_install(kSsdPkg, kSsdApp, kSd1, {0xc1}, {0xc9, 0});
  data.push_back(0);
  expect(gp::parse_ssd_install(data.data(), data.size(), install) == gp::SsdInstallKind::Malformed,
         "trailing byte after token");
  data = ssd_install(kSsdPkg, kSsdApp, kSd1, {0xc1}, {0xc9, 0});
  expect(gp::parse_ssd_install(data.data(), data.size() - 3, install) == gp::SsdInstallKind::Malformed,
         "truncated SSD INSTALL");
}

void sd_status_entry() {
  gp::SecurityDomainRecord record = sample_record();
  uint8_t out[64];
  size_t length = 0;
  const uint8_t expected[] = {0xe3, 0x11, 0x4f, 0x06, 5, 5, 5, 5, 5, 5, 0x9f, 0x70,
                              0x01, 0x07, 0xc5, 0x03, 0xc1, 0x00, 0x00};
  expect(gp::append_sd_registry_entry(out, sizeof(out), length, record) &&
             length == sizeof(expected) && std::memcmp(out, expected, length) == 0,
         "SD GET STATUS entry");
  expect(!gp::append_sd_registry_entry(out, 10, length, record) && length == 0,
         "SD GET STATUS entry needs room");
}

void privilege_helpers() {
  expect(gp::sd_has_dap({0xc0, 0, 0}) && gp::sd_has_dap({0xc1, 0, 0}) &&
             !gp::sd_has_dap({0x80, 0, 0}),
         "DAP privilege");
  expect(gp::sd_is_mandated_dap({0xc1, 0, 0}) && !gp::sd_is_mandated_dap({0xc0, 0, 0}),
         "Mandated DAP privilege");
}
}  // namespace

int main() {
  load_file_parser();
  lfdbh_check();
  dap_verify();
  rsa_put_key_parser();
  sd_record();
  ssd_install_parser();
  privilege_helpers();
  sd_status_entry();
  if (failures != 0) {
    std::printf("TEST:SUMMARY failed=%d checks=%d\n", failures, checks);
    return EXIT_FAILURE;
  }
  std::printf("TEST:PASS gp_dap checks=%d\n", checks);
  return EXIT_SUCCESS;
}
