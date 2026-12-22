// libFuzzer target for the GP DAP/SSD parsers in src/gp_dap.hpp (review M-5,
// INV-22, SEC_INV_009). Adapted from the v0.4.1 review harness
// (docs/reviews/security_v0.4.1_20261220_evidence/dap/fuzz_dap.cpp).
// Byte 0 selects the target. Selectors 0-4 parse the raw input; 5-9 overlay
// it on a valid encoding of the same target to reach the deep paths. Every
// input goes into an exact-size heap copy, so ASan reports any over-read.
#include "gp_dap.hpp"
#include "gp_dap_vectors.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#define CHECK(c)                                                              \
  do {                                                                        \
    if (!(c)) {                                                               \
      std::fprintf(stderr, "TEST:FAIL gp_parser_fuzz %s line %d\n", #c,       \
                   __LINE__);                                                 \
      std::abort();                                                           \
    }                                                                         \
  } while (0)

namespace {

using Bytes = std::vector<uint8_t>;

void append_tlv(Bytes &out, uint8_t tag, const Bytes &value) {
  out.push_back(tag);
  const size_t n = value.size();
  if (n >= 256) {
    out.insert(out.end(), {0x82, uint8_t(n >> 8), uint8_t(n)});
  } else if (n >= 128) {
    out.insert(out.end(), {0x81, uint8_t(n)});
  } else {
    out.push_back(uint8_t(n));
  }
  out.insert(out.end(), value.begin(), value.end());
}

Bytes dap_block(uint8_t fill, size_t aid_length) {
  Bytes inner;
  append_tlv(inner, 0x4f, Bytes(aid_length, fill));
  append_tlv(inner, 0xc3, Bytes(::sig_good, ::sig_good + 128));
  Bytes block;
  append_tlv(block, 0xe2, inner);
  return block;
}

Bytes valid_rsa_key() {
  Bytes key{0x73};
  append_tlv(key, 0xa1, Bytes(::mod_good, ::mod_good + 128));
  append_tlv(key, 0xa0, Bytes{0x01, 0x00, 0x01});
  key.push_back(0x00);
  return key;
}

Bytes valid_record() {
  gp::SecurityDomainRecord record{};
  record.aid_length = 8;
  std::memcpy(record.aid, "\xa0\x00\x00\x01\x51\x53\x44\x01", 8);
  record.privileges = {0xc1, 0, 0};
  record.lifecycle = gp::kSdPersonalized;
  record.has_dap_key = true;
  const Bytes key = valid_rsa_key();
  CHECK(gp::parse_rsa_put_key(key.data(), key.size(), record.dap));
  Bytes raw(gp::kSdRecordLength);
  gp::sd_record_encode(record, raw.data());
  return raw;
}

Bytes seed_for(unsigned target) {
  Bytes seed;
  switch (target) {
  case 0:
    for (uint8_t fill : {5, 6, 7, 8}) {
      const Bytes block = dap_block(fill, fill == 7 ? 16 : 6);
      seed.insert(seed.end(), block.begin(), block.end());
    }
    append_tlv(seed, 0xc4, Bytes(300, 0x11));
    return seed;
  case 1:
    return valid_rsa_key();
  case 2:
    return valid_record();
  case 3:
    seed.push_back(sizeof(gp::kSsdPackageAid));
    seed.insert(seed.end(), gp::kSsdPackageAid, gp::kSsdPackageAid + sizeof(gp::kSsdPackageAid));
    seed.push_back(sizeof(gp::kSsdAppletAid));
    seed.insert(seed.end(), gp::kSsdAppletAid, gp::kSsdAppletAid + sizeof(gp::kSsdAppletAid));
    seed.push_back(6);
    seed.insert(seed.end(), 6, 0x05);
    seed.insert(seed.end(), {0x03, 0xc1, 0x00, 0x00, 0x00, 0x00});
    return seed;
  default:
    return {0x82, 0x01, 0x00};
  }
}

void t_load(const uint8_t *p, size_t n) {
  gp::LoadFile f;
  if (!gp::parse_load_file(p, n, f)) return;
  CHECK(f.code != nullptr && f.code + f.code_length == p + n); // C4 is last
  CHECK(f.block_count <= gp::kMaxDapBlocks && f.code_length <= 0xffff);
  volatile uint8_t sink = 0;
  for (size_t i = 0; i < f.block_count; ++i) {
    CHECK(f.blocks[i].aid_length >= 5 && f.blocks[i].aid_length <= 16);
    CHECK(f.blocks[i].signature >= p &&
          f.blocks[i].signature + f.blocks[i].signature_length <= f.code);
    for (size_t j = 0; j < i; ++j)
      CHECK(!(f.blocks[i].aid_length == f.blocks[j].aid_length &&
              std::memcmp(f.blocks[i].aid, f.blocks[j].aid, f.blocks[i].aid_length) == 0));
    for (size_t k = 0; k < f.blocks[i].signature_length; ++k) sink ^= f.blocks[i].signature[k];
  }
  for (size_t i = 0; i < f.code_length; ++i) sink ^= f.code[i];
  (void)sink;
  const uint8_t hash[32] = {};
  (void)gp::lfdbh_matches(hash, 20, f.code, f.code_length);
  (void)gp::lfdbh_matches(hash, 32, f.code, f.code_length);
}

void t_putkey(const uint8_t *p, size_t n) {
  gp::RsaPublicKey k;
  if (!gp::parse_rsa_put_key(p, n, k)) return;
  CHECK(k.modulus_length == 128 && k.exponent_length >= 1 && k.exponent_length <= 4);
  CHECK((k.modulus[0] & 0x80) && (k.modulus[127] & 1));
  CHECK(k.exponent[0] != 0 && (k.exponent[k.exponent_length - 1] & 1));
  CHECK(!(k.exponent_length == 1 && k.exponent[0] < 3));
  uint8_t sig[128];
  for (size_t i = 0; i < sizeof(sig); ++i) sig[i] = p[i % n];
  // An input-derived signature must not verify (or crash) under any key.
  CHECK(!gp::dap_verify(k, ::lfdbh, 32, sig, sizeof(sig)));
  gp::SecurityDomainRecord r{};
  r.aid_length = 6;
  std::memset(r.aid, 5, 6);
  r.privileges = {0xc1, 0, 0};
  r.lifecycle = gp::kSdPersonalized;
  r.has_dap_key = true;
  r.dap = k;
  uint8_t raw[gp::kSdRecordLength];
  gp::sd_record_encode(r, raw);
  gp::SecurityDomainRecord back;
  CHECK(gp::sd_record_decode(raw, sizeof(raw), back));
  CHECK(std::memcmp(back.dap.modulus, k.modulus, 128) == 0 &&
        back.dap.exponent_length == k.exponent_length &&
        std::memcmp(back.dap.exponent, k.exponent, k.exponent_length) == 0 &&
        back.dap.kvn == k.kvn);
}

void t_record(const uint8_t *p, size_t n) {
  gp::SecurityDomainRecord r;
  if (!gp::sd_record_decode(p, n, r)) return;
  uint8_t raw[gp::kSdRecordLength];
  gp::sd_record_encode(r, raw);
  // Decode accepts canonical encodings only, so re-encoding is identical.
  CHECK(n == gp::kSdRecordLength && std::memcmp(raw, p, n) == 0);
  uint8_t out[48];
  size_t length = 0;
  CHECK(gp::append_sd_registry_entry(out, sizeof(out), length, r));
  CHECK(length == 2u + 2 + r.aid_length + 4 + 5 && out[1] == length - 2);
}

void t_ssd(const uint8_t *p, size_t n) {
  gp::SsdInstall s;
  if (gp::parse_ssd_install(p, n, s) != gp::SsdInstallKind::SecurityDomain) return;
  CHECK(s.aid_length >= 5 && s.aid_length <= 16);
  CHECK(s.privileges[0] & gp::kPrivSecurityDomain);
}

void t_ber(const uint8_t *p, size_t n) {
  size_t offset = 0;
  size_t value = 0;
  if (gp::read_ber_length(p, n, offset, value)) CHECK(offset <= n && value <= 0xffff);
}

} // namespace

// Each overlay seed must be valid, or selectors 5-9 only explore rejections.
extern "C" int LLVMFuzzerInitialize(int *, char ***) {
  gp::LoadFile file;
  gp::RsaPublicKey key;
  gp::SecurityDomainRecord record;
  gp::SsdInstall install;
  const Bytes load = seed_for(0), put_key = seed_for(1), raw = seed_for(2),
              ssd = seed_for(3), ber = seed_for(4);
  size_t offset = 0, value = 0;
  CHECK(gp::parse_load_file(load.data(), load.size(), file) && file.block_count == 4);
  CHECK(gp::parse_rsa_put_key(put_key.data(), put_key.size(), key));
  CHECK(gp::sd_record_decode(raw.data(), raw.size(), record) && record.has_dap_key);
  CHECK(gp::parse_ssd_install(ssd.data(), ssd.size(), install) ==
        gp::SsdInstallKind::SecurityDomain);
  CHECK(gp::read_ber_length(ber.data(), ber.size(), offset, value) && value == 256);
  std::printf("TEST:PASS gp_parser_fuzz_seeds_valid\n");
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;
  const unsigned selector = data[0] % 10;
  ++data;
  --size;
  Bytes input(data, data + size);
  if (selector >= 5) {
    // First byte: kept length (0 = whole seed); then XOR from byte 1 onward.
    Bytes seed = seed_for(selector - 5);
    if (size > 0 && data[0] != 0) seed.resize(data[0] % (seed.size() + 1));
    for (size_t i = 1; i < size && i - 1 < seed.size(); ++i) seed[i - 1] ^= data[i];
    input = seed;
  }
  const size_t n = input.size();
  uint8_t *p = n ? new uint8_t[n] : nullptr;
  if (n) std::memcpy(p, input.data(), n);
  switch (selector % 5) {
  case 0: t_load(p, n); break;
  case 1: t_putkey(p, n); break;
  case 2: t_record(p, n); break;
  case 3: t_ssd(p, n); break;
  default: t_ber(p, n); break;
  }
  delete[] p;
  return 0;
}
