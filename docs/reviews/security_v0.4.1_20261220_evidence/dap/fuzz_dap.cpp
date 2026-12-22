// libFuzzer harness for src/gp_dap.hpp pure parsers. Selector byte picks target.
#include "gp_dap.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "gp_dap_vectors.hpp"

#define CHECK(c) do { if (!(c)) { std::fprintf(stderr, "INVARIANT FAILED: %s line %d\n", #c, __LINE__); std::abort(); } } while (0)

static void t_load(const uint8_t *d, size_t n) {
  // copy to exact-size heap buffer so ASan catches any over-read
  std::vector<uint8_t> buf(d, d + n);
  uint8_t *p = n ? new uint8_t[n] : nullptr;
  if (n) std::memcpy(p, d, n);
  gp::LoadFile f;
  bool ok = gp::parse_load_file(p, n, f);
  if (ok) {
    CHECK(f.code != nullptr || f.code_length == 0);
    CHECK(f.code >= p && f.code + f.code_length == p + n); // C4 is last, nothing after
    CHECK(f.block_count <= gp::kMaxDapBlocks);
    for (size_t i = 0; i < f.block_count; ++i) {
      CHECK(f.blocks[i].aid_length >= 5 && f.blocks[i].aid_length <= 16);
      CHECK(f.blocks[i].signature >= p && f.blocks[i].signature + f.blocks[i].signature_length <= f.code);
      for (size_t j = 0; j < i; ++j)
        CHECK(!(f.blocks[i].aid_length == f.blocks[j].aid_length &&
                std::memcmp(f.blocks[i].aid, f.blocks[j].aid, f.blocks[i].aid_length) == 0));
    }
    CHECK(f.code_length <= 0xffff);
    // touch all bytes
    volatile uint8_t s = 0; for (size_t i = 0; i < f.code_length; ++i) s ^= f.code[i];
    for (size_t i = 0; i < f.block_count; ++i) for (size_t k = 0; k < f.blocks[i].signature_length; ++k) s ^= f.blocks[i].signature[k];
    // LFDBH compare path
    uint8_t h[32]; std::memset(h, 0, 32);
    (void)gp::lfdbh_matches(h, 20, f.code, f.code_length);
  } else {
    /* note: E2-loop failures leave partial blocks in f (informational, harmless) */
  }
  delete[] p;
}

static void t_putkey(const uint8_t *d, size_t n) {
  uint8_t *p = n ? new uint8_t[n] : nullptr;
  if (n) std::memcpy(p, d, n);
  gp::RsaPublicKey k;
  if (gp::parse_rsa_put_key(p, n, k)) {
    CHECK(k.modulus_length == 128 && k.exponent_length >= 1 && k.exponent_length <= 4);
    CHECK(k.modulus[0] & 0x80); CHECK(k.modulus[127] & 1);
    CHECK(k.exponent[0] != 0 && (k.exponent[k.exponent_length-1] & 1));
    CHECK(!(k.exponent_length == 1 && k.exponent[0] < 3));
    // random signature against arbitrary key must not verify (probabilistically) and not crash
    uint8_t sig[128]; for (int i = 0; i < 128; ++i) sig[i] = p[i % n];
    CHECK(!gp::dap_verify(k, lfdbh, 32, sig, 128));
    // record round trip
    gp::SecurityDomainRecord r{}; r.aid_length = 6; std::memset(r.aid, 5, 6);
    r.privileges = {0xc1, 0, 0}; r.lifecycle = gp::kSdPersonalized; r.has_dap_key = true; r.dap = k;
    uint8_t raw[gp::kSdRecordLength]; gp::sd_record_encode(r, raw);
    gp::SecurityDomainRecord back;
    CHECK(gp::sd_record_decode(raw, sizeof raw, back));
    CHECK(std::memcmp(&back.dap.modulus, k.modulus, 128) == 0 && back.dap.exponent_length == k.exponent_length &&
          std::memcmp(back.dap.exponent, k.exponent, k.exponent_length) == 0 && back.dap.kvn == k.kvn);
  }
  delete[] p;
}

static void t_record(const uint8_t *d, size_t n) {
  uint8_t *p = n ? new uint8_t[n] : nullptr;
  if (n) std::memcpy(p, d, n);
  gp::SecurityDomainRecord r;
  if (gp::sd_record_decode(p, n, r)) {
    uint8_t raw[gp::kSdRecordLength];
    gp::sd_record_encode(r, raw);
    // decode is "strict: canonical only" -> re-encode must be byte identical
    CHECK(n == gp::kSdRecordLength && std::memcmp(raw, p, n) == 0);
    uint8_t out[48]; size_t ol = 0;
    CHECK(gp::append_sd_registry_entry(out, sizeof out, ol, r));
    CHECK(ol == 2u + 2 + r.aid_length + 4 + 5 && out[1] == ol - 2);
  }
  delete[] p;
}

static void t_ssd(const uint8_t *d, size_t n) {
  uint8_t *p = n ? new uint8_t[n] : nullptr;
  if (n) std::memcpy(p, d, n);
  gp::SsdInstall s;
  auto kind = gp::parse_ssd_install(p, n, s);
  if (kind == gp::SsdInstallKind::SecurityDomain) {
    CHECK(s.aid_length >= 5 && s.aid_length <= 16);
    CHECK(s.privileges[0] & 0x80);
  }
  delete[] p;
}

static void t_ber(const uint8_t *d, size_t n) {
  uint8_t *p = n ? new uint8_t[n] : nullptr;
  if (n) std::memcpy(p, d, n);
  size_t off = 0, v = 0;
  if (gp::read_ber_length(p, n, off, v)) { CHECK(off <= n); CHECK(v <= 0xffff); }
  delete[] p;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;
  const uint8_t sel = data[0] % 5; ++data; --size;
  switch (sel) {
  case 0: t_load(data, size); break;
  case 1: t_putkey(data, size); break;
  case 2: t_record(data, size); break;
  case 3: t_ssd(data, size); break;
  case 4: t_ber(data, size); break;
  }
  return 0;
}
