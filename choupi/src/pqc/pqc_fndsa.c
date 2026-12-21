/* Flat wrapper over the vendored c-fn-dsa-alt (FN-DSA, pre-standard FIPS 206).
 * Every call takes its temporary area from the PQC arena (pqc_arena_begin) and
 * uses the library's *_temp entry points, so nothing large sits on the stack.
 * Randomness is always supplied by the caller (TRNG); the library's sysrng()
 * is never reached. */
#include "pqc_arena.h"
#include "pqc_backend.h"

#include "kgen_inner.h" /* inner.h (mqpoly, codec, SHAKE) and check_ortho_norm */

static unsigned logn_of(int set)
{
  return set == 512 ? FNDSA_LOGN_512 : set == 1024 ? FNDSA_LOGN_1024 : 0;
}

/* The library documents its sizes with 31 bytes of alignment slack. */
#define FNDSA_TMP_KEYGEN(logn) (((size_t)22 << (logn)) + 31)
#define FNDSA_TMP_SIGN(logn) (((size_t)20 << (logn)) + 31)
#define FNDSA_TMP_VERIFY(logn) (((size_t)4 << (logn)) + 31)
#define PQC_ALIGN32(n) (((n) + 31) & ~(size_t)31)

int pqc_fndsa_sizes(int set, pqc_fndsa_sizes_t *out)
{
  const unsigned logn = logn_of(set);
  if (logn == 0) return PQC_ERR_PARAMETER_SET;
  *out = (pqc_fndsa_sizes_t){FNDSA_VRFY_KEY_SIZE(logn), FNDSA_SIGN_KEY_SIZE(logn),
                             FNDSA_SIGNATURE_SIZE(logn)};
  return 0;
}

size_t pqc_fndsa_scratch(int set)
{
  /* Key generation needs the most (22n+31); signing 20n+31, verify 4n+31.
   * c-fn-dsa-alt's fndsa.h still documents 59n+31 for signing, inherited from
   * c-fn-dsa; sign.c checks 20n+31, which the ASan host test enforces. */
  const unsigned logn = logn_of(set);
  return logn == 0 ? 0 : PQC_ALIGN32(FNDSA_TMP_KEYGEN(logn));
}

int pqc_fndsa_keypair(int set, uint8_t *pk, uint8_t *sk, const uint8_t seed[32])
{
  const unsigned logn = logn_of(set);
  if (logn == 0) return PQC_ERR_PARAMETER_SET;
  const size_t len = PQC_ALIGN32(FNDSA_TMP_KEYGEN(logn));
  void *tmp = choupi_pqc_alloc(len);
  if (tmp == 0) return -1;
  const int ok = fndsa_keygen_seeded_temp(logn, seed, 32, sk, pk, tmp, len);
  choupi_pqc_free(tmp, len);
  return ok ? 0 : -1;
}

int pqc_fndsa_check_pk(int set, const uint8_t *pk)
{
  const unsigned logn = logn_of(set);
  if (logn == 0) return PQC_ERR_PARAMETER_SET;
  if (pk[0] != logn) return -1;
  const size_t len = PQC_ALIGN32((size_t)2 << logn);
  uint16_t *h = (uint16_t *)choupi_pqc_alloc(len);
  if (h == 0) return -1;
  /* Rejects any coefficient >= q (14-bit encoding). */
  const size_t used = mqpoly_decode(logn, pk + 1, h);
  choupi_pqc_free(h, len);
  return used == FNDSA_VRFY_KEY_SIZE(logn) - 1 ? 0 : -1;
}

static void wipe(void *p, size_t len)
{
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (len-- != 0) *v++ = 0;
}

/* Decode nbits-wide coefficients; reject the encoding -2^(nbits-1), which
 * trim_i8_decode accepts silently but no valid key contains. */
static int decode_small(unsigned logn, const uint8_t *src, int8_t *dst,
                        unsigned nbits, size_t *used)
{
  const size_t n = (size_t)1 << logn;
  *used = trim_i8_decode(logn, src, dst, nbits);
  const int min = -(1 << (nbits - 1));
  int bad = 0;
  for (size_t i = 0; i < n; i++) bad |= dst[i] == min;
  return bad ? -1 : 0;
}

/* f*G - g*F == q in Z[x]/(x^n+1), coefficient by coefficient (no storage).
 * |f|,|g| < 2^4, |F|,|G| <= 127: each sum stays below 2^25. */
static int ntru_equation_holds(unsigned logn, const int8_t *f, const int8_t *g,
                               const int8_t *F, const int8_t *G)
{
  const size_t n = (size_t)1 << logn;
  uint32_t mismatch = 0;
  for (size_t k = 0; k < n; k++) {
    int32_t sum = 0;
    for (size_t i = 0; i < n; i++) {
      /* x^n = -1: index k-i wraps with a sign flip. */
      const size_t j = k >= i ? k - i : k + n - i;
      const int32_t sign = k >= i ? 1 : -1;
      sum += sign * ((int32_t)f[i] * G[j] - (int32_t)g[i] * F[j]);
    }
    mismatch |= (uint32_t)(sum ^ (k == 0 ? 12289 : 0));
  }
  return mismatch == 0;
}

int pqc_fndsa_check_sk(int set, const uint8_t *sk)
{
  /* v0.4.1 review F-01: a private key is imported only if it passes the
   * acceptance checks of the library's own key generation (kgen.c), the NTRU
   * equation and the hash of its public key. Malformed bodies (for example
   * f=g=1) otherwise make the signer's Gaussian sampler loop for ever. Uses
   * the library's internal functions only; the library is unchanged. */
  const unsigned logn = logn_of(set);
  if (logn == 0) return PQC_ERR_PARAMETER_SET;
  if (sk[0] != 0x50 + logn) return -1;
  const size_t n = (size_t)1 << logn;
  const unsigned nbits = fg_nbits(logn);
  const size_t len = PQC_ALIGN32(FNDSA_TMP_KEYGEN(logn));
  uint8_t *raw = (uint8_t *)choupi_pqc_alloc(len);
  if (raw == 0) return -1;
  uint8_t *tmp = (uint8_t *)(((uintptr_t)raw + 31) & ~(uintptr_t)31);
  /* As in keygen: f and g at 20n, the orthogonal-norm work area below. */
  int8_t *f = (int8_t *)tmp + ((size_t)20 << logn);
  int8_t *g = f + n;
  size_t off = 1, used = 0;
  int rc = -1;
  if (decode_small(logn, sk + off, f, nbits, &used) != 0) goto done;
  off += used;
  if (decode_small(logn, sk + off, g, nbits, &used) != 0) goto done;
  off += used;
  int32_t sn = 0;
  for (size_t i = 0; i < n; i++) sn += f[i] * f[i] + g[i] * g[i];
  if (sn >= 16823) goto done;
  if (!mqpoly_is_invertible(logn, f, (uint16_t *)tmp)) goto done;
  if (!check_ortho_norm(logn, f, g, (fxr *)tmp)) goto done;
  {
    /* F and G = g*F/f mod q (must be small), then the exact equation. */
    int8_t *F = (int8_t *)tmp;
    int8_t *G = F + n;
    uint16_t *Gt = (uint16_t *)(tmp + 2 * n);
    uint16_t *ft = Gt + n;
    uint16_t *w = ft + n;
    if (decode_small(logn, sk + off, F, 8, &used) != 0) goto done;
    off += used;
    mqpoly_small_to_int(logn, F, Gt);
    mqpoly_small_to_int(logn, g, w);
    mqpoly_int_to_ntt(logn, Gt);
    mqpoly_int_to_ntt(logn, w);
    mqpoly_mul_ntt(logn, Gt, w);
    mqpoly_small_to_int(logn, f, ft);
    mqpoly_int_to_ntt(logn, ft);
    if (!mqpoly_div_ntt(logn, Gt, ft, w)) goto done;
    mqpoly_ntt_to_int(logn, Gt);
    mqpoly_int_to_signed(logn, Gt);
    int big = 0;
    for (size_t i = 0; i < n; i++) {
      const int16_t v = (int16_t)Gt[i];
      big |= v < -127 || v > 127;
      G[i] = (int8_t)v;
    }
    if (big) goto done;
    if (!ntru_equation_holds(logn, f, g, F, G)) goto done;
  }
  {
    /* The stored hash of the public key h = g/f must match (kgen.c). */
    uint16_t *h = (uint16_t *)(tmp + 2 * n);
    uint16_t *ft = h + n;
    uint16_t *w = ft + n;
    uint8_t *vk = (uint8_t *)(w + n);
    mqpoly_small_to_int(logn, f, ft);
    mqpoly_small_to_int(logn, g, h);
    mqpoly_int_to_ntt(logn, ft);
    mqpoly_int_to_ntt(logn, h);
    if (!mqpoly_div_ntt(logn, h, ft, w)) goto done;
    mqpoly_int_to_ext(logn, h);
    vk[0] = (uint8_t)logn;
    const size_t vklen = 1 + mqpoly_encode(logn, h, vk + 1);
    uint8_t hvk[64];
    shake_context pc;
    shake_init(&pc, 256);
    shake_inject(&pc, vk, vklen);
    shake_flip(&pc);
    shake_extract(&pc, hvk, sizeof(hvk));
    uint8_t diff = 0;
    for (size_t i = 0; i < sizeof(hvk); i++) diff |= hvk[i] ^ sk[off + i];
    rc = diff == 0 ? 0 : -1;
  }
done:
  wipe(raw, len); /* f, g, F and G are secret */
  choupi_pqc_free(raw, len);
  return rc;
}

int pqc_fndsa_sign_mu(int set, uint8_t *sig, const uint8_t mu[64],
                      const uint8_t rnd[40], const uint8_t *sk)
{
  const unsigned logn = logn_of(set);
  if (logn == 0) return PQC_ERR_PARAMETER_SET;
  /* The library takes the degree from the key header; pin it to the set. */
  if (sk[0] != 0x50 + logn) return -1;
  const size_t len = PQC_ALIGN32(FNDSA_TMP_SIGN(logn));
  void *tmp = choupi_pqc_alloc(len);
  if (tmp == 0) return -1;
  const size_t sig_len = FNDSA_SIGNATURE_SIZE(logn);
  const size_t n = fndsa_sign_seeded_temp(
      sk, FNDSA_SIGN_KEY_SIZE(logn), 0, 0, FNDSA_HASH_ID_EXTMU, mu, 64, rnd, 40,
      sig, sig_len, tmp, len);
  choupi_pqc_free(tmp, len);
  return n == sig_len ? 0 : -1;
}

int pqc_fndsa_verify_mu(int set, const uint8_t *sig, const uint8_t mu[64],
                        const uint8_t *pk)
{
  const unsigned logn = logn_of(set);
  if (logn == 0) return PQC_ERR_PARAMETER_SET;
  if (pk[0] != logn) return -1;
  const size_t len = PQC_ALIGN32(FNDSA_TMP_VERIFY(logn));
  void *tmp = choupi_pqc_alloc(len);
  if (tmp == 0) return -1;
  const int ok = fndsa_verify_temp(sig, FNDSA_SIGNATURE_SIZE(logn), pk,
                                   FNDSA_VRFY_KEY_SIZE(logn), 0, 0,
                                   FNDSA_HASH_ID_EXTMU, mu, 64, tmp, len);
  choupi_pqc_free(tmp, len);
  return ok == 1 ? 0 : -1;
}

const uint8_t *pqc_fndsa_hvk_from_sk(int set, const uint8_t *sk)
{
  const unsigned logn = logn_of(set);
  return logn == 0 ? 0
                   : fndsa_hashed_vrfykey_from_signkey(sk, FNDSA_SIGN_KEY_SIZE(logn));
}
