/* Flat wrapper over the vendored c-fn-dsa-alt (FN-DSA, pre-standard FIPS 206).
 * Every call takes its temporary area from the PQC arena (pqc_arena_begin) and
 * uses the library's *_temp entry points, so nothing large sits on the stack.
 * Randomness is always supplied by the caller (TRNG); the library's sysrng()
 * is never reached. */
#include "pqc_arena.h"
#include "pqc_backend.h"

#include "inner.h" /* fndsa.h plus mqpoly_decode for public-key checks */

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

int pqc_fndsa_check_sk(int set, const uint8_t *sk)
{
  /* shortcut: the library cannot validate f, g, F (trim_i8_decode reports no
   * error) or rebuild pk to check the trailing hashed key; header only until
   * upstream exposes public-key derivation (TODO.md FN-DSA). */
  const unsigned logn = logn_of(set);
  if (logn == 0) return PQC_ERR_PARAMETER_SET;
  return sk[0] == 0x50 + logn ? 0 : -1;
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
