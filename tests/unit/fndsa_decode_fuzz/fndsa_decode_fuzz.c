/* libFuzzer target for the FN-DSA key and signature decoders reachable from
 * applet input (review M-5, INV-22, SEC_INV_009): pqc_fndsa_check_pk and
 * pqc_fndsa_check_sk (setEncoded) and pqc_fndsa_verify_mu (verify against an
 * imported key). Byte 0 picks the set (bit 0) and operation (bits 1-2);
 * bytes 1-2 give an offset, and the rest is XORed into a valid encoding
 * there. Each call gets an arena of exactly the documented scratch size. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc_arena.h"
#include "pqc_backend.h"

int choupi_pqc_progress(void) { return 1; }

#define CHECK(c)                                                              \
  do {                                                                        \
    if (!(c)) {                                                               \
      fprintf(stderr, "TEST:FAIL fndsa_decode_fuzz %s line %d\n", #c,         \
              __LINE__);                                                      \
      abort();                                                                \
    }                                                                         \
  } while (0)

typedef struct {
  int set;
  pqc_fndsa_sizes_t sizes;
  size_t scratch;
  uint8_t pk[1793], sk[2369], sig[1536], mu[64];
} Material;

static Material material[2];

static void *arena_open(const Material *m) {
  void *arena = malloc(m->scratch);
  CHECK(arena != NULL);
  pqc_arena_begin(arena, m->scratch);
  return arena;
}

static void arena_close(void *arena) {
  (void)pqc_arena_end();
  free(arena);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  for (int i = 0; i < 2; ++i) {
    Material *m = &material[i];
    m->set = i == 0 ? 512 : 1024;
    CHECK(pqc_fndsa_sizes(m->set, &m->sizes) == 0);
    CHECK(m->sizes.pk <= sizeof(m->pk) && m->sizes.sk <= sizeof(m->sk) &&
          m->sizes.sig <= sizeof(m->sig));
    m->scratch = pqc_fndsa_scratch(m->set);
    uint8_t seed[32] = {(uint8_t)i, 0x46, 0x4e};
    uint8_t rnd[40] = {0x52};
    memset(m->mu, 0x4d, sizeof(m->mu));
    void *arena = arena_open(m);
    CHECK(pqc_fndsa_keypair(m->set, m->pk, m->sk, seed) == 0);
    CHECK(pqc_fndsa_sign_mu(m->set, m->sig, m->mu, rnd, m->sk) == 0);
    arena_close(arena);
    arena = arena_open(m);
    CHECK(pqc_fndsa_check_pk(m->set, m->pk) == 0);
    arena_close(arena);
    arena = arena_open(m);
    CHECK(pqc_fndsa_check_sk(m->set, m->sk) == 0);
    arena_close(arena);
    arena = arena_open(m);
    CHECK(pqc_fndsa_verify_mu(m->set, m->sig, m->mu, m->pk) == 0);
    arena_close(arena);
  }
  printf("TEST:PASS fndsa_decode_fuzz_seeds_valid\n");
  return 0;
}

/* XOR data into an exact-size heap copy of base; returns whether it changed. */
static uint8_t *overlay(const uint8_t *base, size_t length, const uint8_t *data,
                        size_t size, int *changed) {
  uint8_t *copy = malloc(length);
  CHECK(copy != NULL);
  memcpy(copy, base, length);
  *changed = 0;
  if (size < 2) return copy;
  const size_t offset = ((size_t)data[0] << 8 | data[1]) % length;
  for (size_t i = 2; i < size && offset + i - 2 < length; ++i) {
    copy[offset + i - 2] ^= data[i];
    *changed |= data[i] != 0;
  }
  return copy;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;
  const Material *m = &material[data[0] & 1];
  const unsigned operation = (data[0] >> 1) % 4;
  ++data;
  --size;
  int changed = 0;
  void *arena = arena_open(m);
  switch (operation) {
  case 0: { /* public key import */
    uint8_t *pk = overlay(m->pk, m->sizes.pk, data, size, &changed);
    (void)pqc_fndsa_check_pk(m->set, pk);
    free(pk);
    break;
  }
  case 1: { /* private key import (F-01 acceptance checks) */
    uint8_t *sk = overlay(m->sk, m->sizes.sk, data, size, &changed);
    (void)pqc_fndsa_check_sk(m->set, sk);
    free(sk);
    break;
  }
  case 2: { /* signature decode and verify against the imported key */
    uint8_t *sig = overlay(m->sig, m->sizes.sig, data, size, &changed);
    const int rc = pqc_fndsa_verify_mu(m->set, sig, m->mu, m->pk);
    /* The encoding is canonical: any changed byte must fail verification. */
    CHECK(changed ? rc != 0 : rc == 0);
    free(sig);
    break;
  }
  default: { /* verify under a public key that passed import */
    uint8_t *pk = overlay(m->pk, m->sizes.pk, data, size, &changed);
    if (pqc_fndsa_check_pk(m->set, pk) == 0) {
      arena_close(arena);
      arena = arena_open(m);
      const int rc = pqc_fndsa_verify_mu(m->set, m->sig, m->mu, pk);
      CHECK(changed ? rc != 0 : rc == 0);
    }
    free(pk);
    break;
  }
  }
  arena_close(arena);
  return 0;
}
