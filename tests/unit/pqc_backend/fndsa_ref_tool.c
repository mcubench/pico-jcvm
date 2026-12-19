/* Reference c-fn-dsa (third_party/c-fn-dsa) behind the same line protocol as
 * pqc_backend_test.c, for the cross-checks in tests/unit/test_pqc_backend.py.
 * It is a separate binary because both libraries export the fndsa_* names.
 * Each stdin line: "<op> <set> <hex>..." ("-" = empty); stdout: "<rc> <hex>...".
 * Seeded signing is deterministic here, so it also generates fixed vectors. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fndsa.h"

static size_t unhex(const char *hex, uint8_t **out)
{
  size_t n = strlen(hex) / 2;
  *out = malloc(n ? n : 1);
  for (size_t i = 0; i < n; i++)
  {
    unsigned v;
    sscanf(hex + 2 * i, "%2x", &v);
    (*out)[i] = (uint8_t)v;
  }
  return n;
}

static void puthex(const uint8_t *p, size_t n)
{
  putchar(' ');
  for (size_t i = 0; i < n; i++) printf("%02X", p[i]);
}

int main(void)
{
  char *line = NULL;
  size_t cap = 0;
  static uint8_t a[4096], b[4096];
  while (getline(&line, &cap, stdin) > 0)
  {
    char *argv[7] = {0};
    int argc = 0;
    for (char *tok = strtok(line, " \n"); tok && argc < 7; tok = strtok(NULL, " \n"))
      argv[argc++] = tok;
    if (argc < 2) continue;
    unsigned logn = atoi(argv[1]) == 1024 ? FNDSA_LOGN_1024 : FNDSA_LOGN_512;
    uint8_t *in[5] = {0};
    size_t len[5] = {0};
    for (int i = 2; i < argc; i++) len[i - 2] = unhex(argv[i], &in[i - 2]);
    const size_t sig_len = FNDSA_SIGNATURE_SIZE(logn);
    if (!strcmp(argv[0], "keygen"))
    { /* seed */
      fndsa_keygen_seeded(logn, in[0], len[0], b, a);
      printf("1");
      puthex(a, FNDSA_VRFY_KEY_SIZE(logn));
      puthex(b, FNDSA_SIGN_KEY_SIZE(logn));
    }
    else if (!strcmp(argv[0], "sign"))
    { /* sk ctx msg seed */
      size_t n = fndsa_sign_seeded(in[0], len[0], in[1], len[1], FNDSA_HASH_ID_RAW,
                                   in[2], len[2], in[3], len[3], a, sizeof a);
      printf("%d", n == sig_len);
      puthex(a, sig_len);
    }
    else if (!strcmp(argv[0], "sign_mu"))
    { /* sk mu seed */
      size_t n = fndsa_sign_seeded(in[0], len[0], NULL, 0, FNDSA_HASH_ID_EXTMU,
                                   in[1], len[1], in[2], len[2], a, sizeof a);
      printf("%d", n == sig_len);
      puthex(a, sig_len);
    }
    else if (!strcmp(argv[0], "verify")) /* pk ctx msg sig */
      printf("%d", fndsa_verify(in[3], len[3], in[0], len[0], in[1], len[1],
                                FNDSA_HASH_ID_RAW, in[2], len[2]));
    else if (!strcmp(argv[0], "verify_mu")) /* pk mu sig */
      printf("%d", fndsa_verify(in[2], len[2], in[0], len[0], NULL, 0,
                                FNDSA_HASH_ID_EXTMU, in[1], len[1]));
    else if (!strcmp(argv[0], "mu"))
    { /* pk ctx msg */
      uint8_t hvk[64], mu[64];
      fndsa_hashed_vrfykey_from_vrfykey(hvk, in[0], len[0]);
      int ok = fndsa_compute_mu(mu, hvk, in[1], len[1], FNDSA_HASH_ID_RAW, in[2],
                                len[2]);
      printf("%d", ok);
      puthex(mu, 64);
    }
    else
      printf("unknown");
    /* Same trailer as pqc_backend_test so one parser reads both. */
    printf(" peak=0\n");
    fflush(stdout);
    for (int i = 0; i < 5; i++) free(in[i]);
  }
  free(line);
  return 0;
}
