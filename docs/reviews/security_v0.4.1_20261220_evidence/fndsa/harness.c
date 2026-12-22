/* Malformed FN-DSA private key harness: links choupi/src/pqc/pqc_fndsa.c and
 * c-fn-dsa-alt exactly like tests/unit/pqc_backend (integer FP emulation).
 * Each case runs in a forked child with an alarm; we report rc, time, and
 * whether the produced "signature" verifies under a pk. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "pqc_arena.h"
#include "pqc_backend.h"
#include "inner.h"

int choupi_pqc_progress(void) { return 1; }

static double now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec + ts.tv_nsec / 1e9;
}

static uint8_t arena[64 * 1024];

static int with_arena_sign(int set, uint8_t *sig, const uint8_t *mu,
                           const uint8_t *rnd, const uint8_t *sk) {
  pqc_arena_begin(arena, pqc_fndsa_scratch(set));
  int rc = pqc_fndsa_sign_mu(set, sig, mu, rnd, sk);
  pqc_arena_end();
  return rc;
}
static int with_arena_verify(int set, const uint8_t *sig, const uint8_t *mu,
                             const uint8_t *pk) {
  pqc_arena_begin(arena, pqc_fndsa_scratch(set));
  int rc = pqc_fndsa_verify_mu(set, sig, mu, pk);
  pqc_arena_end();
  return rc;
}
static int with_arena_keygen(int set, uint8_t *pk, uint8_t *sk,
                             const uint8_t *seed) {
  pqc_arena_begin(arena, pqc_fndsa_scratch(set));
  int rc = pqc_fndsa_keypair(set, pk, sk, seed);
  pqc_arena_end();
  return rc;
}
static int with_arena_check_pk(int set, const uint8_t *pk) {
  pqc_arena_begin(arena, pqc_fndsa_scratch(set));
  int rc = pqc_fndsa_check_pk(set, pk);
  pqc_arena_end();
  return rc;
}

static void encode_sk(int set, uint8_t *sk, const int8_t *f, const int8_t *g,
                      const int8_t *F, const uint8_t *hvk) {
  unsigned logn = set == 512 ? 9 : 10;
  unsigned nb = set == 512 ? 6 : 5;
  size_t n = (size_t)1 << logn;
  sk[0] = 0x50 + logn;
  size_t off = 1;
  off += trim_i8_encode(logn, f, nb, sk + off);
  off += trim_i8_encode(logn, g, nb, sk + off);
  memcpy(sk + off, F, n);
  off += n;
  memcpy(sk + off, hvk, 64);
}

static unsigned timeout_s = 60;

/* Run one sign attempt in a child; print outcome. */
static void run_case(const char *name, int set, const uint8_t *sk,
                     const uint8_t *pk) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    alarm(timeout_s);
    static uint8_t sig[1280];
    uint8_t mu[64], rnd[40];
    for (int i = 0; i < 64; i++) mu[i] = (uint8_t)(i * 7 + 1);
    for (int i = 0; i < 40; i++) rnd[i] = (uint8_t)(i * 13 + 5);
    double t0 = now();
    int rc = with_arena_sign(set, sig, mu, rnd, sk);
    double dt = now() - t0;
    int v = pk ? with_arena_verify(set, sig, mu, pk) : 99;
    printf("CASE %-28s set=%4d rc=%d time=%.3fs verify_under_pk=%d\n", name,
           set, rc, dt, v);
    fflush(stdout);
    _exit(0);
  }
  int status = 0;
  double t0 = now();
  waitpid(pid, &status, 0);
  double dt = now() - t0;
  if (WIFSIGNALED(status))
    printf("CASE %-28s set=%4d KILLED sig=%d after %.1fs%s\n", name, set,
           WTERMSIG(status), dt,
           WTERMSIG(status) == SIGALRM ? " (TIMEOUT: no return)" : "");
  else if (WEXITSTATUS(status) != 0)
    printf("CASE %-28s set=%4d exit=%d (sanitizer?)\n", name, set,
           WEXITSTATUS(status));
}

int main(int argc, char **argv) {
  if (argc > 1) timeout_s = (unsigned)atoi(argv[1]);
  const char *only = argc > 2 ? argv[2] : NULL;
  srand(12345);
  int sets[2] = {512, 1024};
  for (int si = 0; si < 2; si++) {
    int set = sets[si];
    unsigned logn = set == 512 ? 9 : 10;
    size_t n = (size_t)1 << logn;
    pqc_fndsa_sizes_t sz;
    pqc_fndsa_sizes(set, &sz);
    static uint8_t pk[1793], sk[2369], bad[2369];
    static int8_t f[1024], g[1024], F[1024];
    uint8_t seed[32] = {1, 2, 3};
    int rc = with_arena_keygen(set, pk, sk, seed);
    printf("keygen set=%d rc=%d pk=%u sk=%u sig=%u\n", set, rc, sz.pk, sz.sk,
           sz.sig);
    unsigned nb = set == 512 ? 6 : 5;
    /* decode valid f, g, F */
    trim_i8_decode(logn, sk + 1, f, nb);
    trim_i8_decode(logn, sk + 1 + (nb << logn) / 8, g, nb);
    memcpy(F, sk + 1 + 2 * (nb << logn) / 8, n);
    const uint8_t *hvk = sk + sz.sk - 64;
    uint32_t sq = 0;
    for (size_t i = 0; i < n; i++) sq += f[i] * f[i] + g[i] * g[i];
    printf("valid key sqnorm(f,g)=%u (limit 16822)\n", sq);

#define CASE(nm, stmt)                                                    \
  if (!only || strstr(nm, only)) {                                        \
    static int8_t ff[1024], gg[1024], FF[1024];                           \
    memcpy(ff, f, n); memcpy(gg, g, n); memcpy(FF, F, n);                 \
    stmt;                                                                 \
    encode_sk(set, bad, ff, gg, FF, hvk);                                 \
    run_case(nm, set, bad, pk);                                           \
  }
    CASE("valid", (void)0);
    CASE("validfg_F_zero", memset(FF, 0, n));
    CASE("validfg_F_random", for (size_t i = 0; i < n; i++) FF[i] = (int8_t)rand());
    CASE("validfg_F_minus128", memset(FF, 0x80, n));
    CASE("all_zero", (memset(ff, 0, n), memset(gg, 0, n), memset(FF, 0, n)));
    CASE("f1_g0_F0", (memset(ff, 0, n), memset(gg, 0, n), memset(FF, 0, n), ff[0] = 1));
    CASE("f1_g1_F0", (memset(ff, 0, n), memset(gg, 0, n), memset(FF, 0, n), ff[0] = 1, gg[0] = 1));
    CASE("f_ternary_g_ternary", for (size_t i = 0; i < n; i++) { ff[i] = (int8_t)(rand() % 3 - 1); gg[i] = (int8_t)(rand() % 3 - 1); });
    CASE("f_sparse4_g_sparse4", (memset(ff, 0, n), memset(gg, 0, n), ff[0]=1, ff[5]=-1, ff[17]=1, ff[33]=1, gg[1]=1, gg[9]=-1, gg[40]=1, gg[77]=-1));
    CASE("f_scaled_half", for (size_t i = 0; i < n; i++) { ff[i] = (int8_t)(f[i] / 2); gg[i] = (int8_t)(g[i] / 2); });
    CASE("f_min_g_min", (memset(ff, (int8_t)(-(1 << (nb - 1))), n), memset(gg, 0, n)));
    CASE("hvk_zero_valid", (void)0); /* hvk unused by sign_mu, sanity */
    /* raw random body (header ok) */
    if (!only || strstr("raw_random", only)) {
      bad[0] = 0x50 + logn;
      for (size_t i = 1; i < sz.sk; i++) bad[i] = (uint8_t)rand();
      run_case("raw_random", set, bad, pk);
    }
    /* check_pk on malformed pk */
    static uint8_t p2[1793];
    memcpy(p2, pk, sz.pk);
    printf("check_pk valid=%d\n", with_arena_check_pk(set, p2));
    memset(p2 + 1, 0xFF, sz.pk - 1);
    printf("check_pk all-FF=%d\n", with_arena_check_pk(set, p2));
    memcpy(p2, pk, sz.pk);
    p2[0] = set == 512 ? 10 : 9;
    printf("check_pk wrong-logn=%d\n", with_arena_check_pk(set, p2));
    memset(p2 + 1, 0, sz.pk - 1);
    p2[0] = logn;
    printf("check_pk zero-h=%d (accepted?)\n", with_arena_check_pk(set, p2));
    /* verify of zero pk with signature of zeros */
    static uint8_t s0[1280];
    memset(s0, 0, sizeof s0);
    uint8_t mu[64] = {0};
    printf("verify zero-h pk, zero sig=%d\n", with_arena_verify(set, s0, mu, p2));
  }
  return 0;
}
