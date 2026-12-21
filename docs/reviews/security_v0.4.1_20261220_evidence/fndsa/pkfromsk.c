/* Checks the TODO FNDSA-02 claim "the library cannot rebuild h from f,g,F":
 * h = g/f mod q using c-fn-dsa-alt internals (mqpoly_div_ntt), then compare
 * logn||encode(h) with the keygen pk and SHAKE256(pk) with the sk hvk. */
#include <stdio.h>
#include <string.h>
#include "pqc_arena.h"
#include "pqc_backend.h"
#include "inner.h"
int choupi_pqc_progress(void) { return 1; }
static uint8_t arena[64*1024];
int main(void){
  for (int set=512; set<=1024; set*=2){
    unsigned logn = set==512?9:10, nb = set==512?6:5; size_t n=(size_t)1<<logn;
    static uint8_t pk[1793], sk[2369], pk2[1793]; uint8_t seed[32]={9};
    pqc_arena_begin(arena, pqc_fndsa_scratch(set)); int rc=pqc_fndsa_keypair(set,pk,sk,seed); pqc_arena_end();
    static int8_t f[1024], g[1024]; static uint16_t tf[1024], tg[1024], tmp[1024];
    trim_i8_decode(logn, sk+1, f, nb); trim_i8_decode(logn, sk+1+((nb<<logn)>>3), g, nb);
    mqpoly_small_to_int(logn, f, tf); mqpoly_int_to_ntt(logn, tf);
    mqpoly_small_to_int(logn, g, tg); mqpoly_int_to_ntt(logn, tg);
    int inv = mqpoly_div_ntt(logn, tg, tf, tmp);
    mqpoly_int_to_ext(logn, tg); /* as kgen.c:99-100 */
    pk2[0]=logn; mqpoly_encode(logn, tg, pk2+1);
    size_t pkl = (set==512)?897:1793, skl=(set==512)?1345:2369;
    uint8_t hvk[64]; shake_context sc; shake_init(&sc,256); shake_inject(&sc,pk2,pkl); shake_flip(&sc); shake_extract(&sc,hvk,64);
    printf("set=%d keygen rc=%d f_invertible=%d pk_from_sk_equals_pk=%d hvk_matches=%d\n", set, rc, inv,
      memcmp(pk,pk2,pkl)==0, memcmp(hvk, sk+skl-64, 64)==0);
    (void)n;
  }
  return 0;
}
