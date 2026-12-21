/* Candidate sk validation (keygen's own acceptance checks, kgen.c:28-56):
 * range, ||(f,g)||^2 < 16823, f invertible mod q, check_ortho_norm. Applied to
 * the malformed keys that hang signing and to valid keys. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pqc_arena.h"
#include "pqc_backend.h"
#include "kgen_inner.h"
int choupi_pqc_progress(void) { return 1; }
static uint8_t arena[64*1024];
static uint8_t tmpbuf[64*1024] __attribute__((aligned(64)));
static int cand(unsigned logn, const int8_t *f, const int8_t *g, unsigned nb){
  size_t n=(size_t)1<<logn; int lim=1<<(nb-1); int32_t sn=0;
  for(size_t i=0;i<n;i++){ if(f[i]<=-lim||f[i]>=lim||g[i]<=-lim||g[i]>=lim) return 1; sn+=f[i]*f[i]+g[i]*g[i]; }
  if (sn>=16823) return 2;
  if (!mqpoly_is_invertible(logn,f,(uint16_t*)tmpbuf)) return 3;
  if (!check_ortho_norm(logn,f,g,(fxr*)tmpbuf)) return 4;
  return 0;
}
int main(void){
  srand(12345);
  for (int set=512; set<=1024; set*=2){
    unsigned logn=set==512?9:10, nb=set==512?6:5; size_t n=(size_t)1<<logn;
    static int8_t f[1024],g[1024],ff[1024],gg[1024]; static uint8_t pk[1793],sk[2369];
    int valid_ok=0;
    for (int k=0;k<20;k++){ uint8_t seed[32]={0}; seed[0]=k; seed[1]=set>>8;
      pqc_arena_begin(arena,pqc_fndsa_scratch(set)); pqc_fndsa_keypair(set,pk,sk,seed); pqc_arena_end();
      trim_i8_decode(logn,sk+1,f,nb); trim_i8_decode(logn,sk+1+((nb<<logn)>>3),g,nb);
      valid_ok += cand(logn,f,g,nb)==0; }
    printf("set=%d valid keys accepted %d/20\n", set, valid_ok);
    memset(ff,0,n); memset(gg,0,n); ff[0]=1; printf("  f1_g0 -> %d\n", cand(logn,ff,gg,nb));
    gg[0]=1; printf("  f1_g1 -> %d\n", cand(logn,ff,gg,nb));
    for(size_t i=0;i<n;i++){ff[i]=rand()%3-1; gg[i]=rand()%3-1;} printf("  ternary -> %d\n", cand(logn,ff,gg,nb));
    memset(ff,0,n); memset(gg,0,n); ff[0]=1;ff[5]=-1;ff[17]=1;ff[33]=1;gg[1]=1;gg[9]=-1;gg[40]=1;gg[77]=-1; printf("  sparse4 -> %d\n", cand(logn,ff,gg,nb));
    for(size_t i=0;i<n;i++){ff[i]=f[i]/2; gg[i]=g[i]/2;} printf("  scaled_half -> %d\n", cand(logn,ff,gg,nb));
  }
  return 0;
}
