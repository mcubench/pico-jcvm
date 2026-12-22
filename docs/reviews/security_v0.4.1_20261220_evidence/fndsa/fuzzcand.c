/* Bounded fuzz (scenario: malformed sk bodies that PASS the candidate check;
 * criterion: sign must return within 10 s; stop: 60 cases or first hang).
 * f,g: random sign flips / random small perturbations of a valid key, F random. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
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
  srand(777); int tested=0, hung=0, ok=0, fail=0, rejected=0;
  for (int it=0; it<400 && tested<60; it++){
    int set = (it&1)?1024:512; unsigned logn=set==512?9:10, nb=set==512?6:5; size_t n=(size_t)1<<logn;
    static int8_t f[1024],g[1024]; static uint8_t pk[1793],sk[2369];
    uint8_t seed[32]={0}; seed[0]=it; seed[1]=it>>8;
    pqc_arena_begin(arena,pqc_fndsa_scratch(set)); pqc_fndsa_keypair(set,pk,sk,seed); pqc_arena_end();
    trim_i8_decode(logn,sk+1,f,nb); trim_i8_decode(logn,sk+1+((nb<<logn)>>3),g,nb);
    int mode = rand()%3;
    for(size_t i=0;i<n;i++){
      if(mode==0){ if(rand()&1) f[i]=-f[i]; if(rand()&1) g[i]=-g[i]; }
      else if(mode==1){ if(rand()%8==0){ f[i]=(int8_t)(rand()%9-4);} if(rand()%8==0){ g[i]=(int8_t)(rand()%9-4);} }
      else { int8_t t=f[i]; f[i]=g[i]; g[i]=t; if(rand()&1) f[i]=-f[i]; }
    }
    if (cand(logn,f,g,nb)!=0){ rejected++; continue; }
    size_t flen=(nb<<logn)>>3;
    trim_i8_encode(logn,f,nb,sk+1); trim_i8_encode(logn,g,nb,sk+1+flen);
    for(size_t i=0;i<n;i++) sk[1+2*flen+i]=(uint8_t)rand();
    tested++;
    fflush(stdout);
    pid_t pid=fork();
    if(pid==0){ alarm(10); static uint8_t sig[1280]; uint8_t mu[64]={1}, rnd[40]={2};
      pqc_arena_begin(arena,pqc_fndsa_scratch(set)); int rc=pqc_fndsa_sign_mu(set,sig,mu,rnd,sk); pqc_arena_end(); _exit(rc==0?0:1); }
    int st; waitpid(pid,&st,0);
    if(WIFSIGNALED(st)){ hung++; printf("HANG set=%d mode=%d it=%d\n",set,mode,it); break; }
    if(WEXITSTATUS(st)==0) ok++; else fail++;
  }
  printf("FUZZ tested=%d rejected_by_candidate=%d sign_ok=%d sign_fail=%d hang=%d\n",tested,rejected,ok,fail,hung);
  return hung?1:0;
}
