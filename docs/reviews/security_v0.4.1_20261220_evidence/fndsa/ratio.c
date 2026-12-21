#include <stdio.h>
#include <string.h>
#include <time.h>
#include "pqc_arena.h"
#include "pqc_backend.h"
int choupi_pqc_progress(void){return 1;}
static uint8_t arena[64*1024];
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
int main(void){ for(int set=512;set<=1024;set*=2){ static uint8_t pk[1793],sk[2369],sig[1280]; uint8_t seed[32]={5},mu[64]={1},rnd[40]={2};
 pqc_arena_begin(arena,pqc_fndsa_scratch(set)); pqc_fndsa_keypair(set,pk,sk,seed);
 double t=now(); for(int i=0;i<50;i++){rnd[0]=i; pqc_fndsa_sign_mu(set,sig,mu,rnd,sk);} double v=(now()-t)/50;
 unsigned logn=set==512?9:10, nb=set==512?6:5; size_t off=1+2*((nb<<logn)>>3); for(size_t i=0;i<((size_t)1<<logn);i++) sk[off+i]=(uint8_t)(i*37+11);
 int rc=0; t=now(); for(int i=0;i<5;i++) rc=pqc_fndsa_sign_mu(set,sig,mu,rnd,sk); double b=(now()-t)/5; pqc_arena_end();
 printf("set=%d valid_sign=%.3f ms badF_sign=%.3f ms rc=%d ratio=%.1f\n",set,v*1e3,b*1e3,rc,b/v);} return 0;}
