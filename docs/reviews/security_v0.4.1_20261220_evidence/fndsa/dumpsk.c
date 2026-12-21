#include <stdio.h>
#include <string.h>
#include "inner.h"
/* Prints malformed sk (f=1,g=1,F=0, hvk = 64 x 0x11) as hex for logn 9/10. */
int main(int argc,char**argv){
  unsigned logn = argc>1 && argv[1][0]=='1' ? 10 : 9; unsigned nb = logn==9?6:5;
  size_t n=(size_t)1<<logn; static int8_t f[1024],g[1024]; static uint8_t sk[2369];
  f[0]=1; g[0]=1; sk[0]=0x50+logn; size_t o=1;
  o+=trim_i8_encode(logn,f,nb,sk+o); o+=trim_i8_encode(logn,g,nb,sk+o);
  memset(sk+o,0,n); o+=n; memset(sk+o,0x11,64); o+=64;
  for(size_t i=0;i<o;i++) printf("%02x",sk[i]); printf("\n"); return 0;}
