#include "xi_proof.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec*1e-9;}
static void hex(const char*s,uint8_t*o,size_t n){for(size_t i=0;i<n;i++){unsigned v;sscanf(s+2*i,"%2x",&v);o[i]=v;}}
int main(void){
  uint8_t xi[32],rho[32]; for(int i=0;i<32;i++)xi[i]=i;
  hex("48683d91978e31eb3dddb8b0473482d2b88a5f625949fd8f58a561e696bd4c27",rho,32);
  const uint8_t ctx[]="test context";
  size_t n=xi_proof_size(); printf("proof size %zu\n",n);
  uint8_t*p=malloc(n),*p2=malloc(n);
  double t0=now(); int r=xi_proof_prove(p,xi,rho,ctx,sizeof ctx-1); double t1=now();
  printf("prove rc=%d %.1f ms\n",r,(t1-t0)*1e3); if(r) return 1;
  t0=now(); r=xi_proof_verify(p,n,rho,ctx,sizeof ctx-1); t1=now();
  printf("verify rc=%d %.2f ms\n",r,(t1-t0)*1e3);
  int fails=0; if(r!=0){printf("FAIL valid rejected\n");fails++;}
  uint8_t rho2[32]; memcpy(rho2,rho,32); rho2[5]^=1;
  if(xi_proof_verify(p,n,rho2,ctx,sizeof ctx-1)==0){printf("FAIL wrong rho accepted\n");fails++;}
  if(xi_proof_verify(p,n,rho,(const uint8_t*)"test contexT",12)==0){printf("FAIL wrong ctx accepted\n");fails++;}
  if(xi_proof_verify(p,n-1,rho,ctx,sizeof ctx-1)==0){printf("FAIL truncated accepted\n");fails++;}
  int flip_acc=0; for(size_t pos=0;pos<n;pos+=97){memcpy(p2,p,n);p2[pos]^=0x10; if(xi_proof_verify(p2,n,rho,ctx,sizeof ctx-1)==0)flip_acc++;}
  printf("bit flips accepted: %d of %zu\n",flip_acc,(n+96)/97); fails+=flip_acc;
  uint8_t xi2[32]; memcpy(xi2,xi,32); xi2[0]^=1;
  r=xi_proof_prove(p2,xi2,rho,ctx,sizeof ctx-1); printf("bad witness rc=%d (want 2)\n",r); if(r!=2)fails++;
  r=xi_proof_prove(p2,xi,rho,ctx,sizeof ctx-1); if(r||!memcmp(p,p2,n)){printf("FAIL two proofs equal\n");fails++;}
  printf(fails?"FAILURES %d\n":"ALL OK\n",fails); return fails!=0;
}
