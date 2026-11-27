/* Stock-verifier judge for the N1 PoC: links the UNMODIFIED LaZer and
 * mixed_proof.c of the version under test.
 * usage: verify_main <stmt-in> <proof-in>   (exit 0 = ACCEPT)
 */
#include <stdio.h>
#include <stdlib.h>
#include "mixed_proof.h"

int main(int argc,char **argv){
  if(argc!=3){ fprintf(stderr,"usage: verify_main <stmt> <proof>\n"); return 2; }
  static xds_cpq_statement st; static uint8_t proof[XDS_CPQ_MAX_PROOF];
  FILE *f=fopen(argv[1],"rb"); if(!f||fread(&st,sizeof st,1,f)!=1){ fprintf(stderr,"bad stmt\n"); return 2; } fclose(f);
  f=fopen(argv[2],"rb"); if(!f){ fprintf(stderr,"bad proof\n"); return 2; }
  size_t n=fread(proof,1,sizeof proof,f); fclose(f);
  xds_cpq_result r=xds_cpq_verify(&st,proof,n);
  printf("stock verifier: %s (code %d, %zu-byte proof, %u-in/%u-out, fee %llu)\n",
         r==XDS_CPQ_OK?"ACCEPT":"REJECT",(int)r,n,st.input_count,st.output_count,(unsigned long long)st.fee);
  return r==XDS_CPQ_OK?0:1;
}
