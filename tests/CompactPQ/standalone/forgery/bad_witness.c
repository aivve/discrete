/* Bad-witness negatives (2026-09-30 second opinion F7 / G-list item 6).
 * Linked against the cheating prover copy: with CPQ_CHEAT set, the prover's
 * own witness checks (witness_bits: binary amounts, mask norms, carry; and the
 * A*w + t == 0 mod p pre-check) are skipped, so it proves whatever it is given.
 * The stock verifier must never accept such a proof.
 *
 * Modes (2 hidden inputs, <outs> hidden outputs; outs 2 = native, 4 = tier6):
 *   honest     control, must be accepted
 *   unbalanced one output amount +1: the openings are valid but the hidden
 *              amounts do not balance (nonzero terminal carry)
 *   overnorm   one mask with every coefficient +-2 (l2^2 = 3072 > 2401),
 *              committed correctly to that over-norm mask
 *   wrongopen  one commitment opened to amount+1 with the original mask
 * Non-binary amount bits cannot be expressed through the witness API
 * (amounts are integers, bits are taken from them) and are not covered here.
 *
 * usage: bad_witness <mode> <outs> <stmt-out> <proof-out>
 * exit 0 and files written: a proof was produced (the judge must reject it);
 * exit 1: the prover itself produced nothing (also an acceptable outcome).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mixed_proof.h"
#include "commitment_matrix.h"

static uint64_t sm_state;
static uint64_t sm_next(void){ uint64_t z=(sm_state+=0x9E3779B97F4A7C15ULL); z=(z^(z>>30))*0xBF58476D1CE4E5B9ULL; z=(z^(z>>27))*0x94D049BB133111EBULL; return z^(z>>31); }
static void gen_mask(int16_t *mask, uint64_t seed){
  sm_state=seed;
  for(int i=0;i<XDS_CPQ_MASK_COEFFS;i++){ uint64_t r=sm_next()%4; mask[i]=(r==0)?-1:(r==1)?1:0; }
}
/* The commitment, computed without xds_cpq_commit's mask-norm check: the same
 * 3 x 13 negacyclic product over Z_12289, packed 14 bits per coefficient. */
static void raw_commit(uint64_t amount,const int16_t *mask,uint8_t out[336]){
  unsigned off=0,bits=0; uint32_t acc=0; int64_t sums[64];
  memset(out,0,336);
  for(unsigned r=0;r<3;r++){
    memset(sums,0,sizeof sums);
    for(unsigned col=0;col<13;col++) for(unsigned i=0;i<64;i++) for(unsigned j=0;j<64;j++){
      int64_t b=col?mask[(col-1)*64+j]:(int64_t)((amount>>j)&1);
      int64_t p=(int64_t)xds_matrix[r][col*64+i]*b;
      sums[(i+j)%64]+=(i+j<64)?p:-p;
    }
    for(unsigned i=0;i<64;i++){
      unsigned x=(unsigned)((sums[i]%12289+12289)%12289); acc|=x<<bits; bits+=14;
      while(bits>=8){ out[off++]=(uint8_t)acc; acc>>=8; bits-=8; }
    }
  }
}
int main(int argc,char**argv){
  if(argc!=5){ fprintf(stderr,"usage: bad_witness <mode> <outs> <stmt> <proof>\n"); return 2; }
  const char *mode=argv[1]; int outs=atoi(argv[2]);
  static xds_cpq_statement st; static xds_cpq_witness w;
  memset(&st,0,sizeof st); memset(&w,0,sizeof w);
  for(int i=0;i<32;i++) st.prefix_hash[i]=(uint8_t)(0x50+i);
  st.input_count=2; st.output_count=(uint8_t)outs; st.fee=100;
  uint64_t amts[XDS_CPQ_MAX_NOTES]={0}; amts[0]=70000; amts[1]=30000; uint64_t sum=0;
  for(int k=0;k<outs-1;k++){ amts[2+k]=1000ULL*(k+3); sum+=amts[2+k]; }
  amts[2+outs-1]=amts[0]+amts[1]-st.fee-sum;
  const int victim=2; /* first output slot */
  for(int n=0;n<2+outs;n++){
    w.amounts[n]=amts[n]; gen_mask(w.masks[n],0xBAD0+n*7919);
    if(!strcmp(mode,"overnorm") && n==victim) for(int i=0;i<XDS_CPQ_MASK_COEFFS;i++) w.masks[n][i]=(int16_t)((i&1)?2:-2);
    if(!strcmp(mode,"unbalanced") && n==victim) w.amounts[n]+=1;
    raw_commit(w.amounts[n],w.masks[n],st.commitments[n]);
    if(!strcmp(mode,"wrongopen") && n==victim) raw_commit(w.amounts[n]+1,w.masks[n],st.commitments[n]);
  }
  if(strcmp(mode,"honest") && strcmp(mode,"unbalanced") && strcmp(mode,"overnorm") && strcmp(mode,"wrongopen")){
    fprintf(stderr,"bad mode\n"); return 2;
  }
  uint8_t coins[32]; for(int i=0;i<32;i++) coins[i]=(uint8_t)(7*i+1);
  static uint8_t proof[XDS_CPQ_MAX_PROOF]; size_t size=0;
  xds_cpq_result r=xds_cpq_prove(&st,&w,coins,proof,sizeof proof,&size);
  printf("bad-witness %s 2-in/%d-out: prove %d\n",mode,outs,(int)r);
  if(r!=XDS_CPQ_OK) return 1;
  FILE *f=fopen(argv[3],"wb"); fwrite(&st,sizeof st,1,f); fclose(f);
  f=fopen(argv[4],"wb"); fwrite(proof,1,size,f); fclose(f);
  return 0;
}
