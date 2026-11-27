/* N1 PoC forger: a 1-input / 1-output compact statement whose hidden
 * output is worth far more than its hidden input (value minted from
 * nothing). Commitments are honest openings of those amounts; only the
 * balance row of A w + t is false. Linked against the CHEATING prover
 * (apply_cheat.py). Writes the statement and the proof; judge them with
 * verify_main (stock build).
 * usage: forge <stmt-out> <proof-out>
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mixed_proof.h"

static uint64_t sm_state;
static uint64_t sm_next(void){ uint64_t z=(sm_state+=0x9E3779B97F4A7C15ULL); z=(z^(z>>30))*0xBF58476D1CE4E5B9ULL; z=(z^(z>>27))*0x94D049BB133111EBULL; return z^(z>>31); }
static void gen_mask(int16_t *mask, uint64_t seed){
  sm_state=seed;
  for(int i=0;i<XDS_CPQ_MASK_COEFFS;i++){ uint64_t r=sm_next()%4; mask[i]=(r==0)?-1:(r==1)?1:0; }
}

enum { IN_AMOUNT=1000ULL };
static const uint64_t OUT_AMOUNT=100000000000ULL; /* 1e9 XDS at 2 decimals */

int main(int argc,char **argv){
  if(argc!=3){ fprintf(stderr,"usage: forge <stmt-out> <proof-out>\n"); return 2; }
  static xds_cpq_statement st; static xds_cpq_witness w;
  memset(&st,0,sizeof st); memset(&w,0,sizeof w);
  for(int i=0;i<32;i++) st.prefix_hash[i]=(uint8_t)(0xA0+i);
  st.input_count=1; st.output_count=1; st.fee=100;
  w.amounts[0]=IN_AMOUNT; w.amounts[XDS_CPQ_MAX_INPUTS]=OUT_AMOUNT;
  gen_mask(w.masks[0],0x1111); gen_mask(w.masks[XDS_CPQ_MAX_INPUTS],0x2222);
  if(xds_cpq_commit(w.amounts[0],w.masks[0],768,st.commitments[0],336)!=XDS_CPQ_OK ||
     xds_cpq_commit(w.amounts[XDS_CPQ_MAX_INPUTS],w.masks[XDS_CPQ_MAX_INPUTS],768,
                    st.commitments[XDS_CPQ_MAX_INPUTS],336)!=XDS_CPQ_OK){ fprintf(stderr,"commit failed\n"); return 1; }
  uint8_t coins[32]; for(int i=0;i<32;i++) coins[i]=(uint8_t)(7*i+1);
  static uint8_t proof[XDS_CPQ_MAX_PROOF]; size_t size=0;
  xds_cpq_result r=xds_cpq_prove(&st,&w,coins,proof,sizeof proof,&size);
  printf("forge: hidden in=%llu, hidden out=%llu, fee=%llu (unbalanced by %lld); prove result=%d size=%zu\n",
         (unsigned long long)IN_AMOUNT,(unsigned long long)OUT_AMOUNT,(unsigned long long)st.fee,
         (long long)(OUT_AMOUNT+st.fee-IN_AMOUNT),(int)r,size);
  if(r!=XDS_CPQ_OK) return 1;
  FILE *f=fopen(argv[1],"wb"); fwrite(&st,sizeof st,1,f); fclose(f);
  f=fopen(argv[2],"wb"); fwrite(proof,1,size,f); fclose(f);
  return 0;
}
