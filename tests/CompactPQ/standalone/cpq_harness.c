/* Standalone qualification harness for the Compact PQ amount layer.
 * Exercises xds_cpq_commit/prove/verify without the full Core build.
 * Usage: cpq_harness prove <case> <proof-out> | verify <case> <proof-in> [tamper]
 * Cases are deterministic so prover and verifier runs agree on the statement.
 * Cases 1-9 use ternary masks; cases 10-15 are production-distribution
 * twins (uniform [-2,2], delivery.cpp's sampler). CPQ_RUN=<n> offsets
 * the mask seeds for repeated fresh-mask runs of the same case.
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

/* Production-distribution mask generator: the same sampler structure as
 * delivery.cpp's sample() -- per coefficient, 3-bit groups read LSB-first
 * from a byte stream, values v<5 accepted as v-2 (uniform in [-2,2]),
 * v>=5 redrawn; the whole 768-coefficient mask is resampled while its
 * squared norm exceeds 2401 (49^2). The stream is splitmix64 instead of
 * SHAKE256 so prover and verifier runs agree deterministically; the
 * distribution is identical. Added after the shape1 production-mask
 * regression (docs/COMPACT-PQ-HARDENING.md): the ternary gen_mask above
 * (norm^2 ~ 513) hid a bound violation that dense production masks
 * (norm^2 ~ 1430-1620) exposed. */
static uint64_t prod_word; static int prod_bits_left;
static unsigned prod_bit(void){
  if(prod_bits_left==0){ prod_word=sm_next(); prod_bits_left=64; }
  unsigned b=(unsigned)(prod_word&1ULL); prod_word>>=1; prod_bits_left--;
  return b;
}
static void gen_mask_prod(int16_t *mask, uint64_t seed){
  for(uint64_t counter=0;counter<1024;counter++){
    sm_state=seed+counter*0xD1B54A32D192ED03ULL; prod_bits_left=0;
    unsigned norm=0; int ok=1;
    for(int i=0;i<XDS_CPQ_MASK_COEFFS;i++){
      int c=0, accepted=0;
      for(int attempt=0;attempt<256;attempt++){
        unsigned v=0; for(int j=0;j<3;j++) v|=prod_bit()<<j;
        if(v<5){ c=(int)v-2; accepted=1; break; }
      }
      if(!accepted){ ok=0; break; }
      mask[i]=(int16_t)c; norm+=(unsigned)(c*c);
    }
    if(ok && norm<=2401) return;
  }
  fprintf(stderr,"prod mask sampler exhausted\n"); exit(2);
}

static void build_case(int caseno, xds_cpq_statement *st, xds_cpq_witness *w){
  memset(st,0,sizeof(*st)); memset(w,0,sizeof(*w));
  static const uint8_t ph[32]={0x42,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,
                               0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x10,0x32,0x54,0x76,0x98,0xba,0xdc,0xfe};
  memcpy(st->prefix_hash,ph,32);
  /* Production-mask cases 10-15 share statements with their ternary twins
     (10 is new: shape1 0-in/1-out, the mixed_test first case) but draw
     masks from the production distribution (gen_mask_prod). CPQ_RUN
     offsets every mask seed so a suite can repeat a case with fresh
     masks; prover and verifier read the same environment, so pairs
     agree. Default 0 reproduces the historical seeds exactly. */
  const char *run_env=getenv("CPQ_RUN");
  uint64_t run_off=(run_env?strtoull(run_env,NULL,10):0)*0x1000003ULL;
  int prod = caseno>=10 && caseno<=15;
  int base = prod ? (caseno==10 ? 10 : caseno==11 ? 2 : caseno==12 ? 3 :
                     caseno==13 ? 4 : caseno==14 ? 1 : caseno==15 ? 5 : -1)
                  : caseno;
  uint64_t amts[XDS_CPQ_MAX_NOTES]={0};
  if(base==10){ st->input_count=0; st->output_count=1; st->public_in=5100; st->fee=100;
    amts[2]=5000; }
  else if(base==1){ st->input_count=2; st->output_count=2; st->fee=100;
    amts[0]=5000; amts[1]=3000; amts[2]=7000; amts[3]=900; }
  else if(base==2){ st->input_count=1; st->output_count=0; st->public_out=1900; st->fee=100;
    amts[0]=2000; }
  else if(base==3){ st->input_count=0; st->output_count=2; st->public_in=10000; st->fee=100;
    amts[2]=6000; amts[3]=3900; }
  else if(base==4){ st->input_count=2; st->output_count=1; st->public_out=900; st->fee=100;
    amts[0]=5000; amts[1]=3000; amts[2]=7000; }
  else if(base==5){ st->input_count=2; st->output_count=4; st->fee=100;
    amts[0]=5000; amts[1]=3000; amts[2]=4000; amts[3]=2000; amts[4]=1500; amts[5]=400; }
  else if(base==6){ st->input_count=2; st->output_count=3; st->fee=100;
    amts[0]=5000; amts[1]=3000; amts[2]=4000; amts[3]=2500; amts[4]=1400; }
  else if(base==16){ /* 0 hidden in / 4 hidden out with a public output and a
       fee: the K = 2 carry does not close (independent review F3), so the
       layout routes it to tier6. Pre-fix the prover returned XDS_CPQ_WITNESS. */
    st->input_count=0; st->output_count=4; st->public_in=656002; st->public_out=7; st->fee=127;
    amts[2]=524287; amts[3]=511; amts[4]=65535; amts[5]=65535; }
  else if(base>=7 && base<=9){
    /* Tier cases: 7 = tier10 (2-in/8-out), 8 = tier18 (2-in/16-out),
       9 = tier34 (2-in/32-out, the full multi-output target). Output
       amounts follow a ramp; the last output absorbs the remainder so
       the balance is exact. */
    static const struct { int outs; uint64_t in0, in1, step; } tc[3] = {
      {8, 50000, 30000, 2000}, {16, 400000, 300000, 5000},
      {32, 4000000, 3000000, 10000} };
    const int ti=base-7;
    st->input_count=2; st->output_count=tc[ti].outs; st->fee=100;
    amts[0]=tc[ti].in0; amts[1]=tc[ti].in1;
    uint64_t sum=0;
    for(int k=0;k<tc[ti].outs-1;k++){ amts[2+k]=tc[ti].step*(uint64_t)(k+1); sum+=amts[2+k]; }
    amts[2+tc[ti].outs-1]=tc[ti].in0+tc[ti].in1-st->fee-sum;
  }
  else { fprintf(stderr,"bad case\n"); exit(2); }
  for(int n=0;n<XDS_CPQ_MAX_NOTES;n++){
    int active = (n<XDS_CPQ_MAX_INPUTS) ? (n < st->input_count)
                                        : (n-XDS_CPQ_MAX_INPUTS < st->output_count);
    if(!active) continue;
    w->amounts[n]=amts[n];
    if(prod) gen_mask_prod(w->masks[n], 0xC0FFEE + n*7919 + run_off);
    else gen_mask(w->masks[n], 0xC0FFEE + n*7919 + run_off);
    if(xds_cpq_commit(amts[n], w->masks[n], XDS_CPQ_MASK_COEFFS, st->commitments[n], XDS_CPQ_COMMIT_BYTES)!=XDS_CPQ_OK){
      fprintf(stderr,"commit failed slot %d\n", n); exit(2);
    }
  }
}

int main(int argc,char**argv){
  if(argc<4){ fprintf(stderr,"usage: %s prove|verify <case> <file> [mode]\n",argv[0]); return 2; }
  int caseno=atoi(argv[2]);
  xds_cpq_statement st; xds_cpq_witness w; build_case(caseno,&st,&w);
  static uint8_t proof[XDS_CPQ_MAX_PROOF];
  if(!strcmp(argv[1],"prove")){
    /* optional argv[4]: coin seed byte (default 0xA0) for size-variation
       and hedging sanity checks */
    unsigned seed = argc>4 ? (unsigned)strtoul(argv[4],NULL,0) : 0xA0u;
    uint8_t coins[32]; for(int i=0;i<32;i++) coins[i]=(uint8_t)(seed+i);
    size_t psz=0;
    xds_cpq_result r=xds_cpq_prove(&st,&w,coins,proof,sizeof(proof),&psz);
    if(r!=XDS_CPQ_OK){ printf("PROVE_FAIL rc=%d\n",(int)r); return 1; }
    FILE*f=fopen(argv[3],"wb"); fwrite(proof,1,psz,f); fclose(f);
    printf("PROVE_OK size=%zu\n",psz); return 0;
  }
  if(!strcmp(argv[1],"verify")){
    FILE*f=fopen(argv[3],"rb"); if(!f){ printf("NOFILE\n"); return 2; }
    size_t psz=fread(proof,1,sizeof(proof),f); fclose(f);
    const char* mode = argc>4 ? argv[4] : "plain";
    if(!strcmp(mode,"tamper")){ proof[psz/2]^=0x01; }
    if(!strcmp(mode,"fee")){ st.fee+=1; }
    if(!strcmp(mode,"trunc")){ psz-=1; }
    /* F-5 malicious-prover negative tests. Every mode below must REJECT. */
    if(!strcmp(mode,"swap")){ /* exchange the two halves of the proof */
      size_t half=psz/2;
      for(size_t i=0;i<half;i++){ uint8_t t=proof[i]; proof[i]=proof[psz-half+i]; proof[psz-half+i]=t; }
    }
    if(!strcmp(mode,"dup")){ /* duplicate an early component over a later one */
      memcpy(proof+psz/2, proof, psz/4);
    }
    if(!strcmp(mode,"wamt")){ /* statement commitment re-encoded for amount+1,
                                 proof left for the original amount */
      int slot=-1;
      for(int n=XDS_CPQ_MAX_NOTES-1;n>=0;n--){ int active=(n<XDS_CPQ_MAX_INPUTS)?(n<st.input_count):(n-XDS_CPQ_MAX_INPUTS<st.output_count); if(active) slot=n; }
      if(slot<0){ printf("NOCASE\n"); return 2; }
      if(xds_cpq_commit(w.amounts[slot]+1, w.masks[slot], XDS_CPQ_MASK_COEFFS,
                        st.commitments[slot], XDS_CPQ_COMMIT_BYTES)!=XDS_CPQ_OK){
        printf("COMMIT_FAIL\n"); return 2; }
    }
    if(!strncmp(mode,"cross",5)){ /* verify this proof under another case's
                                     statement (cross-shape replay) */
      int other=atoi(mode+5);
      if(other<1 || other>15){ printf("BADMODE\n"); return 2; }
      build_case(other,&st,&w);
    }
    xds_cpq_result r=xds_cpq_verify(&st,proof,psz);
    printf("VERIFY_%s rc=%d\n", r==XDS_CPQ_OK?"ACCEPT":"REJECT", (int)r);
    return r==XDS_CPQ_OK?0:1;
  }
  return 2;
}
