#include "mixed_proof.h"
#include "lazer.h"
#include "mixed_params.h"
#include "shape1_param.h"
#include "shape2_param.h"
#include "shape3_param.h"
#include "profile3_matrix.h"
#if !defined(_WIN32) || defined(__CYGWIN__)
#include <pthread.h>
#endif
#include <mpfr.h>
#include <string.h>

enum { Q=12289, DEG=64 };
_Static_assert(sizeof(limb_t)==8 && sizeof(size_t)==8,
               "The compact backend requires 64-bit limbs and pointers");
/* Implemented using the Core's SHA3-256 wrapper. */
void xds_cpq_hash(const uint8_t *,size_t,uint8_t[32]);
#ifdef _OS_WINDOWS
static INIT_ONCE initialized=INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK initialize(PINIT_ONCE once, PVOID parameter, PVOID *context) {
  (void)once; (void)parameter; (void)context; lazer_init(); return TRUE;
}
static int initialize_once(void) {
  return InitOnceExecuteOnce(&initialized, initialize, NULL, NULL) != 0;
}
#else
static pthread_once_t initialized=PTHREAD_ONCE_INIT;
static void initialize(void) { lazer_init(); }
static int initialize_once(void) { return pthread_once(&initialized,initialize)==0; }
#endif
static void pc(poly_ptr p,unsigned i,int64_t x) { int_set_i64(poly_get_coeff(p,i),x); }
static void mc(polymat_t a,unsigned r,unsigned c,int64_t x) { pc(polymat_get_elem(a,r,c),0,x); }
static int active(const xds_cpq_statement *s,unsigned n) {
  return n<2 ? n<s->input_count : n-2<s->output_count;
}
/* A public shape selects both the relation and its pinned parameter set.
 * Inactive slots remain in the API/domain but occupy no secret coordinates.
 * Four active notes retain the exact baseline layout and parameter header.
 */
typedef struct {
  unsigned notes,nbin,rows,cols,index[4];
  lin_params_srcptr params;
} proof_layout;
static proof_layout layout_for(const xds_cpq_statement *s) {
  proof_layout l={0};
  for(unsigned n=0;n<4;n++) {
    l.index[n]=4; /* sentinel: inactive positions must never be indexed */
    if(active(s,n)) l.index[n]=l.notes++;
  }
  l.nbin=l.notes+6;l.rows=3*l.notes+2;l.cols=13*l.notes+6;
  switch(l.notes) {
    case 1:l.params=shape1_param;break;
    case 2:l.params=shape2_param;break;
    case 3:l.params=shape3_param;break;
    default:l.params=mixed_param;break;
  }
  return l;
}
static int zero_bytes(const void *data,size_t n) {
  const uint8_t *p=data; unsigned v=0; for(size_t i=0;i<n;i++) v|=p[i]; return v==0;
}
static int commitment_valid(const uint8_t c[336]) {
  unsigned bit=0;
  for(unsigned i=0;i<192;i++) {
    unsigned x=0;
    for(unsigned k=0;k<14;k++,bit++) x|=((c[bit/8]>>(bit%8))&1U)<<k;
    if(x>=Q) return 0;
  }
  return 1;
}
static int valid_statement(const xds_cpq_statement *s) {
  if(!s || s->input_count>2 || s->output_count>2 || !(s->input_count+s->output_count)) return 0;
  for(unsigned n=0;n<4;n++) {
    if(!active(s,n) && !zero_bytes(s->commitments[n],336)) return 0;
    if(!commitment_valid(s->commitments[n])) return 0;
  }
  return 1;
}
static int mask_valid(const int16_t *mask) {
  unsigned norm=0;
  for(unsigned j=0;j<768;j++) {
    int x=mask[j]; if(x < -2 || x > 2) return 0; norm+=(unsigned)(x*x);
  }
  return norm<=2401;
}
xds_cpq_result xds_cpq_commit(uint64_t amount,const int16_t *mask,size_t count,uint8_t *out,size_t size) {
  if(!mask || !out || count!=768 || size!=336) return XDS_CPQ_ARGUMENT;
  if(!mask_valid(mask)) return XDS_CPQ_WITNESS;
  uint8_t result[336]; size_t off=0; unsigned bits=0; uint32_t acc=0;
  int64_t sums[64];
  for(unsigned r=0;r<3;r++) {
    memset(sums,0,sizeof(sums));
    for(unsigned col=0;col<13;col++) for(unsigned i=0;i<64;i++) for(unsigned j=0;j<64;j++) {
      int64_t b=col ? mask[(col-1)*64+j] : (int64_t)((amount>>j)&1);
      int64_t p=(int64_t)xds_matrix[r][col*64+i]*b;
      sums[(i+j)%64]+=(i+j<64)?p:-p;
    }
    for(unsigned i=0;i<64;i++) {
      unsigned x=(unsigned)((sums[i]%Q+Q)%Q); acc|=x<<bits; bits+=14;
      while(bits>=8) { result[off++]=(uint8_t)acc; acc>>=8; bits-=8; }
    }
  }
  memcpy(out,result,sizeof(result)); bytes_clear((uint8_t *)sums,sizeof(sums));
  return XDS_CPQ_OK;
}
static void domain(const xds_cpq_statement *s,uint8_t out[32]) {
  static const uint8_t tag[]="XDS-COMPACT-PQ-MIXED-B49-3x13-4NOTE-v1";
  uint8_t buf[sizeof(tag)+32+2+24+1344]; size_t pos=0;
  memcpy(buf,tag,sizeof(tag));pos+=sizeof(tag);
  memcpy(buf+pos,s->prefix_hash,32);pos+=32;
  buf[pos++]=s->input_count;buf[pos++]=s->output_count;
  uint64_t values[3]={s->public_in,s->public_out,s->fee};
  for(unsigned j=0;j<3;j++) for(unsigned k=0;k<8;k++) buf[pos++]=(uint8_t)(values[j]>>(8*k));
  memcpy(buf+pos,s->commitments,1344);pos+=1344;
  if(s->input_count+s->output_count==4) {
    xds_cpq_hash(buf,pos,out);
  } else {
    /* A separate research domain prevents interpreting a shortened proof as
       the original four-position protocol. This is not a deployed wire suite. */
    uint8_t separated[sizeof(buf)+20];
    static const uint8_t shape_tag[20]="XDS-CPQ-SHAPED-v1";
    memcpy(separated,shape_tag,sizeof(shape_tag));
    memcpy(separated+sizeof(shape_tag),buf,pos);
    xds_cpq_hash(separated,pos+sizeof(shape_tag),out);
  }
}
static void statement(polymat_t a,polyvec_t t,polyring_t ring,
                      const xds_cpq_statement *s,const proof_layout *l) {
  polymat_t ck;polymat_alloc(ck,ring,3,13);xds_set_matrix(ck);
  const unsigned balance=3*l->notes,terminal=balance+1;
  for(unsigned n=0;n<4;n++) if(active(s,n)) {
    const unsigned j=l->index[n];unsigned bit=0;
    for(unsigned r=0;r<3;r++) {
      poly_set(polymat_get_elem(a,j*3+r,j),polymat_get_elem(ck,r,0));
      for(unsigned k=0;k<12;k++)
        poly_set(polymat_get_elem(a,j*3+r,l->nbin+j*12+k),polymat_get_elem(ck,r,k+1));
      for(unsigned i=0;i<64;i++) {
        unsigned x=0;
        for(unsigned k=0;k<14;k++,bit++)x|=((s->commitments[n][bit/8]>>(bit%8))&1U)<<k;
        pc(polyvec_get_elem(t,j*3+r),i,-(int64_t)x);
      }
    }
    mc(a,balance,j,n<2?1:-1);
  }
  polymat_free(ck);
  /* Keep the same [-4,3] carry alphabet for EVERY shape; no narrowed carry
     assumption is made for mixed public funding or withdrawals. */
  const int weights[3]={1,2,-4};
  for(unsigned k=0;k<3;k++) {
    mc(a,balance,l->notes+k,-2*weights[k]);
    pc(polymat_get_elem(a,balance,l->notes+k),1,weights[k]);
    pc(polymat_get_elem(a,terminal,l->notes+k),1,1<<k);
    mc(a,terminal,l->notes+3+k,-(1<<k));
  }
  for(unsigned i=0;i<64;i++) pc(polyvec_get_elem(t,balance),i,
    (int)((s->public_in>>i)&1)-(int)((s->public_out>>i)&1)-(int)((s->fee>>i)&1));
}
static int witness_bits(polyvec_t w,const xds_cpq_statement *s,
                        const xds_cpq_witness *v,const proof_layout *l) {
  for(unsigned n=0;n<4;n++) {
    if(!active(s,n)) {
      if(v->amounts[n] || !zero_bytes(v->masks[n],sizeof(v->masks[n]))) return 0;
      continue;
    }
    if(!mask_valid(v->masks[n])) return 0;
    const unsigned j=l->index[n];
    for(unsigned i=0;i<64;i++)pc(polyvec_get_elem(w,j),i,(v->amounts[n]>>i)&1);
    for(unsigned k=0;k<12;k++)for(unsigned i=0;i<64;i++)
      pc(polyvec_get_elem(w,l->nbin+j*12+k),i,v->masks[n][k*64+i]);
  }
  int carry=0;
  for(unsigned i=0;i<64;i++) {
    int n=carry+(int)((s->public_in>>i)&1)-(int)((s->public_out>>i)&1)-(int)((s->fee>>i)&1);
    for(unsigned j=0;j<4;j++)if(active(s,j))n+=(j<2?1:-1)*(int)((v->amounts[j]>>i)&1);
    if(n%2)return 0;
    carry=n/2;if(carry < -4 || carry > 3)return 0;
    unsigned vbit=carry<0,positive=(unsigned)(carry+4*(int)vbit);
    unsigned bits[3]={positive&1U,(positive>>1)&1U,vbit};
    for(unsigned k=0;k<3;k++) {
      pc(polyvec_get_elem(w,l->notes+k),i,bits[k]);
      if(i<63)pc(polyvec_get_elem(w,l->notes+3+k),i+1,bits[k]);
    }
  }
  return carry==0;
}
/* Per-call state; initialization is serialized, proof state is never shared. */
#define ALLOC_STATEMENT() \
  const proof_layout l=layout_for(s); \
  INT_T(p,1);INT_T(z,1);INT_T(inv2,1); \
  int_set_i64(p,Q);int_set_zero(z);int_set_i64(inv2,6145); \
  polyring_t ring={{p,64,14,6,moduli_d64,1,z,NULL,inv2}}; \
  polymat_t a;polyvec_t t;polymat_alloc(a,ring,l.rows,l.cols);polymat_set_zero(a); \
  polyvec_alloc(t,ring,l.rows);polyvec_set_zero(t);statement(a,t,ring,s,&l)

xds_cpq_result xds_cpq_verify(const xds_cpq_statement *s,const uint8_t *proof,size_t size) {
  if(!proof || !size || size>XDS_CPQ_MAX_PROOF) return XDS_CPQ_ARGUMENT;
  if(!valid_statement(s)) return XDS_CPQ_STATEMENT;
  if(!mpfr_buildopt_tls_p()) return XDS_CPQ_UNSUPPORTED;
  if(!initialize_once()) return XDS_CPQ_UNSUPPORTED;
  ALLOC_STATEMENT();uint8_t pp[32];domain(s,pp);
  polymat_redc(a,a);polyvec_redc(t,t);
  lin_verifier_state_t v;lin_verifier_init(v,pp,l.params);lin_verifier_set_statement(v,a,t);
  size_t consumed=0;int accepted=lin_verifier_verify_bounded(v,proof,size,&consumed);
  lin_verifier_clear(v);polymat_free(a);polyvec_free(t);
  return accepted && consumed==size ? XDS_CPQ_OK : XDS_CPQ_INVALID_PROOF;
}
xds_cpq_result xds_cpq_prove(const xds_cpq_statement *s,const xds_cpq_witness *v,
  const uint8_t coins[32],uint8_t *proof,size_t capacity,size_t *size) {
  if(size) *size=0;
  if(!v || !coins || !proof || !size || !capacity || capacity>XDS_CPQ_MAX_PROOF) return XDS_CPQ_ARGUMENT;
  if(!valid_statement(s)) return XDS_CPQ_STATEMENT;
  if(!mpfr_buildopt_tls_p()) return XDS_CPQ_UNSUPPORTED;
  if(!initialize_once()) return XDS_CPQ_UNSUPPORTED;
  ALLOC_STATEMENT();polyvec_t w,aw,zero;
  polyvec_alloc(w,ring,l.cols);polyvec_set_zero(w);polyvec_alloc(aw,ring,l.rows);
  polyvec_alloc(zero,ring,l.rows);polyvec_set_zero(zero);
  xds_cpq_result result=XDS_CPQ_WITNESS;
  if(witness_bits(w,s,v,&l)) {
    polyvec_mul(aw,a,w);polyvec_add(aw,aw,t,0);polyvec_redp(aw,aw);
    if(polyvec_eq(aw,zero)) {
      uint8_t pp[32];domain(s,pp);polymat_redc(a,a);polyvec_redc(t,t);
      lin_prover_state_t pstate;lin_prover_init(pstate,pp,l.params);
      lin_prover_set_statement(pstate,a,t);lin_prover_set_witness(pstate,w);
      result=lin_prover_prove_bounded(pstate,proof,capacity,size,coins)?XDS_CPQ_OK:XDS_CPQ_CAPACITY;
      lin_prover_clear(pstate);
      /* MPFR retains thread-local constant caches unless explicitly released.
         Free only this thread's cache after all temporary MPFR values cleared. */
      mpfr_free_cache2(MPFR_FREE_LOCAL_CACHE);
    }
  }
  polyvec_set_zero(w);polyvec_free(w);polyvec_free(aw);polyvec_free(zero);polyvec_free(t);polymat_free(a);
  if(result!=XDS_CPQ_OK) { bytes_clear(proof,capacity);*size=0; }
  return result;
}
