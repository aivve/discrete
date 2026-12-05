#include "mixed_proof.h"
#include "lazer.h"
#include "mixed_params.h"
#include "shape1_param.h"
#include "shape2_param.h"
#include "shape3_param.h"
#include "tier6_param.h"
#include "tier10_param.h"
#include "tier18_param.h"
#include "tier34_param.h"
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
  return n<XDS_CPQ_MAX_INPUTS ? n<s->input_count
                              : n-XDS_CPQ_MAX_INPUTS<s->output_count;
}
/* A public shape selects both the relation and its pinned parameter set.
 * Inactive slots remain in the API/domain but occupy no secret coordinates.
 * Four active notes retain the exact baseline layout and parameter header.
 *
 * Multi-output tiers (design spike, docs/COMPACT-PQ-HARDENING.md): above
 * the native sets, parameter sets exist per tier capacity (6/10/18/34
 * notes). A statement whose active count falls below its tier capacity is
 * padded inside the relation: the missing notes enter with the zero
 * commitment / zero amount / zero mask the API already mandates for
 * inactive slots (commit(0, zero mask) is the zero commitment), so rnotes
 * -- the note count the relation is built for -- is the tier capacity,
 * not the active count. Tier relations widen the balance-row carry to
 * K = 6 (alphabet [-64,63], 7 carry polys + 7 shifted, nbin = notes+14);
 * the native sets keep K = 2 ([-4,3], nbin = notes+6) and their exact
 * baseline layout, so native proofs are unchanged. All four tier
 * headers (6/10/18/34) have landed; an active count above the largest
 * tier would leave params NULL and the entry points return
 * XDS_CPQ_UNSUPPORTED (unreachable while the API caps notes at 34).
 */
typedef struct {
  unsigned notes,rnotes,nbin,rows,cols,carry_k,wslots;
  unsigned index[XDS_CPQ_MAX_NOTES];
  lin_params_srcptr params;
} proof_layout;
/* Whether the native K = 2 carry alphabet [-4,3] closes for this public
 * shape. Per bit the fresh sum ranges over
 * [-(outputs + [public_out>0] + [fee>0]), inputs + [public_in>0]], and every
 * carry reachable from 0 must stay inside the alphabet. Among native shapes
 * only (0 hidden in, 4 hidden out, public out, fee) fails (independent review
 * F3, 2026-11-27: honest proving returned XDS_CPQ_WITNESS). Such statements
 * use the tier6 set, whose K = 6 closes every shape. Public data only, so
 * prover and verifier pick the same layout. */
static int native_carry_closes(const xds_cpq_statement *s) {
  const int smin=-(int)s->output_count-(s->public_out!=0)-(s->fee!=0);
  const int smax=(int)s->input_count+(s->public_in!=0);
  int reach[8]={0},changed=1; reach[4]=1; /* reach[c+4] for c in [-4,3] */
  while(changed) {
    changed=0;
    for(int c=-4;c<=3;c++) if(reach[c+4]) for(int x=smin;x<=smax;x++) {
      if((c+x)&1) continue;
      const int n=(c+x)/2; /* exact: c+x is even */
      if(n<-4 || n>3) return 0;
      if(!reach[n+4]) { reach[n+4]=1; changed=1; }
    }
  }
  return 1;
}
static proof_layout layout_for(const xds_cpq_statement *s) {
  proof_layout l={0};
  unsigned j=0;
  for(unsigned n=0;n<XDS_CPQ_MAX_NOTES;n++) {
    l.index[n]=~0u; /* sentinel: inactive positions must never be indexed */
    if(active(s,n)) l.index[n]=j++;
  }
  l.notes=j;
  if(l.notes<=4 && native_carry_closes(s)) {
    l.rnotes=l.notes; l.carry_k=2; l.wslots=4;
    l.nbin=l.notes+6;
    switch(l.notes) {
      case 1:l.params=shape1_param;break;
      case 2:l.params=shape2_param;break;
      case 3:l.params=shape3_param;break;
      default:l.params=mixed_param;break;
    }
  } else {
    l.carry_k=6; l.wslots=XDS_CPQ_MAX_NOTES;
    if(l.notes<=6) { l.rnotes=6; l.params=tier6_param; }
    else if(l.notes<=10) { l.rnotes=10; l.params=tier10_param; }
    else if(l.notes<=18) { l.rnotes=18; l.params=tier18_param; }
    else { l.rnotes=34; l.params=tier34_param; }
    if(l.rnotes) l.nbin=l.rnotes+14;
  }
  l.rows=3*l.rnotes+2; l.cols=l.nbin+12*l.rnotes;
  return l;
}
/* F-7: canonical parameter-set digest. Every defining constant of the
 * selected parameter set is serialized in struct order (big integers as
 * sign, limb count, little-endian limbs; scalars as fixed-width LE) and
 * hashed with the package hash. domain() binds the digest into the
 * transcript seed, so a proof is valid only under the exact parameter set
 * it was created for; a silent parameter change invalidates old proofs
 * instead of merely relabelling them. Pointer-array lengths come from the
 * structs themselves (Ppmodq: ring->nmoduli; n/l2Bsqr/Es/Em: tbox->Z). */
typedef struct { uint8_t buf[8192]; size_t pos; int overflow; } ser_t;
static void ser_bytes(ser_t *w,const void *p,size_t n) {
  if(w->pos+n>sizeof(w->buf)) { w->overflow=1; return; }
  memcpy(w->buf+w->pos,p,n); w->pos+=n;
}
static void ser_u32(ser_t *w,uint32_t v) {
  uint8_t b[4]; for(unsigned i=0;i<4;i++) b[i]=(uint8_t)(v>>(8*i)); ser_bytes(w,b,4);
}
static void ser_u64(ser_t *w,uint64_t v) {
  uint8_t b[8]; for(unsigned i=0;i<8;i++) b[i]=(uint8_t)(v>>(8*i)); ser_bytes(w,b,8);
}
static void ser_int(ser_t *w,int_srcptr a) {
  ser_u32(w,a->nlimbs); ser_u64(w,a->neg);
  for(unsigned i=0;i<a->nlimbs;i++) ser_u64(w,a->limbs[i]);
}
static void ser_ring(ser_t *w,polyring_srcptr r) {
  ser_int(w,r->q); ser_u32(w,r->d); ser_u32(w,r->log2q); ser_u32(w,r->log2d);
  ser_u32(w,r->nmoduli); ser_int(w,r->Pmodq);
  for(unsigned i=0;i<r->nmoduli;i++) ser_int(w,r->Ppmodq[i]);
  ser_int(w,r->inv2);
}
static void ser_dcomp(ser_t *w,dcompress_params_srcptr d) {
  ser_int(w,d->q); ser_int(w,d->qminus1); ser_int(w,d->m); ser_int(w,d->mby2);
  ser_int(w,d->gamma); ser_int(w,d->gammaby2); ser_int(w,d->pow2D); ser_int(w,d->pow2Dby2);
  ser_u32(w,d->D); ser_u32(w,(uint32_t)d->m_odd); ser_u32(w,d->log2m);
}
static void ser_abdlop(ser_t *w,abdlop_params_srcptr a) {
  ser_ring(w,a->ring); ser_dcomp(w,a->dcompress);
  ser_u32(w,a->m1); ser_u32(w,a->m2); ser_u32(w,a->l); ser_u32(w,a->lext); ser_u32(w,a->kmsis);
  ser_int(w,a->Bsqr); ser_u64(w,(uint64_t)a->nu); ser_u64(w,(uint64_t)a->omega);
  ser_u32(w,a->log2omega); ser_u64(w,a->eta);
  ser_u32(w,(uint32_t)a->rej1); ser_u32(w,a->log2stdev1); ser_int(w,a->scM1); ser_int(w,a->stdev1sqr);
  ser_u32(w,(uint32_t)a->rej2); ser_u32(w,a->log2stdev2); ser_int(w,a->scM2); ser_int(w,a->stdev2sqr);
}
static void params_digest(lin_params_srcptr params,uint8_t out[32]) {
  static const uint8_t tag[]="XDS-CPQ-PARAMSET-v2";
  ser_t w; memset(&w,0,sizeof(w)); ser_bytes(&w,tag,sizeof(tag)-1);
  const lnp_tbox_params_srcptr t=params->tbox_params;
  ser_abdlop(&w,t->tbox);
  ser_abdlop(&w,t->quad_eval->quad_eval);
  ser_abdlop(&w,t->quad_eval->quad_many);
  ser_u32(&w,t->quad_eval->lambda);
  ser_u32(&w,t->nbin); ser_u32(&w,t->nprime); ser_u32(&w,t->Z); ser_u32(&w,t->nex);
  for(unsigned i=0;i<t->Z;i++) ser_u32(&w,t->n[i]);
  ser_u32(&w,(uint32_t)t->rej3); ser_u32(&w,t->log2stdev3); ser_int(&w,t->scM3); ser_int(&w,t->stdev3sqr);
  ser_u32(&w,(uint32_t)t->rej4); ser_u32(&w,t->log2stdev4); ser_int(&w,t->scM4); ser_int(&w,t->stdev4sqr);
  ser_int(&w,t->Bz3sqr); ser_int(&w,t->Bz4);
  for(unsigned i=0;i<t->Z;i++) ser_int(&w,t->l2Bsqr[i]);
  ser_int(&w,t->inv4); ser_u64(&w,(uint64_t)t->prooflen);
  ser_u32(&w,params->dprime); ser_int(&w,params->p); ser_int(&w,params->pinv); ser_u32(&w,params->k);
  ser_u32(&w,params->ns1_indices);
  for(unsigned i=0;i<params->ns1_indices;i++) ser_u32(&w,params->s1_indices[i]);
  ser_u32(&w,params->nm_indices);
  for(unsigned i=0;i<params->nm_indices;i++) ser_u32(&w,params->m_indices[i]);
  ser_u32(&w,params->Ps_nrows);
  for(unsigned i=0;i<params->Ps_nrows;i++) ser_u32(&w,params->Ps[i]);
  for(unsigned i=0;i<t->Z;i++) {
    if(params->Es && params->Es[i]) {
      ser_u32(&w,params->Es_nrows[i]);
      for(unsigned j=0;j<params->Es_nrows[i];j++) ser_u32(&w,params->Es[i][j]);
    } else ser_u32(&w,0);
    if(params->Em && params->Em[i]) {
      ser_u32(&w,params->Em_nrows[i]);
      for(unsigned j=0;j<params->Em_nrows[i];j++) ser_u32(&w,params->Em[i][j]);
    } else ser_u32(&w,0);
  }
  /* The buffer is sized far above the serialized length of every shipped
   * set; prover and verifier run this same code, so the digest is
   * consistent even in the unreachable overflow case. */
  xds_cpq_hash(w.buf,w.pos,out);
  bytes_clear(w.buf,sizeof(w.buf));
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
  if(!s || s->input_count>XDS_CPQ_MAX_INPUTS || s->output_count>XDS_CPQ_MAX_OUTPUTS
     || !(s->input_count+s->output_count)) return 0;
  for(unsigned n=0;n<XDS_CPQ_MAX_NOTES;n++) {
    if(!active(s,n) && !zero_bytes(s->commitments[n],XDS_CPQ_COMMIT_BYTES)) return 0;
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
static void domain(const xds_cpq_statement *s,const proof_layout *l,uint8_t out[32]) {
  /* F-7: bind the exact parameter set into the transcript seed. */
  uint8_t pd[32]; params_digest(l->params,pd);
  if(l->rnotes>4) {
    /* Tier domain: a tag disjoint from both native tags, the full API
       commitment array (inactive slots are the mandated zeros, so this
       also binds the padding) and the tier parameter-set digest. */
    static const uint8_t tag[]="XDS-COMPACT-PQ-MIXED-B49-3x13-TIER-v1";
    uint8_t buf[sizeof(tag)+32+2+24+sizeof(s->commitments)+32]; size_t pos=0;
    memcpy(buf,tag,sizeof(tag));pos+=sizeof(tag);
    memcpy(buf+pos,s->prefix_hash,32);pos+=32;
    buf[pos++]=s->input_count;buf[pos++]=s->output_count;
    uint64_t values[3]={s->public_in,s->public_out,s->fee};
    for(unsigned j=0;j<3;j++) for(unsigned k=0;k<8;k++) buf[pos++]=(uint8_t)(values[j]>>(8*k));
    memcpy(buf+pos,s->commitments,sizeof(s->commitments));pos+=sizeof(s->commitments);
    memcpy(buf+pos,pd,32);pos+=32;
    xds_cpq_hash(buf,pos,out);
    bytes_clear(pd,sizeof(pd));
    return;
  }
  static const uint8_t tag[]="XDS-COMPACT-PQ-MIXED-B49-3x13-4NOTE-v2";
  uint8_t buf[sizeof(tag)+32+2+24+1344+32]; size_t pos=0;
  memcpy(buf,tag,sizeof(tag));pos+=sizeof(tag);
  memcpy(buf+pos,s->prefix_hash,32);pos+=32;
  buf[pos++]=s->input_count;buf[pos++]=s->output_count;
  uint64_t values[3]={s->public_in,s->public_out,s->fee};
  for(unsigned j=0;j<3;j++) for(unsigned k=0;k<8;k++) buf[pos++]=(uint8_t)(values[j]>>(8*k));
  memcpy(buf+pos,s->commitments,1344);pos+=1344;
  memcpy(buf+pos,pd,32);pos+=32; bytes_clear(pd,sizeof(pd));
  if(s->input_count+s->output_count==4) {
    xds_cpq_hash(buf,pos,out);
  } else {
    /* A separate research domain prevents interpreting a shortened proof as
       the original four-position protocol. This is not a deployed wire suite. */
    uint8_t separated[sizeof(buf)+20];
    static const uint8_t shape_tag[20]="XDS-CPQ-SHAPED-v2";
    memcpy(separated,shape_tag,sizeof(shape_tag));
    memcpy(separated+sizeof(shape_tag),buf,pos);
    xds_cpq_hash(separated,pos+sizeof(shape_tag),out);
  }
}
static void statement(polymat_t a,polyvec_t t,polyring_t ring,
                      const xds_cpq_statement *s,const proof_layout *l) {
  polymat_t ck;polymat_alloc(ck,ring,3,13);xds_set_matrix(ck);
  const unsigned balance=3*l->rnotes,terminal=balance+1;
  for(unsigned n=0;n<XDS_CPQ_MAX_NOTES;n++) if(active(s,n)) {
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
    mc(a,balance,j,n<XDS_CPQ_MAX_INPUTS?1:-1);
  }
  polymat_free(ck);
  /* Carry alphabet [-2^K, 2^K-1] encoded as sum_{k<K} 2^k*b_k - 2^K*b_K
     over K+1 binary polys plus their X-shifted copies (the (X-2)c term);
     the terminal row pins the final carry to zero with the unsigned
     weights 2^k. Native shapes keep K = 2 ([-4,3]) wherever that closes
     the recursion; the one native shape it does not close is routed to
     tier6 by layout_for (native_carry_closes). Tiers use K = 6 ([-64,63]): with at most 2
     inputs and 32 outputs the per-bit fresh sum ranges over [-34,3], and
     K = 6 is the smallest member of this encoding family whose alphabet
     closes the carry recursion over that range (design spike). */
  const unsigned K=l->carry_k;
  for(unsigned k=0;k<=K;k++) {
    const int weight = k<K ? (int)(1u<<k) : -(int)(1u<<K);
    mc(a,balance,l->rnotes+k,-2*weight);
    pc(polymat_get_elem(a,balance,l->rnotes+k),1,weight);
    pc(polymat_get_elem(a,terminal,l->rnotes+k),1,1<<k);
    mc(a,terminal,l->rnotes+K+1+k,-(1<<k));
  }
  for(unsigned i=0;i<64;i++) pc(polyvec_get_elem(t,balance),i,
    (int)((s->public_in>>i)&1)-(int)((s->public_out>>i)&1)-(int)((s->fee>>i)&1));
}
static int witness_bits(polyvec_t w,const xds_cpq_statement *s,
                        const xds_cpq_witness *v,const proof_layout *l) {
  for(unsigned n=0;n<XDS_CPQ_MAX_NOTES;n++) {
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
  /* Tier padding notes have no API slot: their amount/mask coordinates
     stay zero in w, which is exactly the dummy-note witness. */
  const unsigned K=l->carry_k;
  const int carry_lo=-(1<<(int)K),carry_hi=(1<<(int)K)-1;
  int carry=0;
  for(unsigned i=0;i<64;i++) {
    int n=carry+(int)((s->public_in>>i)&1)-(int)((s->public_out>>i)&1)-(int)((s->fee>>i)&1);
    for(unsigned j=0;j<XDS_CPQ_MAX_NOTES;j++)if(active(s,j))
      n+=(j<XDS_CPQ_MAX_INPUTS?1:-1)*(int)((v->amounts[j]>>i)&1);
    if(n%2)return 0;
    carry=n/2;if(carry < carry_lo || carry > carry_hi)return 0;
    unsigned vbit=carry<0,positive=(unsigned)(carry-carry_lo*(int)vbit);
    for(unsigned k=0;k<=K;k++) {
      const unsigned bit = k<K ? (positive>>k)&1U : vbit;
      pc(polyvec_get_elem(w,l->rnotes+k),i,bit);
      if(i<63)pc(polyvec_get_elem(w,l->rnotes+K+1+k),i+1,bit);
    }
  }
  return carry==0;
}
/* Per-call state; initialization is serialized, proof state is never shared.
 * The caller computes the layout first and rejects NULL params (a tier
 * whose header has not landed) before this macro runs. */
#define ALLOC_STATEMENT() \
  INT_T(p,1);INT_T(z,1);INT_T(inv2,1); \
  int_set_i64(p,Q);int_set_zero(z);int_set_i64(inv2,6145); \
  polyring_t ring={{p,64,14,6,moduli_d64,1,z,NULL,inv2}}; \
  polymat_t a;polyvec_t t;polymat_alloc(a,ring,l.rows,l.cols);polymat_set_zero(a); \
  polyvec_alloc(t,ring,l.rows);polyvec_set_zero(t);statement(a,t,ring,s,&l)

int xds_cpq_environment_ok(void) {
  return mpfr_buildopt_tls_p() && initialize_once();
}
xds_cpq_result xds_cpq_verify(const xds_cpq_statement *s,const uint8_t *proof,size_t size) {
  if(!proof || !size || size>XDS_CPQ_MAX_PROOF) return XDS_CPQ_ARGUMENT;
  if(!valid_statement(s)) return XDS_CPQ_STATEMENT;
  if(!mpfr_buildopt_tls_p()) return XDS_CPQ_UNSUPPORTED;
  if(!initialize_once()) return XDS_CPQ_UNSUPPORTED;
  const proof_layout l=layout_for(s);
  if(!l.params) return XDS_CPQ_UNSUPPORTED;
  ALLOC_STATEMENT();uint8_t pp[32];domain(s,&l,pp);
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
  const proof_layout l=layout_for(s);
  if(!l.params) return XDS_CPQ_UNSUPPORTED;
  ALLOC_STATEMENT();polyvec_t w,aw,zero;
  polyvec_alloc(w,ring,l.cols);polyvec_set_zero(w);polyvec_alloc(aw,ring,l.rows);
  polyvec_alloc(zero,ring,l.rows);polyvec_set_zero(zero);
  xds_cpq_result result=XDS_CPQ_WITNESS;
  if(witness_bits(w,s,v,&l)) {
    polyvec_mul(aw,a,w);polyvec_add(aw,aw,t,0);polyvec_redp(aw,aw);
    if(polyvec_eq(aw,zero)) {
      uint8_t pp[32];domain(s,&l,pp);polymat_redc(a,a);polyvec_redc(t,t);
      /* F-8: hedged prover coins, ML-DSA style. The caller's coins are
       * never used raw: effective coins = H(tag || coins || H(witness) ||
       * pp), where pp already binds the statement and the parameter-set
       * digest. A broken or repeating RNG alone therefore cannot reuse
       * mask randomness across distinct witnesses or statements. The
       * verifier and the proof format are unchanged. */
      uint8_t wdigest[32],hedged[32];
      {
        /* Native layouts serialize exactly the baseline 4 slots, keeping
         * native hedged coins (and proofs) byte-identical; tier layouts
         * serialize the full API slot array (wslots). */
        uint8_t wbuf[XDS_CPQ_MAX_NOTES*8+XDS_CPQ_MAX_NOTES*768*2]; size_t wp=0;
        for(unsigned n=0;n<l.wslots;n++) {
          uint64_t amt=v->amounts[n];
          for(unsigned k=0;k<8;k++) wbuf[wp++]=(uint8_t)(amt>>(8*k));
          for(unsigned j=0;j<768;j++) {
            uint16_t m=(uint16_t)v->masks[n][j];
            wbuf[wp++]=(uint8_t)m; wbuf[wp++]=(uint8_t)(m>>8);
          }
        }
        xds_cpq_hash(wbuf,wp,wdigest); bytes_clear(wbuf,sizeof(wbuf));
        static const uint8_t ctag[]="XDS-CPQ-HEDGED-COINS-v2";
        uint8_t cbuf[sizeof(ctag)-1+32+32+32]; size_t cp=0;
        memcpy(cbuf,ctag,sizeof(ctag)-1); cp+=sizeof(ctag)-1;
        memcpy(cbuf+cp,coins,32); cp+=32;
        memcpy(cbuf+cp,wdigest,32); cp+=32;
        memcpy(cbuf+cp,pp,32); cp+=32;
        xds_cpq_hash(cbuf,cp,hedged); bytes_clear(cbuf,sizeof(cbuf));
        bytes_clear(wdigest,sizeof(wdigest));
      }
      lin_prover_state_t pstate;lin_prover_init(pstate,pp,l.params);
      lin_prover_set_statement(pstate,a,t);lin_prover_set_witness(pstate,w);
      result=lin_prover_prove_bounded(pstate,proof,capacity,size,hedged)?XDS_CPQ_OK:XDS_CPQ_CAPACITY;
      bytes_clear(hedged,sizeof(hedged));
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
