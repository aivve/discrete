#include "lazer.h"
#include <stdio.h>
#include <stdlib.h>
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"check failed line %d: %s\n",__LINE__,#x);exit(1); } } while(0)
static void encode(coder_state_t s,unsigned prefix) {
  INT_T(m,2);int_set_i64(m,12289);
  INTVEC_T(u,37,2);INTVEC_T(g,33,2);INTVEC_T(h,25,2);INTVEC_T(b,1,2);
  intvec_set_zero(b);INT_T(two,2);int_set_i64(two,2);
  for(unsigned i=0;i<prefix;i++) coder_enc_urandom(s,b,two,1);
  for(unsigned i=0;i<37;i++) int_set_i64(intvec_get_elem(u,i),(i*331)%12289);
  for(unsigned i=0;i<33;i++) int_set_i64(intvec_get_elem(g,i),((int)i-16)*199);
  for(unsigned i=0;i<25;i++) int_set_i64(intvec_get_elem(h,i),(int)i-12);
  coder_enc_urandom(s,u,m,14);coder_enc_ghint(s,h);coder_enc_grandom(s,g,8);coder_enc_end(s);
}
int main(void) {
  unsigned checked=0;
  /* Fixed-width limb shifts: exercise normal binexp operations on both LP64
     and LLP64, with a bitwise reference independent of the backend shift. */
  unsigned shifts=0;
  for(unsigned sign=0;sign<2;sign++) for(unsigned shift=0;shift<=210;shift++) {
    INT_T(a,3); INT_T(b,3); uint64_t expected[3]={0,0,0};
    a->limbs[0]=UINT64_C(0xFEDCBA9876543210);
    a->limbs[1]=UINT64_C(0x0123456789ABCDEF);
    a->limbs[2]=UINT64_C(0x8011223344556677); a->neg=sign;
    for(unsigned bit=0;bit<192;bit++) if(bit+shift<192)
      expected[(bit+shift)/64] |= ((a->limbs[bit/64]>>(bit%64))&1U)<<((bit+shift)%64);
    int_lshift(b,a,shift);
    CHECK(b->neg==sign && !memcmp(b->limbs,expected,sizeof(expected)));
    int_lshift(a,a,shift);
    CHECK(a->neg==sign && !memcmp(a->limbs,expected,sizeof(expected)));shifts++;
  }
  for(unsigned prefix=0;prefix<8;prefix++) {
    uint8_t legacy[2048]={0};coder_state_t old;coder_enc_begin(old,legacy);encode(old,prefix);
    /* Legacy byte_off has historical rounding at urandom call boundaries;
       derive the actual extent with the new writer, then compare wire bytes. */
    uint8_t bounded[2048]={0};coder_state_t s;coder_enc_begin_bounded(s,bounded,sizeof(bounded));encode(s,prefix);
    CHECK(!s->failed);size_t size=coder_get_offset(s)/8;CHECK(size>0 && size<2048);
    CHECK(!memcmp(legacy,bounded,size));
    for(size_t cap=0;cap<=size;cap++) {
      uint8_t *p=malloc(cap?cap:1);CHECK(p);memset(p,0xa5,cap?cap:1);
      coder_enc_begin_bounded(s,p,cap);encode(s,prefix);
      CHECK((!s->failed)==(cap==size));
      if(cap==size) CHECK(!memcmp(p,legacy,size));
      free(p);checked++;
    }
  }
  uint8_t data[3]={7,8,9},out[4]={0};coder_state_t s;
  coder_enc_begin_bounded(s,out,4);coder_enc_bytes(s,data,3);coder_enc_end(s);
  CHECK(!s->failed && coder_get_offset(s)==32 && !memcmp(out,data,3) && out[3]==1);
  coder_enc_begin_bounded(s,NULL,8);coder_enc_end(s);CHECK(s->failed);
  INT_T(mod,1);int_set_i64(mod,5);INTVEC_T(value,1,1);int_set_i64(intvec_get_elem(value,0),4);
  coder_enc_begin_bounded(s,out,4);coder_enc_urandom(s,value,mod,2);CHECK(s->failed);
  printf("{\"encoder_capacities\":%u,\"legacy_wire_comparisons\":8,\"limb_shift_cases\":%u,\"passed\":true}\n",checked,shifts);
  return 0;
}
