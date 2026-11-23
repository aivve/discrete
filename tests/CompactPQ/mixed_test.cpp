#include "mixed_proof.h"
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <future>
#include <vector>
#include "mixed_vectors.h"
#include "fixture_io.h"
#define CHECK(x) do { if(!(x)) { std::fprintf(stderr,"check failed line %d: %s\n",__LINE__,#x);std::exit(1); } } while(0)
using Values=std::array<uint64_t,4>;
extern "C" void xds_cpq_hash(const uint8_t *,size_t,uint8_t[32]);
static uint64_t state=0x9576631403857021ULL;
static uint64_t next() { state^=state<<13;state^=state>>7;state^=state<<17;return state; }
static unsigned completed=0, checks=0;static size_t minimum=SIZE_MAX,maximum=0;
static void run(unsigned ni,unsigned no,uint64_t pi,uint64_t po,uint64_t fee,Values amounts,bool boundary=false) {
  xds_cpq_statement s{};s.input_count=ni;s.output_count=no;s.public_in=pi;s.public_out=po;s.fee=fee;
  for(auto &x:s.prefix_hash) x=uint8_t(next());
  xds_cpq_witness w{};
  for(unsigned n=0;n<4;n++) if(n<2?n<ni:n-2<no) {
    w.amounts[n]=amounts[n];
    for(auto &m:w.masks[n]) m=int16_t(int(next()%5)-2);
    CHECK(xds_cpq_commit(w.amounts[n],w.masks[n],768,s.commitments[n],336)==XDS_CPQ_OK);
  }
  std::array<uint8_t,32> coins{};for(auto &c:coins)c=uint8_t(next());
  std::vector<uint8_t> proof(XDS_CPQ_MAX_PROOF);size_t size=999;
  CHECK(xds_cpq_prove(&s,&w,coins.data(),proof.data(),proof.size(),&size)==XDS_CPQ_OK);
  CHECK(size>0 && size<=proof.size());proof.resize(size);
  CHECK(xds_cpq_verify(&s,proof.data(),proof.size())==XDS_CPQ_OK);checks++;
  auto changed=s;changed.fee^=1;
  CHECK(xds_cpq_verify(&changed,proof.data(),size)==XDS_CPQ_INVALID_PROOF);checks++;
  changed=s;changed.public_in^=1;
  CHECK(xds_cpq_verify(&changed,proof.data(),size)==XDS_CPQ_INVALID_PROOF);checks++;
  changed=s;changed.public_out^=1;
  CHECK(xds_cpq_verify(&changed,proof.data(),size)==XDS_CPQ_INVALID_PROOF);checks++;
  changed=s;changed.prefix_hash[0]^=1;
  CHECK(xds_cpq_verify(&changed,proof.data(),size)==XDS_CPQ_INVALID_PROOF);checks++;
  CHECK(xds_cpq_verify(&s,proof.data(),size-1)==XDS_CPQ_INVALID_PROOF);checks++;
  proof.push_back(0);CHECK(xds_cpq_verify(&s,proof.data(),proof.size())==XDS_CPQ_INVALID_PROOF);proof.pop_back();checks++;
  if(boundary) {
    std::vector<uint8_t> repeated(XDS_CPQ_MAX_PROOF);size_t repeated_size=0;
    CHECK(xds_cpq_prove(&s,&w,coins.data(),repeated.data(),repeated.size(),&repeated_size)==XDS_CPQ_OK);
    std::fprintf(stderr,"deterministic repeated lengths %zu %zu\n",size,repeated_size);
    CHECK(repeated_size==size && !std::memcmp(repeated.data(),proof.data(),size));
    std::vector<uint8_t> exact(size);size_t retry=0;
    CHECK(xds_cpq_prove(&s,&w,coins.data(),exact.data(),exact.size(),&retry)==XDS_CPQ_OK);
    CHECK(retry==size && exact==proof);checks++;
    exact.resize(size-1);retry=777;
    CHECK(xds_cpq_prove(&s,&w,coins.data(),exact.data(),exact.size(),&retry)==XDS_CPQ_CAPACITY && retry==0);
    for(auto c:exact) CHECK(!c);checks++;
    for(size_t cap: {size_t(1),size_t(17)}) {
      std::vector<uint8_t> small(cap);retry=777;
      CHECK(xds_cpq_prove(&s,&w,coins.data(),small.data(),small.size(),&retry)==XDS_CPQ_CAPACITY && retry==0);checks++;
    }
    std::vector<std::future<xds_cpq_result>> jobs;
    for(unsigned i=0;i<4;i++)jobs.push_back(std::async(std::launch::async,[&]{return xds_cpq_verify(&s,proof.data(),size);}));
    for(auto &j:jobs)CHECK(j.get()==XDS_CPQ_OK);checks+=4;
    std::vector<std::future<std::vector<uint8_t>>> proving;
    for(unsigned i=0;i<4;i++)proving.push_back(std::async(std::launch::async,[&]{
      std::vector<uint8_t> out(XDS_CPQ_MAX_PROOF);size_t n=0;
      CHECK(xds_cpq_prove(&s,&w,coins.data(),out.data(),out.size(),&n)==XDS_CPQ_OK);
      out.resize(n);return out;
    }));
    for(auto &j:proving)CHECK(j.get()==proof);checks+=4;
  }
  CHECK(xds_cpq_verify(&s,proof.data(),size)==XDS_CPQ_OK);checks++;
  minimum=std::min(minimum,size);maximum=std::max(maximum,size);completed++;
  uint8_t digest[32];xds_cpq_hash(proof.data(),size,digest);char hex[65]={0};
  for(unsigned i=0;i<32;i++)std::snprintf(hex+2*i,3,"%02x",digest[i]);
  CHECK(completed<=sizeof(compactProofVectors)/sizeof(compactProofVectors[0]));
  const auto& expected=compactProofVectors[completed-1];
  if(ni+no==4) { CHECK(size==expected.size && !std::strcmp(hex,expected.sha3));checks++; }
  save_fixture(completed,s,proof);
  std::printf("{\"inputs\":%u,\"outputs\":%u,\"proof_bytes\":%zu,\"proof_sha3\":\"%s\",\"passed\":true}\n",ni,no,size,hex);std::fflush(stdout);
}
int main() {
  // All eight allowed hidden-note count pairs, with public funding or withdrawal.
  for(unsigned ni=0;ni<=2;ni++)for(unsigned no=0;no<=2;no++) if(ni+no) {
    Values a{};uint64_t si=0,so=0;
    for(unsigned n=0;n<ni;n++)si+=(a[n]=70+20*n);
    for(unsigned n=0;n<no;n++)so+=(a[2+n]=37+30*n);
    run(ni,no,1000,1000+si-so-1,1,a,ni==2&&no==2);
  }
  constexpr uint64_t M=UINT64_MAX;
  run(0,2,M,0,1,{0,0,M-2,1});
  run(2,0,0,M,1,{M,1,0,0});
  run(2,2,0,0,1,{M,M,M,M-1}); // Hidden aggregate exceeds uint64, without wrap.
  run(1,2,0,0,1,{1,0,0,0});
  // Generate additional honest wide balances covering mixed carry chains.
  unsigned generated=0;
  while(generated<12) {
    Values a{next(),next(),next(),next()};uint64_t pi=next(),po=next();
    uint64_t low=0; int high=0;
    for(uint64_t x:{a[0],a[1],pi}) { uint64_t old=low;low+=x;high+=low<old; }
    for(uint64_t x:{a[2],a[3],po}) { uint64_t old=low;low-=x;high-=old<x; }
    if(high!=0)continue;
    run(2,2,pi,po,low,a);generated++;
  }
  xds_cpq_statement invalid{};uint8_t byte=0;
  CHECK(completed==sizeof(compactProofVectors)/sizeof(compactProofVectors[0]));
  CHECK(xds_cpq_verify(&invalid,&byte,1)==XDS_CPQ_STATEMENT);checks++;
  invalid.output_count=1;invalid.commitments[0][0]=1;
  CHECK(xds_cpq_verify(&invalid,&byte,1)==XDS_CPQ_STATEMENT);checks++;
  std::printf("{\"cases\":%u,\"checks\":%u,\"min_proof_bytes\":%zu,\"max_proof_bytes\":%zu,\"passed\":true}\n",completed,checks,minimum,maximum);
}
