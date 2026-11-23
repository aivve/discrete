#include "mixed_proof.h"
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <future>
#include <vector>

#define CHECK(x) do { if(!(x)){std::fprintf(stderr,"shape contract failed at %d: %s\n",__LINE__,#x);std::exit(1);} } while(0)
struct Case { xds_cpq_statement s{};xds_cpq_witness w{};std::array<uint8_t,32> coins{}; };
static bool active(const Case& c,unsigned n){return n<2?n<c.s.input_count:n-2<c.s.output_count;}
static unsigned test(Case c) {
  unsigned checks=0;std::vector<uint8_t> proof(XDS_CPQ_MAX_PROOF);size_t size=0;
  CHECK(xds_cpq_prove(&c.s,&c.w,c.coins.data(),proof.data(),proof.size(),&size)==XDS_CPQ_OK);checks++;
  proof.resize(size);CHECK(xds_cpq_verify(&c.s,proof.data(),size)==XDS_CPQ_OK);checks++;
  // Reject nonzero witnesses in omitted slots, then prove again after each rejection.
  for(unsigned n=0;n<4;n++)if(!active(c,n)){
    for(unsigned field=0;field<2;field++){
      auto wrong=c.w;if(field)wrong.masks[n][0]=1;else wrong.amounts[n]=1;
      std::vector<uint8_t> out(XDS_CPQ_MAX_PROOF);size_t length=999;
      CHECK(xds_cpq_prove(&c.s,&wrong,c.coins.data(),out.data(),out.size(),&length)==XDS_CPQ_WITNESS);checks++;
      CHECK(length==0);checks++;
      CHECK(xds_cpq_prove(&c.s,&c.w,c.coins.data(),out.data(),out.size(),&length)==XDS_CPQ_OK);checks++;
      out.resize(length);CHECK(out==proof);checks++;
    }
  }
  // A statement with a different valid public shape must not reuse this proof.
  auto changed=c.s;
  if(changed.output_count<2)changed.output_count++;
  else {changed.output_count--;std::memset(changed.commitments[3],0,336);}
  CHECK(xds_cpq_verify(&changed,proof.data(),proof.size())!=XDS_CPQ_OK);checks++;
  // Exact capacity and retry exercise each newly introduced profile too.
  std::vector<uint8_t> shortBuffer(size-1,0xa5);size_t length=999;
  CHECK(xds_cpq_prove(&c.s,&c.w,c.coins.data(),shortBuffer.data(),shortBuffer.size(),&length)==XDS_CPQ_CAPACITY);checks++;
  CHECK(length==0);checks++;
  for(auto b:shortBuffer)CHECK(b==0);
  std::vector<uint8_t> exact(size);length=0;
  CHECK(xds_cpq_prove(&c.s,&c.w,c.coins.data(),exact.data(),exact.size(),&length)==XDS_CPQ_OK);checks++;
  CHECK(length==size && exact==proof);checks++;
  return checks;
}
int main(){
  std::vector<Case> cases;
  for(unsigned ni=0;ni<=2;ni++)for(unsigned no=0;no<=2;no++)if(ni+no){
    Case c;c.s.input_count=ni;c.s.output_count=no;c.s.public_in=1000;c.s.fee=1;
    c.s.prefix_hash[0]=uint8_t(3*ni+no);c.coins[0]=uint8_t(17+3*ni+no);
    uint64_t in=0,out=0;
    for(unsigned n=0;n<4;n++)if(active(c,n)){
      c.w.amounts[n]=10+n;
      if(n<2)in+=c.w.amounts[n];else out+=c.w.amounts[n];
      for(unsigned j=0;j<768;j++)c.w.masks[n][j]=int16_t(int((j+n)%5)-2);
      CHECK(xds_cpq_commit(c.w.amounts[n],c.w.masks[n],768,c.s.commitments[n],336)==XDS_CPQ_OK);
    }
    c.s.public_out=999+in-out;cases.push_back(c);
  }
  // Distinct proof profiles execute concurrently in one process.
  std::vector<std::future<unsigned>> jobs;
  for(const auto& c:cases)jobs.push_back(std::async(std::launch::async,[c]{return test(c);}));
  unsigned checks=0;for(auto& job:jobs)checks+=job.get();
  std::printf("{\"shapes\":%zu,\"checks\":%u,\"mixed_profile_concurrency\":true,\"passed\":true}\n",cases.size(),checks);
}
