#include "transaction.h"
#include <algorithm>
#include <cstring>
#include <limits>

namespace CompactPQ { namespace {
constexpr std::array<uint8_t,8> magic{{'X','D','S','C','P','Q',1,1}};
constexpr size_t maxExtra=4096, maxWire=196608;
bool fail(std::string* e,const char* m) { if(e)*e=m;return false; }
template<class T> bool zero(const T& a) { return std::all_of(a.begin(),a.end(),[](uint8_t v){return v==0;}); }
bool valueValid(AmountKind k,uint64_t amount,const Commitment& c) {
  if(k==AmountKind::Public)return amount>0 && zero(c);
  if(k!=AmountKind::Hidden || amount!=0)return false;
  unsigned bit=0;
  for(unsigned i=0;i<192;i++) {
    unsigned x=0;for(unsigned b=0;b<14;b++,bit++)x|=((c[bit/8]>>(bit%8))&1U)<<b;
    if(x>=12289)return false;
  }
  return true;
}
bool shape(const Transaction& t,bool complete) {
  if(t.inputs.empty() || t.inputs.size()>2 || t.outputs.empty() || t.outputs.size()>32 || t.extra.size()>maxExtra)return false;
  for(const auto& i:t.inputs)if(i.authPub.size()!=CryptoNote::PQ_AUTH_PUB_SIZE || i.rhoReveal.size()!=32)return false;
  for(const auto& o:t.outputs)if(!valueValid(o.kind,o.amount,o.commitment) || o.payload.size()!=(o.kind==AmountKind::Hidden?64:56))return false;
  return !complete || (!t.proof.empty() && t.proof.size()<=XDS_CPQ_MAX_PROOF && t.signatures.size()==t.inputs.size());
}
struct Writer {
  std::vector<uint8_t> b;
  void bytes(const void* p,size_t n) { if(n){auto s=static_cast<const uint8_t*>(p);b.insert(b.end(),s,s+n);} }
  void le(uint64_t v,unsigned n) { for(unsigned j=0;j<n;j++)b.push_back(static_cast<uint8_t>(v>>(8*j))); }
  template<class T>void array(const T& a){bytes(a.data(),a.size());}
};
void prefix(const Transaction& t,Writer& w) {
  w.array(magic);w.le(t.inputs.size(),1);w.le(t.outputs.size(),1);w.le(t.fee,8);
  for(const auto& i:t.inputs){w.bytes(i.prevTxid.data,32);w.le(i.prevOutIndex,4);w.array(i.authPub);w.array(i.rhoReveal);}
  for(const auto& o:t.outputs){w.le(static_cast<uint8_t>(o.kind),1);w.le(o.unlockHeight,8);
    if(o.kind==AmountKind::Hidden)w.array(o.commitment);else w.le(o.amount,8);
    w.array(o.kemCt);w.array(o.spendCommit);w.array(o.payload);}
  w.le(t.extra.size(),2);w.array(t.extra);
}
CryptoPQ::Hash256 prefixHash(const Transaction& t,const CryptoPQ::Hash256& chain) {
  Writer w;static constexpr char tag[]="discrete-compact-pq-prefix-v2";
  w.bytes(tag,sizeof(tag)-1);w.array(chain);prefix(t,w);return CryptoPQ::sha3_256(w.b.data(),w.b.size());
}
struct Reader {
  const uint8_t* p;size_t left;
  bool bytes(void* out,size_t n){if(n>left)return false;if(n){std::memcpy(out,p,n);p+=n;left-=n;}return true;}
  bool le(uint64_t& v,unsigned n){uint8_t b[8];if(n>8 || !bytes(b,n))return false;v=0;for(unsigned i=0;i<n;i++)v|=uint64_t(b[i])<<(8*i);return true;}
  template<class T>bool array(T& a){return bytes(a.data(),a.size());}
  bool vec(std::vector<uint8_t>& b,size_t n){if(n>left)return false;b.assign(p,p+n);p+=n;left-=n;return true;}
};
bool add(uint64_t& total,uint64_t v){if(v>std::numeric_limits<uint64_t>::max()-total)return false;total+=v;return true;}
bool sameRef(const CryptoNote::PqInput& a,const CryptoPQ::InputRef& b){return a.prevOutIndex==b.prevOutIndex && !std::memcmp(a.prevTxid.data,b.prevTxid.data(),32);}
CryptoPQ::DsaPublicKey publicKey(const CryptoNote::PqInput& i){CryptoPQ::DsaPublicKey k;std::copy(i.authPub.begin(),i.authPub.end(),k.begin());return k;}
CryptoPQ::Rho rho(const CryptoNote::PqInput& i){CryptoPQ::Rho r;std::copy(i.rhoReveal.begin(),i.rhoReveal.end(),r.begin());return r;}
} // namespace
bool encode(const Transaction& t,std::vector<uint8_t>& wire) {
  if(!shape(t,true))return false;
  Writer w;prefix(t,w);w.le(t.proof.size(),4);w.array(t.proof);
  for(const auto& s:t.signatures)w.array(s);
  if(w.b.size()>maxWire)return false;wire=std::move(w.b);return true;
}
bool decode(const uint8_t* wire,size_t size,Transaction& out) {
  if(!wire || size>maxWire)return false;
  Reader r{wire,size};Transaction t;uint8_t m[8];uint64_t ni,no,v;
  if(!r.bytes(m,8) || std::memcmp(m,magic.data(),8) || !r.le(ni,1) || ni<1 || ni>2 || !r.le(no,1) || no<1 || no>32 || !r.le(t.fee,8))return false;
  t.inputs.resize(ni);t.outputs.resize(no);
  for(auto& i:t.inputs){if(!r.bytes(i.prevTxid.data,32) || !r.le(v,4))return false;i.prevOutIndex=static_cast<uint32_t>(v);
    if(!r.vec(i.authPub,CryptoNote::PQ_AUTH_PUB_SIZE) || !r.vec(i.rhoReveal,32))return false;}
  for(auto& o:t.outputs){if(!r.le(v,1) || v>1 || !r.le(o.unlockHeight,8))return false;o.kind=static_cast<AmountKind>(v);
    if(o.kind==AmountKind::Hidden){if(!r.array(o.commitment))return false;}else if(!r.le(o.amount,8))return false;
    if(!r.array(o.kemCt) || !r.array(o.spendCommit) || !r.vec(o.payload,o.kind==AmountKind::Hidden?64:56))return false;}
  if(!r.le(v,2) || v>maxExtra || !r.vec(t.extra,v) || !r.le(v,4) || v==0 || v>XDS_CPQ_MAX_PROOF || !r.vec(t.proof,v))return false;
  t.signatures.resize(ni);for(auto& s:t.signatures)if(!r.array(s))return false;
  if(r.left || !shape(t,true))return false;out=std::move(t);return true;
}
bool makeStatement(const Transaction& t,const std::vector<ResolvedInput>& resolved,const CryptoPQ::Hash256& chain,xds_cpq_statement& out,std::string* error) {
  if(!shape(t,false) || resolved.size()!=t.inputs.size())return fail(error,"invalid transaction shape or resolution count");
  xds_cpq_statement s{};s.fee=t.fee;
  for(size_t j=0;j<t.inputs.size();j++){
    const auto& i=t.inputs[j];const auto& r=resolved[j];
    if(!r.exists || !r.spendable || !sameRef(i,r.ref))return fail(error,"input resolution unavailable, mismatched or unspendable");
    for(size_t k=0;k<j;k++)if(sameRef(t.inputs[k],r.ref))return fail(error,"duplicate input outpoint");
    if(!valueValid(r.kind,r.amount,r.commitment))return fail(error,"invalid resolved amount encoding");
    if(CryptoPQ::spendCommit(publicKey(i),rho(i))!=r.spendCommit)return fail(error,"input ownership mismatch");
    if(r.kind==AmountKind::Hidden)std::copy(r.commitment.begin(),r.commitment.end(),s.commitments[s.input_count++]);
    else if(!add(s.public_in,r.amount))return fail(error,"public input aggregate overflow");
  }
  for(const auto& o:t.outputs){
    if(o.kind==AmountKind::Hidden)std::copy(o.commitment.begin(),o.commitment.end(),s.commitments[2+s.output_count++]);
    else if(!add(s.public_out,o.amount))return fail(error,"public output aggregate overflow");
  }
  if(!s.input_count && !s.output_count)return fail(error,"plain transfer belongs to existing PQ format");
  auto h=prefixHash(t,chain);std::copy(h.begin(),h.end(),s.prefix_hash);out=s;return true;
}
bool signingDigest(const Transaction& t,const CryptoPQ::Hash256& chain,size_t index,CryptoPQ::Hash256& digest) {
  if(!shape(t,false) || index>=t.inputs.size() || t.proof.empty() || t.proof.size()>XDS_CPQ_MAX_PROOF)return false;
  Writer w;static constexpr char tag[]="discrete-compact-pq-sign-v2";
  w.bytes(tag,sizeof(tag)-1);w.array(prefixHash(t,chain));w.le(t.proof.size(),4);w.array(t.proof);w.le(index,4);
  digest=CryptoPQ::sha3_256(w.b.data(),w.b.size());return true;
}
bool verifyTransfer(const Transaction& t,const std::vector<ResolvedInput>& resolved,const CryptoPQ::Hash256& chain,uint64_t feeFloor,CheckedTransfer& out,std::string* error) {
  if(!shape(t,true) || t.fee<feeFloor)return fail(error,"invalid transaction shape or fee below floor");
  xds_cpq_statement s{};if(!makeStatement(t,resolved,chain,s,error))return false;
  CheckedTransfer result;result.fee=t.fee;result.publicIn=s.public_in;result.publicOut=s.public_out;
  for(size_t i=0;i<t.inputs.size();i++){
    CryptoPQ::Hash256 digest;if(!signingDigest(t,chain,i,digest) || !CryptoPQ::dsa_verify(publicKey(t.inputs[i]),digest.data(),digest.size(),t.signatures[i]))return fail(error,"input signature rejected");
    result.nullifiers.push_back(CryptoPQ::nullifier(publicKey(t.inputs[i]),rho(t.inputs[i]),resolved[i].ref.prevTxid,t.inputs[i].prevOutIndex));
  }
  if(xds_cpq_verify(&s,t.proof.data(),t.proof.size())!=XDS_CPQ_OK)return fail(error,"amount proof rejected");
  out=std::move(result);return true;
}
bool nextPoolReserve(uint64_t current,const CheckedTransfer& t,uint64_t& next) {
  // Cancel the public terms first: an intermediate sum must not overflow or
  // underflow when the final reserve is representable.
  uint64_t value=current;
  if(t.publicIn>=t.publicOut){
    const uint64_t deposit=t.publicIn-t.publicOut;
    if(deposit>=t.fee){if(!add(value,deposit-t.fee))return false;}
    else {const uint64_t debit=t.fee-deposit;if(debit>value)return false;value-=debit;}
  }else{
    const uint64_t withdrawal=t.publicOut-t.publicIn;
    if(withdrawal>value)return false;value-=withdrawal;
    if(t.fee>value)return false;value-=t.fee;
  }
  next=value;return true;
}
} // namespace CompactPQ
