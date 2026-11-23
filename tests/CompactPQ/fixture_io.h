#ifndef CPQ_SHAPED_FIXTURE_IO_H
#define CPQ_SHAPED_FIXTURE_IO_H
#include "mixed_proof.h"
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

// Synthetic public test format, explicitly serialized, never a wallet format.
// Counts, three uint64 public fields, domain hash, four public commitments.
static std::vector<uint8_t> encode_fixture(const xds_cpq_statement& s) {
  std::vector<uint8_t> b{s.input_count,s.output_count};
  for(uint64_t v:{s.public_in,s.public_out,s.fee})
    for(unsigned i=0;i<8;i++)b.push_back(uint8_t(v>>(8*i)));
  b.insert(b.end(),s.prefix_hash,s.prefix_hash+32);
  for(const auto& c:s.commitments)b.insert(b.end(),c,c+XDS_CPQ_COMMIT_BYTES);
  return b;
}
static void write_fixture_file(const std::string& name,const std::vector<uint8_t>& bytes) {
  FILE* f=std::fopen(name.c_str(),"wb");
  if(!f)std::abort();
  const bool ok=std::fwrite(bytes.data(),1,bytes.size(),f)==bytes.size();
  const int closed=std::fclose(f);
  if(!ok || closed)std::abort();
}
static void save_fixture(unsigned id,const xds_cpq_statement& s,const std::vector<uint8_t>& proof) {
  const char* directory=std::getenv("CPQ_SHAPED_FIXTURES");
  if(!directory)return;
  const std::string prefix=std::string(directory)+"/fixture-"+std::to_string(id);
  write_fixture_file(prefix+".statement",encode_fixture(s));
  write_fixture_file(prefix+".proof",proof);
}
#endif
