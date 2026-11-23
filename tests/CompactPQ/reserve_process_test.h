#pragma once
#include <boost/process.hpp>
#include <cstdlib>
#include <string>

// Only the test executable enters these child modes. _Exit deliberately skips
// LMDB and C++ destructors: the following process must recover on its own.
static std::string reserveTestExecutable;
static int reserveProcessChild(const std::string& mode,const std::string& directory) {
  using namespace CryptoNote;
  auto require=[](bool ok){if(!ok)throw std::runtime_error("reserve child invariant failed");};
  LMDBBlockchainDB db;require(db.open(directory));
  Crypto::Hash a{{11}},b{{12}},c{{13}},d{{14}};
  Crypto::KeyImage spentA{},spentB{},spentC{},spentD{};
  spentA.data[0]=5;spentB.data[0]=6;spentC.data[0]=7;spentD.data[0]=8;
  uint64_t value=UINT64_MAX;require(db.getCompactReserve(value));
  if(mode=="seed") {
    require(value==0);db.beginWriteTxn();
    require(db.putCompactReserve(a,0,99));require(db.putSpentKey(spentA,1));db.commitTxn();
  } else if(mode=="pending" || mode=="commit") {
    require(value==99 && db.hasSpentKey(spentA) && !db.hasSpentKey(spentB));
    db.beginWriteTxn();require(db.putCompactReserve(b,99,98));require(db.putSpentKey(spentB,2));
    if(mode=="commit")db.commitTxn();
  } else if(mode=="nested") {
    require(value==98 && db.hasSpentKey(spentA) && db.hasSpentKey(spentB));
    db.beginWriteTxn();require(db.putCompactReserve(c,98,97));require(db.putSpentKey(spentC,3));
    db.beginNestedWriteTxn();require(db.putCompactReserve(d,97,96));require(db.putSpentKey(spentD,4));
    db.commitNestedWriteTxn();
  } else if(mode=="undo-pending" || mode=="undo-commit") {
    require(value==98 && db.hasSpentKey(spentA) && db.hasSpentKey(spentB));
    require(!db.hasSpentKey(spentC) && !db.hasSpentKey(spentD));
    db.beginWriteTxn();require(db.undoCompactReserve(b));require(db.removeSpentKey(spentB));
    require(db.undoCompactReserve(a));require(db.removeSpentKey(spentA));
    if(mode=="undo-commit")db.commitTxn();
  } else return 64;
  std::_Exit(77);
}

TEST(CompactCore,ProcessExitKeepsReserveUndoAndSpentKeysAtomic) {
  namespace bp=boost::process;
  const auto path=std::filesystem::temp_directory_path()/
    ("compact-process-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directory(path));
  auto child=[&](const char* mode){
    bp::child process(reserveTestExecutable,"--reserve-process-child",mode,path.string());
    process.wait();return process.exit_code();
  };
  auto check=[&](uint64_t expected,bool a,bool b){
    CryptoNote::LMDBBlockchainDB db;ASSERT_TRUE(db.open(path.string()));
    uint64_t value=UINT64_MAX;ASSERT_TRUE(db.getCompactReserve(value));EXPECT_EQ(value,expected);
    Crypto::KeyImage spent{};spent.data[0]=5;EXPECT_EQ(db.hasSpentKey(spent),a);
    spent.data[0]=6;EXPECT_EQ(db.hasSpentKey(spent),b);
    spent.data[0]=7;EXPECT_FALSE(db.hasSpentKey(spent));
    spent.data[0]=8;EXPECT_FALSE(db.hasSpentKey(spent));
    db.close();
  };
  ASSERT_EQ(child("seed"),77);check(99,true,false);
  ASSERT_EQ(child("pending"),77);check(99,true,false);
  // Retrying the same state transition in a fresh process must commit once.
  ASSERT_EQ(child("commit"),77);check(98,true,true);
  ASSERT_EQ(child("nested"),77);check(98,true,true);
  ASSERT_EQ(child("undo-pending"),77);check(98,true,true);
  ASSERT_EQ(child("undo-commit"),77);check(0,false,false);
  // Restart from the restored state, including reuse of the undo key.
  ASSERT_EQ(child("seed"),77);check(99,true,false);
}
