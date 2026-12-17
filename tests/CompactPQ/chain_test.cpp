#include <gtest/gtest.h>
#include "CryptoNoteCore/Account.h"
#include "CryptoNoteCore/Core.h"
#include "CryptoNoteCore/CoreConfig.h"
#include "CryptoNoteCore/MinerConfig.h"
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "CryptoNoteCore/CryptoNoteFormatUtils.h"
#include "CryptoNoteCore/CompactPqValidation.h"
#include "Logging/ConsoleLogger.h"
#include "System/Dispatcher.h"
#include "../TestGenerator/TestGenerator.h"
#include "Wallet/CompactPqTransactionBuilder.h"
#include "Wallet/CompactPqSender.h"
#include "Wallet/CompactPqRelay.h"
#include "Wallet/WalletLedger.h"
#include "Wallet/WalletLedgerConsumer.h"
#include "Transfers/CommonTypes.h"
#include "CryptoNoteCore/TransactionApi.h"
#include "BlockchainExplorer/BlockchainExplorerDataBuilder.h"
#include "Serialization/BlockchainExplorerDataSerialization.h"
#include "../UnitTests/ICryptoNoteProtocolQueryStub.h"
#include "Rpc/RpcServer.h"
#include "Common/StringTools.h"
#include "Rpc/RpcServerConfig.h"
#include "P2p/NetNode.h"
#include "P2p/LevinProtocol.h"
#include "CryptoNoteProtocol/CryptoNoteProtocolHandler.h"
#include "PqAddress.h"
#include "Common/StringTools.h"
#include <sstream>
#include <atomic>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <future>
#include <list>
#include <iostream>
#ifdef ERROR
#undef ERROR
#endif

using namespace CryptoNote;
namespace CryptoNote {
struct CompactPqChainTestAccess {
  static bool at(Blockchain& chain,const Transaction& tx,uint32_t height) {
    return chain.checkTransactionInputs(tx,nullptr,height);
  }
};
struct CompactPqRpcTestAccess {
  static bool submit(RpcServer& rpc, const Transaction& transaction) {
    COMMAND_RPC_SEND_RAW_TRANSACTION::request request{};
    COMMAND_RPC_SEND_RAW_TRANSACTION::response response{};
    request.tx_as_hex = Common::toHex(toBinaryArray(transaction));
    return rpc.on_send_raw_transaction(request, response) && response.status == CORE_RPC_STATUS_OK;
  }
  static bool check(RpcServer& rpc,const COMMAND_RPC_CHECK_TRANSACTION_PROOF::request& request,
      COMMAND_RPC_CHECK_TRANSACTION_PROOF::response& response){return rpc.on_check_transaction_proof(request,response);}
};
}
namespace {
bool prepareBlock(Core& core,const Currency& currency,test_generator& gen,const AccountBase& miner,
                  uint64_t timestamp,const std::list<Transaction>& txs,Block& block){
  auto height=core.getCurrentBlockchainHeight();auto tail=core.get_tail_id();uint64_t generated=0;
  if(!core.getAlreadyGeneratedCoins(tail,generated))return false;
  std::vector<size_t> sizes;if(!core.getBackwardBlocksSizes(height-1,sizes,currency.rewardBlocksWindow()))return false;
  gen.defaultMajorVersion=core.getBlockMajorVersionForHeight(height);
  for(const auto& tx:txs){uint64_t fee=0;if(!core.get_blockchain_storage().getPqTransactionFee(tx,fee))return false;gen.setTxFee(getObjectHash(tx),fee);}
  if(!gen.constructBlock(block,height,tail,miner,timestamp,generated,sizes,txs))return false;
  const auto difficulty=core.getNextBlockDifficulty();
  if(difficulty>1)fillNonce(block,difficulty,&core.get_blockchain_storage(),miner);
  gen.addBlock(block,0,0,sizes,generated);
  return true;
}
bool mine(Core& core,const Currency& currency,test_generator& gen,const AccountBase& miner,
          uint64_t timestamp,const std::list<Transaction>& txs={}){
  Block block;
  if (!prepareBlock(core,currency,gen,miner,timestamp,txs,block)) return false;
  block_verification_context context{};
  core.handle_incoming_block(block,context,false,false);return context.m_added_to_main_chain&&!context.m_verification_failed;
}
bool admit(Core& core,const Transaction& tx){
  auto blob=toBinaryArray(tx);tx_verification_context context{};Transaction parsed;
  if(!fromBinaryArray(parsed,blob))return false;
  core.handleIncomingTransaction(parsed,getObjectHash(parsed),blob.size(),context,false,core.getCurrentBlockchainHeight());
  return context.m_added_to_pool&&!context.m_verification_failed;
}
uint64_t reserve(Core& core){uint64_t value=UINT64_MAX;if(!core.get_blockchain_storage().getCompactPqReserve(value))throw std::runtime_error("reserve unavailable");return value;}
CompactPqSpendInput receive(const Transaction& tx,uint32_t index,const PqWalletKeys& keys,const Crypto::Hash& chain){
  CompactPqSpendInput result;
  if(!scanCompactPqOutput(tx,index,keys.viewSk,keys.spendPub,chain,result.opening))throw std::runtime_error("hidden receipt failed");
  result.source.prevTxid=getObjectHash(tx);result.source.prevOutIndex=index;result.source.output=tx.outputs[index];result.source.exists=result.source.spendable=true;
  return result;
}
TEST(CompactChain,DepositReceiveRespendWithdrawReopenAndRollback){
  Logging::ConsoleLogger logger(Logging::ERROR);
  const auto currency=CurrencyBuilder(logger).testnet(true).compactPqActivationHeight(15).currency();
  auto path=std::filesystem::temp_directory_path()/(std::string("compact-chain-")+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directory(path));
  CoreConfig config;config.configFolder=path.string();MinerConfig minerConfig;System::Dispatcher dispatcher;
  auto core=std::make_unique<Core>(currency,nullptr,logger,dispatcher);ASSERT_TRUE(core->init(config,minerConfig,false));
  test_generator gen(currency);gen.setBlockchain(&core->get_blockchain_storage());AccountBase miner;miner.generate();
  const auto chain=core->getBlockIdByHeight(0);Block genesis;ASSERT_TRUE(core->getBlockByHash(chain,genesis));std::vector<size_t> emptySizes;gen.addBlock(genesis,0,0,emptySizes,0);
  uint64_t timestamp=static_cast<uint64_t>(std::time(nullptr))-86400;const uint64_t step=currency.difficultyTarget()*10;
  for(unsigned i=0;i<13;i++){ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp));timestamp+=step;}
  ASSERT_EQ(core->getCurrentBlockchainHeight(),14u);
  Block first;ASSERT_TRUE(core->getBlockByHash(core->getBlockIdByHeight(1),first));ASSERT_EQ(first.baseTransaction.outputs.size(),1u);
  const uint64_t amount=first.baseTransaction.outputs[0].amount,fee=50;ASSERT_GT(amount,fee*4);
  CompactPqSpendInput funding;funding.source.prevTxid=getObjectHash(first.baseTransaction);funding.source.output=first.baseTransaction.outputs[0];
  funding.source.exists=funding.source.spendable=true;funding.opening.amount=amount;funding.opening.rho=CryptoPQ::coinbaseRho(miner.pqSpendPk(),1,0);
  PqInputAuth minerAuth;minerAuth.spendPub=miner.pqSpendPk();minerAuth.spendSk=miner.pqSpendSk();
  auto recipient=derivePqWalletKeys(CryptoPQ::SeedMaster{{79}});
  auto deposit=buildCompactPqTransaction({funding},{{{recipient.viewPub,recipient.spendPub,amount/2,44},true},{{recipient.viewPub,recipient.spendPub,amount-amount/2-fee,UINT64_MAX},true}},{minerAuth},chain,fee);
  EXPECT_FALSE(admit(*core,deposit));EXPECT_EQ(reserve(*core),0u);
  BlockInfo used,failed;EXPECT_FALSE(core->get_blockchain_storage().checkTransactionInputs(deposit,used,failed));
  ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp));timestamp+=step;
  ASSERT_EQ(core->getCurrentBlockchainHeight(),15u);
  ICryptoNoteProtocolQueryStub protocol;
  {
    CryptoNoteProtocolHandler handler(currency, dispatcher, *core, nullptr, logger, 1, 0);
    NodeServer p2p(dispatcher, handler, logger);
    RpcServerConfig rpcConfig;
    RpcServer rpc(rpcConfig, dispatcher, logger, *core, p2p, protocol);
    ASSERT_TRUE(CompactPqRpcTestAccess::submit(rpc, deposit));
  }
  EXPECT_EQ(reserve(*core),0u);
  EXPECT_FALSE(CompactPqChainTestAccess::at(core->get_blockchain_storage(),deposit,14));
  EXPECT_TRUE(CompactPqChainTestAccess::at(core->get_blockchain_storage(),deposit,15));
  EXPECT_TRUE(core->get_blockchain_storage().checkTransactionInputs(deposit,used,failed));
  WalletLedgerConsumer consumer(pqTrackingKeys(recipient),SynchronizationStart{0,0},logger);
  consumer.lockLedger()->setCompactChainId(chain);consumer.lockLedger()->setDepositConfig(PqDepositScheme::SingleKeyIndex,0);
  std::vector<std::unique_ptr<ITransactionReader>> pending;pending.push_back(createTransactionPrefix(deposit));
  ASSERT_FALSE(consumer.onPoolUpdated(pending,{}));EXPECT_EQ(consumer.lockLedger()->pendingBalance(),amount-fee);
  const auto pendingBalances = consumer.batchBalanceSnapshot({44});
  ASSERT_EQ(pendingBalances.balances.size(), 1u);
  EXPECT_EQ(pendingBalances.aggregate.available, 0u);
  EXPECT_EQ(pendingBalances.aggregate.locked, amount - fee);
  EXPECT_EQ(pendingBalances.balances[0].locked, amount / 2);
  EXPECT_TRUE(consumer.lockLedger()->compactSpendableInputs().empty());
  bool found=false;for(const auto& tx:core->getMemoryPool())if(tx.id==getObjectHash(deposit)){EXPECT_EQ(tx.fee,fee);found=true;}EXPECT_TRUE(found);
  ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp,{deposit}));timestamp+=step;EXPECT_EQ(reserve(*core),amount-fee);
  {
    // Actual RPC handler against the in-process Core/LMDB chain. No P2P/RPC start.
    CryptoNoteProtocolHandler handler(currency,dispatcher,*core,nullptr,logger,1,0);
    NodeServer p2p(dispatcher,handler,logger);RpcServerConfig rpcConfig;
    RpcServer rpc(rpcConfig,dispatcher,logger,*core,p2p,protocol);
    CompactPqPaymentProof proof;std::copy(chain.data,chain.data+32,proof.genesisId.begin());
    const auto id=getObjectHash(deposit);std::copy(id.data,id.data+32,proof.txid.begin());
    proof.spendAuthorityHash=pqSpendAuthorityHash(recipient.spendPub);
    proof.entries.push_back({0,receive(deposit,0,recipient,chain).opening});
    COMMAND_RPC_CHECK_TRANSACTION_PROOF::request request{};
    request.transaction_id=Common::podToHex(id);
    request.destination_address=encodePqAddress(pqWalletAddress(recipient,parameters::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX),pqBech32Hrp(true));
    request.signature=encodeCompactPqPaymentProof(proof,true);
    COMMAND_RPC_CHECK_TRANSACTION_PROOF::response response{};
    ASSERT_TRUE(CompactPqRpcTestAccess::check(rpc,request,response));
    EXPECT_TRUE(response.spend_authority_valid);EXPECT_TRUE(response.signature_valid);EXPECT_FALSE(response.route_verified);
    EXPECT_EQ(response.received_amount,amount/2);EXPECT_GE(response.confirmations,1u);
    ASSERT_EQ(response.output_indices.size(),1u);EXPECT_EQ(response.output_indices[0],0u);
    ASSERT_EQ(response.outputs.size(),1u);EXPECT_EQ(response.outputs[0].amount,0u);
    proof.entries[0].opening.amount++;request.signature=encodeCompactPqPaymentProof(proof,true);
    ASSERT_TRUE(CompactPqRpcTestAccess::check(rpc,request,response));
    EXPECT_FALSE(response.signature_valid);EXPECT_FALSE(response.spend_authority_valid);EXPECT_EQ(response.received_amount,0u);
    EXPECT_TRUE(response.output_indices.empty());EXPECT_EQ(rpc.getRpcConnectionsCount(),0u);
  }
  BlockchainExplorerDataBuilder explorer(*core,protocol);TransactionDetails depositDetails;
  ASSERT_TRUE(explorer.fillTransactionDetails(deposit,depositDetails));EXPECT_TRUE(depositDetails.hasHiddenAmounts);
  EXPECT_EQ(depositDetails.totalInputsAmount,amount);EXPECT_EQ(depositDetails.totalOutputsAmount,0u);EXPECT_EQ(depositDetails.fee,fee);
  TransactionDetails detailsRoundTrip;ASSERT_TRUE(fromBinaryArray(detailsRoundTrip,toBinaryArray(depositDetails)));EXPECT_TRUE(detailsRoundTrip.hasHiddenAmounts);
  CompleteBlock confirmed;confirmed.block=Block();confirmed.blockHash=core->getBlockIdByHeight(15);
  confirmed.transactions.push_back(std::shared_ptr<ITransactionReader>(createTransactionPrefix(deposit).release()));
  ASSERT_EQ(consumer.onNewBlocks(&confirmed,15,1),1u);EXPECT_EQ(consumer.lockLedger()->pendingBalance(),0u);
  WalletLedgerConsumer reorgConsumer(pqTrackingKeys(recipient), SynchronizationStart{0,0}, logger);
  reorgConsumer.lockLedger()->setCompactChainId(chain);
  reorgConsumer.lockLedger()->setDepositConfig(PqDepositScheme::SingleKeyIndex,0);
  ASSERT_FALSE(reorgConsumer.onPoolUpdated(pending,{}));
  ASSERT_EQ(reorgConsumer.lockLedger()->pendingBalance(),amount-fee);
  ASSERT_EQ(reorgConsumer.onNewBlocks(&confirmed,15,1),1u);
  EXPECT_EQ(reorgConsumer.getKnownPoolTxIds().count(getObjectHash(deposit)),0u);
  reorgConsumer.onBlockchainDetach(15);
  ASSERT_FALSE(reorgConsumer.onPoolUpdated(pending,{}));
  ASSERT_FALSE(reorgConsumer.onPoolUpdated(pending,{}));
  EXPECT_EQ(reorgConsumer.lockLedger()->pendingBalance(),amount-fee);
  EXPECT_EQ(reorgConsumer.lockLedger()->historyCount(),1u);
  EXPECT_TRUE(reorgConsumer.compactSpendableInputs().empty());
  ASSERT_EQ(reorgConsumer.onNewBlocks(&confirmed,15,1),1u);
  EXPECT_EQ(reorgConsumer.lockLedger()->pendingBalance(),0u);
  EXPECT_EQ(reorgConsumer.lockLedger()->balance(),amount-fee);
  // A mined tx leaves the pool, and the synchronizer reports it as deleted;
  // the ledger keeps its confirmed effects and stops tracking it as pooled.
  ASSERT_FALSE(consumer.onPoolUpdated({}, {getObjectHash(deposit)}));EXPECT_EQ(consumer.lockLedger()->pendingBalance(),0u);
  EXPECT_EQ(consumer.lockLedger()->depositBalance(44),amount/2);EXPECT_EQ(consumer.lockLedger()->unattributedBalance(),amount-amount/2-fee);
  const auto confirmedBalances = consumer.batchBalanceSnapshot({44});
  ASSERT_EQ(confirmedBalances.balances.size(), 1u);
  EXPECT_EQ(confirmedBalances.scannedHeight, 15u);
  EXPECT_EQ(confirmedBalances.aggregate.available, amount - fee);
  EXPECT_EQ(confirmedBalances.aggregate.locked, 0u);
  EXPECT_EQ(confirmedBalances.balances[0].available, amount / 2);
  EXPECT_NE(pendingBalances.outputsDigest, confirmedBalances.outputsDigest);
  EXPECT_TRUE(consumer.lockLedger()->spendableInputs().empty());ASSERT_EQ(consumer.lockLedger()->compactSpendableInputs().size(),2u);
  std::stringstream state;consumer.lockLedger()->save(state);const auto cache=state.str();ASSERT_EQ(static_cast<uint8_t>(cache[0]),9u);
  WalletLedger restored(pqTrackingKeys(recipient));restored.setCompactChainId(chain);restored.load(state);restored.setDepositConfig(PqDepositScheme::SingleKeyIndex,0);
  EXPECT_EQ(restored.balance(),amount-fee);EXPECT_EQ(restored.compactSpendableInputs().size(),2u);
  for(size_t n=1;n<cache.size();n++){
    std::stringstream incomplete(cache.substr(0,n));WalletLedger truncated(pqTrackingKeys(recipient));
    EXPECT_THROW(truncated.load(incomplete),std::runtime_error)<<n;EXPECT_EQ(truncated.balance(),0u)<<n;
  }
  auto a=receive(deposit,0,recipient,chain),b=receive(deposit,1,recipient,chain);
  EXPECT_EQ(a.opening.subaddress,44u);EXPECT_EQ(b.opening.subaddress,UINT64_MAX);
  PqInputAuth auth;auth.spendPub=recipient.spendPub;auth.spendSk=recipient.spendSk;
  // Mixed records must map to dense hidden-note witness slots, independently
  // of their wire order. Resolve all four legitimate permutations in real Core.
  Block second;ASSERT_TRUE(core->getBlockByHash(core->getBlockIdByHeight(2),second));
  CompactPqSpendInput publicInput;publicInput.source.prevTxid=getObjectHash(second.baseTransaction);
  publicInput.source.output=second.baseTransaction.outputs[0];publicInput.source.exists=publicInput.source.spendable=true;
  publicInput.opening.amount=publicInput.source.output.amount;publicInput.opening.rho=CryptoPQ::coinbaseRho(miner.pqSpendPk(),2,0);
  const uint64_t mixedTotal=publicInput.opening.amount+a.opening.amount;
  for(unsigned inputOrder=0;inputOrder<2;inputOrder++)for(unsigned outputOrder=0;outputOrder<2;outputOrder++){
    std::vector<CompactPqSpendInput> inputs={publicInput,a};std::vector<PqInputAuth> authorities={minerAuth,auth};
    std::vector<CompactPqSendOutput> outputs={{{recipient.viewPub,recipient.spendPub,1,0},false},{{recipient.viewPub,recipient.spendPub,mixedTotal-fee-1,44},true}};
    if(inputOrder){std::swap(inputs[0],inputs[1]);std::swap(authorities[0],authorities[1]);}
    if(outputOrder)std::swap(outputs[0],outputs[1]);
    auto mixed=buildCompactPqTransaction(inputs,outputs,authorities,chain,fee);
    BlockInfo mixedUsed,mixedFailed;
    ASSERT_TRUE(core->get_blockchain_storage().checkTransactionInputs(mixed,mixedUsed,mixedFailed));
    auto delivered=receive(mixed,outputOrder?0:1,recipient,chain);
    EXPECT_EQ(delivered.opening.amount,mixedTotal-fee-1);EXPECT_EQ(delivered.opening.subaddress,44u);
  }
  PqSendRequest request;request.recipients={{recipient.viewPub,recipient.spendPub,amount-2*fee,0}};request.explicitFee=fee;
  request.scheme=PqDepositScheme::SingleKeyIndex;std::copy(chain.data,chain.data+32,request.genesisId.begin());
  auto sent=buildCompactPqSend(restored.compactSpendableInputs(),recipient,request);auto transfer=sent.tx;
  EXPECT_EQ(sent.fee,fee);EXPECT_EQ(sent.change,0u);EXPECT_EQ(sent.selected.size(),2u);
  auto notEnough=request;notEnough.recipients[0].amount=amount;EXPECT_THROW(buildCompactPqSend(restored.compactSpendableInputs(),recipient,notEnough),std::runtime_error);
  auto filtered=request;filtered.sourceBuckets={44};EXPECT_THROW(buildCompactPqSend(restored.compactSpendableInputs(),recipient,filtered),std::runtime_error);
  const auto transferId=getObjectHash(transfer);
  std::promise<void> startReservation;
  const auto ready=startReservation.get_future().share();
  const auto tryReserve=[&]() -> CompactPqReservationToken {
    ready.wait();
    try {
      return consumer.reserveCompactPqTransaction(transfer);
    } catch (const std::runtime_error&) {
      return {};
    }
  };
  auto firstReservation=std::async(std::launch::async,tryReserve);
  auto secondReservation=std::async(std::launch::async,tryReserve);
  startReservation.set_value();
  const auto firstToken=firstReservation.get();
  const auto secondToken=secondReservation.get();
  ASSERT_NE(static_cast<bool>(firstToken),static_cast<bool>(secondToken));
  EXPECT_TRUE(consumer.compactSpendableInputs().empty());
  consumer.finishCompactPqReservation(transferId, firstToken ? firstToken : secondToken, false);
  EXPECT_EQ(consumer.compactSpendableInputs().size(),2u);
  CompactPqReservationToken reservation;
  const auto reserveSend=[&]{reservation=consumer.reserveCompactPqTransaction(transfer);};
  const auto releaseSend=[&]{consumer.finishCompactPqReservation(transferId,reservation,false);};
  unsigned relayCalls=0;
  EXPECT_THROW(relayCompactPqTransaction(transfer,reserveSend,releaseSend,[&](const Transaction&,const CompactPqRelayCallback& callback){
    ++relayCalls;EXPECT_TRUE(consumer.lockLedger()->compactSpendableInputs().empty());
    callback(std::make_error_code(std::errc::connection_refused));
  }),std::system_error);
  EXPECT_EQ(consumer.lockLedger()->compactSpendableInputs().size(),2u);EXPECT_EQ(consumer.lockLedger()->balance(),amount-fee);
  EXPECT_THROW(relayCompactPqTransaction(transfer,reserveSend,releaseSend,[&](const Transaction&,const CompactPqRelayCallback&){
    ++relayCalls;throw std::runtime_error("local relay dispatch failure");
  }),std::runtime_error);
  EXPECT_EQ(consumer.lockLedger()->compactSpendableInputs().size(),2u);
  relayCompactPqTransaction(transfer,reserveSend,releaseSend,[&](const Transaction& tx,const CompactPqRelayCallback& callback){
    ++relayCalls;
    // A second sender cannot reserve the same inputs while the first relay is
    // in flight, and must not release the first transaction's reservation.
    EXPECT_THROW(consumer.reserveCompactPqTransaction(tx),std::runtime_error);
    EXPECT_TRUE(consumer.lockLedger()->compactSpendableInputs().empty());
    callback(admit(*core,tx)?std::error_code{}:std::make_error_code(std::errc::invalid_argument));
  });
  EXPECT_EQ(relayCalls,3u);EXPECT_TRUE(consumer.lockLedger()->compactSpendableInputs().empty());
  ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp,{transfer}));timestamp+=step;
  EXPECT_EQ(reserve(*core),amount-2*fee);const auto transferHeight=core->getCurrentBlockchainHeight()-1;
  CompleteBlock confirmedTransfer;confirmedTransfer.block=Block();confirmedTransfer.blockHash=core->getBlockIdByHeight(transferHeight);
  confirmedTransfer.transactions.push_back(std::shared_ptr<ITransactionReader>(createTransactionPrefix(transfer).release()));
  ASSERT_EQ(consumer.onNewBlocks(&confirmedTransfer,transferHeight,1),1u);
  EXPECT_EQ(consumer.lockLedger()->pendingBalance(),0u);EXPECT_EQ(consumer.lockLedger()->balance(),amount-2*fee);
  releaseSend(); // A late relay failure/pool deletion cannot undo mined effects.
  EXPECT_EQ(consumer.lockLedger()->balance(),amount-2*fee);
  consumer.onBlockchainDetach(transferHeight);
  std::vector<std::unique_ptr<ITransactionReader>> returnedTransfer;
  returnedTransfer.push_back(createTransactionPrefix(transfer));
  ASSERT_FALSE(consumer.onPoolUpdated(returnedTransfer,{}));
  releaseSend();
  EXPECT_EQ(consumer.getKnownPoolTxIds().count(transferId),1u);
  EXPECT_TRUE(consumer.compactSpendableInputs().empty());
  ASSERT_EQ(consumer.onNewBlocks(&confirmedTransfer,transferHeight,1),1u);
  TransactionDetails transferDetails;ASSERT_TRUE(explorer.fillTransactionDetails(transfer,transferDetails));
  EXPECT_EQ(transferDetails.totalInputsAmount,0u);EXPECT_EQ(transferDetails.totalOutputsAmount,0u);EXPECT_EQ(transferDetails.fee,fee);
  ASSERT_EQ(transferDetails.inputs.size(),2u);EXPECT_TRUE(boost::get<PqInputDetails>(transferDetails.inputs[0]).amountHidden);
  ASSERT_TRUE(restored.processTransaction(transfer,getObjectHash(transfer),transferHeight));EXPECT_EQ(restored.balance(),amount-2*fee);
  ASSERT_NE(restored.historyByTxid(getObjectHash(transfer)),nullptr);EXPECT_EQ(restored.historyByTxid(getObjectHash(transfer))->fee,fee);
  restored.rollbackToHeight(transferHeight);EXPECT_EQ(restored.balance(),amount-fee);EXPECT_EQ(restored.compactSpendableInputs().size(),2u);
  ASSERT_TRUE(restored.processTransaction(transfer,getObjectHash(transfer),transferHeight));
  consumer.onBlockchainDetach(15);EXPECT_EQ(consumer.lockLedger()->balance(),0u);
  const auto detachedBalances = consumer.batchBalanceSnapshot({44});
  EXPECT_LT(detachedBalances.scannedHeight, confirmedBalances.scannedHeight);
  EXPECT_EQ(detachedBalances.aggregate.available, 0u);
  EXPECT_EQ(detachedBalances.aggregate.locked, 0u);
  ASSERT_FALSE(consumer.onPoolUpdated(pending,{}));EXPECT_EQ(consumer.lockLedger()->pendingBalance(),amount-fee);
  ASSERT_FALSE(consumer.onPoolUpdated({}, {getObjectHash(deposit)}));EXPECT_EQ(consumer.lockLedger()->balance(),0u);
  // Reopen the real database before spending its hidden output.
  ASSERT_TRUE(core->deinit());core.reset();core=std::make_unique<Core>(currency,nullptr,logger,dispatcher);ASSERT_TRUE(core->init(config,minerConfig,false));gen.setBlockchain(&core->get_blockchain_storage());
  EXPECT_EQ(reserve(*core),amount-2*fee);EXPECT_EQ(core->getCurrentBlockchainHeight(),transferHeight+1);
  auto received=receive(transfer,sent.changeIndex==0?1:0,recipient,chain); // change position is random
  auto withdrawal=buildCompactPqTransaction({received},{{{recipient.viewPub,recipient.spendPub,amount-3*fee,0},false}},{auth},chain,fee);
  ASSERT_TRUE(admit(*core,withdrawal));ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp,{withdrawal}));timestamp+=step;EXPECT_EQ(reserve(*core),0u);
  // Existing public wallet path receives the withdrawal and can spend it.
  WalletLedger publicWallet(recipient);ASSERT_TRUE(publicWallet.processTransaction(withdrawal,getObjectHash(withdrawal),transferHeight+1));publicWallet.setLastScannedHeight(transferHeight+2);
  EXPECT_EQ(publicWallet.spendableBalance(),amount-3*fee);
  auto publicSpend=buildPqTransaction(publicWallet.spendableInputs(),{{recipient.viewPub,recipient.spendPub,amount-4*fee}},recipient.spendPub,recipient.spendSk);
  ASSERT_TRUE(admit(*core,publicSpend));ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp,{publicSpend}));timestamp+=step;EXPECT_EQ(reserve(*core),0u);
  core->get_blockchain_storage().rollbackBlockchainTo(transferHeight);EXPECT_EQ(reserve(*core),amount-2*fee);
  ASSERT_TRUE(admit(*core,withdrawal));ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp,{withdrawal}));timestamp+=step;EXPECT_EQ(reserve(*core),0u);
  core->get_blockchain_storage().rollbackBlockchainTo(14);EXPECT_EQ(reserve(*core),0u);
  ASSERT_TRUE(admit(*core,deposit));ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp,{deposit}));EXPECT_EQ(reserve(*core),amount-fee);
  std::cout<<"Core bytes deposit="<<toBinaryArray(deposit).size()<<" transfer="<<toBinaryArray(transfer).size()<<" withdrawal="<<toBinaryArray(withdrawal).size()<<"\n";
  ASSERT_TRUE(core->deinit());
}
TEST(CompactChain,ReadinessTracksCanonicalTipAndCheckpoint) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  auto currency = CurrencyBuilder(logger).testnet(true).currency();
  auto root = std::filesystem::temp_directory_path() /
      ("tip-checkpoint-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directories(root));
  CoreConfig config;
  config.configFolder = root.string();
  MinerConfig minerConfig;
  System::Dispatcher dispatcher;
  Core core(currency, nullptr, logger, dispatcher);
  ASSERT_TRUE(core.init(config, minerConfig, false));
  struct Peers : p2p_endpoint_stub {
    CryptoNoteConnectionContext peer{};
    CryptoNoteConnectionContext ahead{};
    void for_each_connection(const std::function<void(CryptoNoteConnectionContext&, PeerIdType)>& visit) override {
      visit(peer, 1);
      visit(ahead, 2);
    }
  } peers;
  peers.ahead.m_connection_id.data[0] = 1;
  CryptoNoteProtocolHandler protocol(currency, dispatcher, core, &peers, logger, 1);
  struct Observer : ICryptoNoteProtocolObserver {
    unsigned transitions = 0;
    void blockchainSynchronized(uint32_t) override { ++transitions; }
  } observer;
  ASSERT_TRUE(protocol.addObserver(&observer));
  CORE_SYNC_DATA genesis{};
  ASSERT_TRUE(protocol.get_payload_sync_data(genesis));
  EXPECT_FALSE(protocol.isSynchronized());

  AccountBase miner;
  miner.generate();
  test_generator gen(currency);
  gen.setBlockchain(&core.get_blockchain_storage());
  Block genesisBlock;
  ASSERT_TRUE(core.getBlockByHash(genesis.top_id, genesisBlock));
  std::vector<size_t> priorSizes;
  gen.addBlock(genesisBlock, 0, 0, priorSizes, 0);
  Block next;
  ASSERT_TRUE(prepareBlock(core, currency, gen, miner, std::time(nullptr) - 86400, {}, next));
  CORE_SYNC_DATA nextTip{};
  nextTip.current_height = genesis.current_height + 1;
  nextTip.top_id = get_block_hash(next);
  ASSERT_TRUE(protocol.process_payload_sync_data(nextTip, peers.ahead, true));
  EXPECT_FALSE(protocol.isSynchronized());
  EXPECT_EQ(observer.transitions, 0u);
  ASSERT_TRUE(protocol.process_payload_sync_data(genesis, peers.peer, true));
  EXPECT_TRUE(protocol.isSynchronized());
  EXPECT_EQ(observer.transitions, 1u);
  ASSERT_TRUE(protocol.process_payload_sync_data(nextTip, peers.ahead, false));
  protocol.on_idle();
  EXPECT_TRUE(protocol.isSynchronized());
  EXPECT_EQ(observer.transitions, 1u);
  protocol.onConnectionClosed(peers.peer);
  EXPECT_FALSE(protocol.isSynchronized());
  peers.peer = CryptoNoteConnectionContext{};
  ASSERT_TRUE(protocol.process_payload_sync_data(genesis, peers.peer, true));
  EXPECT_TRUE(protocol.isSynchronized());
  EXPECT_EQ(observer.transitions, 2u);

  // The second node serves the canonical block it advertised, through the
  // same inventory and object handlers used for normal initial sync.
  peers.ahead.m_state = CryptoNoteConnectionContext::state_synchronizing;
  ASSERT_TRUE(protocol.start_sync(peers.ahead));
  NOTIFY_RESPONSE_CHAIN_ENTRY::request inventory{};
  inventory.start_height = 0;
  inventory.total_height = nextTip.current_height;
  inventory.m_block_ids = {genesis.top_id, nextTip.top_id};
  BinaryArray reply;
  bool handled = false;
  protocol.handleCommand(true, NOTIFY_RESPONSE_CHAIN_ENTRY::ID, LevinProtocol::encode(inventory), reply,
                         peers.ahead, handled);
  ASSERT_TRUE(handled);
  ASSERT_EQ(peers.ahead.m_requested_objects.count(nextTip.top_id), 1u);
  protocol.on_idle();
  EXPECT_TRUE(protocol.isSynchronized());
  EXPECT_EQ(observer.transitions, 2u);

  Checkpoints anchors(logger);
  ASSERT_TRUE(anchors.add_checkpoint(1, Common::podToHex(get_block_hash(next))));
  core.set_checkpoints(std::move(anchors));
  protocol.on_idle();
  EXPECT_FALSE(protocol.isSynchronized());
  NOTIFY_RESPONSE_GET_OBJECTS::request batch{};
  batch.current_blockchain_height = nextTip.current_height;
  batch.blocks.push_back({Common::asString(toBinaryArray(next)), {}});
  handled = false;
  protocol.handleCommand(true, NOTIFY_RESPONSE_GET_OBJECTS::ID, LevinProtocol::encode(batch), reply,
                         peers.ahead, handled);
  ASSERT_TRUE(handled);
  ASSERT_EQ(core.get_tail_id(), nextTip.top_id);
  EXPECT_TRUE(protocol.isSynchronized());
  EXPECT_EQ(observer.transitions, 3u);
  CORE_SYNC_DATA caughtUp{};
  ASSERT_TRUE(protocol.get_payload_sync_data(caughtUp));
  ASSERT_TRUE(protocol.process_payload_sync_data(caughtUp, peers.peer, false));
  EXPECT_TRUE(protocol.isSynchronized());
  EXPECT_EQ(observer.transitions, 3u);
  protocol.onConnectionClosed(peers.ahead);
  EXPECT_TRUE(protocol.isSynchronized());
  peers.ahead = CryptoNoteConnectionContext{};
  peers.ahead.m_connection_id.data[0] = 2;
  ASSERT_TRUE(protocol.process_payload_sync_data(genesis, peers.ahead, true));
  protocol.onConnectionClosed(peers.peer);
  EXPECT_FALSE(protocol.isSynchronized());
  protocol.on_idle();
  EXPECT_FALSE(protocol.isSynchronized());
  protocol.onConnectionClosed(peers.ahead);
  EXPECT_EQ(observer.transitions, 3u);
  ASSERT_TRUE(protocol.removeObserver(&observer));
  ASSERT_TRUE(core.deinit());
}

TEST(CompactChain,RewardMaturityUsesOriginAndSpendHeight) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  const auto currency = CurrencyBuilder(logger).testnet(true).pqTranscriptV2Height(15).currency();
  System::Dispatcher dispatcher;
  Core core(currency, nullptr, logger, dispatcher);
  auto& chain = core.get_blockchain_storage();
  const uint32_t origin = 14;
  const uint64_t maturity = origin + currency.minedMoneyUnlockWindow();
  const auto firstUnlocked = static_cast<uint32_t>(maturity + 1 - currency.lockedTxAllowedDeltaBlocks());
  EXPECT_FALSE(chain.isOutputUnlocked(0, origin, 0, firstUnlocked - 1));
  EXPECT_TRUE(chain.isOutputUnlocked(0, origin, 0, firstUnlocked));
  EXPECT_FALSE(chain.isOutputUnlocked(maturity + 1, origin, 0, firstUnlocked));
  EXPECT_TRUE(chain.isOutputUnlocked(0, origin, 1, firstUnlocked - 1));
  EXPECT_TRUE(chain.isOutputUnlocked(0, 0, 0, firstUnlocked - 1));
  EXPECT_TRUE(chain.isOutputUnlocked(0, 1, 0, 14));
}

TEST(CompactChain,V2AndHiddenTransfersShareBlocksAndRecover){
  Logging::ConsoleLogger logger(Logging::ERROR);
  const auto currency=CurrencyBuilder(logger).testnet(true).compactPqActivationHeight(15)
      .pqDeliveryV2Height(15).currency();
  auto path=std::filesystem::temp_directory_path()/(std::string("compact-v2-")+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directory(path));
  CoreConfig config;config.configFolder=path.string();MinerConfig minerConfig;System::Dispatcher dispatcher;
  auto core=std::make_unique<Core>(currency,nullptr,logger,dispatcher);ASSERT_TRUE(core->init(config,minerConfig,false));
  test_generator gen(currency);gen.setBlockchain(&core->get_blockchain_storage());AccountBase miner;miner.generate();
  const auto chain=currency.genesisBlockHash();Block genesis;ASSERT_TRUE(core->getBlockByHash(chain,genesis));
  std::vector<size_t> sizes;gen.addBlock(genesis,0,0,sizes,0);
  uint64_t timestamp=static_cast<uint64_t>(std::time(nullptr))-86400;const auto step=currency.difficultyTarget()*10;
  for(unsigned i=0;i<14;++i){ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp));timestamp+=step;}
  const auto owner=derivePqWalletKeys(CryptoPQ::SeedMaster{{103}});
  PqInputAuth minerAuth;minerAuth.spendPub=miner.pqSpendPk();minerAuth.spendSk=miner.pqSpendSk();
  PqInputAuth ownerAuth;ownerAuth.spendPub=owner.spendPub;ownerAuth.spendSk=owner.spendSk;
  std::array<Transaction,2> sources;std::array<PqSpendInput,2> inputs;
  for(unsigned i=0;i<2;++i){
    Block block;ASSERT_TRUE(core->getBlockByHash(core->getBlockIdByHeight(i+1),block));sources[i]=block.baseTransaction;
    inputs[i].prevTxid=getObjectHash(sources[i]);inputs[i].amount=sources[i].outputs.at(0).amount;
    inputs[i].rho=CryptoPQ::coinbaseRho(miner.pqSpendPk(),i+1,0);
  }
  const uint64_t fee=50,hidden=inputs[0].amount-fee;
  CompactPqSpendInput funding;funding.source={inputs[0].prevTxid,0,sources[0].outputs[0],true,true};
  funding.opening.amount=inputs[0].amount;funding.opening.rho=inputs[0].rho;
  const auto deposit=buildCompactPqTransaction({funding},{{{owner.viewPub,owner.spendPub,hidden,44,17},true}},{minerAuth},chain,fee);
  auto signing=pqSigningContextForHeight(15,currency.pqUpgradeHeights(),chain);signing.txType=TX_PQ_V2;
  auto ordinary=buildPqTransactionWithProof({inputs[1]},{{owner.viewPub,owner.spendPub,400,44},
      {miner.pqViewPk(),miner.pqSpendPk(),inputs[1].amount-400-fee}},{minerAuth},0,{},signing);
  for(const auto& tx:{deposit,ordinary.tx}){
    Transaction parsed;ASSERT_TRUE(fromBinaryArray(parsed,toBinaryArray(tx)));EXPECT_EQ(toBinaryArray(parsed),toBinaryArray(tx));
    ASSERT_TRUE(admit(*core,tx));
  }
  ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp,{deposit,ordinary.tx}));timestamp+=step;
  EXPECT_EQ(reserve(*core),hidden);
  WalletLedger ledger(pqTrackingKeys(owner));ledger.setCompactChainId(chain);ledger.setDepositConfig(PqDepositScheme::SingleKeyIndex,0);
  ASSERT_TRUE(ledger.processTransaction(deposit,getObjectHash(deposit),15));
  ASSERT_TRUE(ledger.processTransaction(ordinary.tx,getObjectHash(ordinary.tx),15));
  EXPECT_EQ(ledger.depositBalance(44),hidden+400);ASSERT_EQ(ledger.spendableInputs().size(),1u);
  ICryptoNoteProtocolQueryStub protocol;
  {
    CryptoNoteProtocolHandler handler(currency,dispatcher,*core,nullptr,logger,1,0);NodeServer p2p(dispatcher,handler,logger);
    RpcServerConfig rpcConfig;RpcServer rpc(rpcConfig,dispatcher,logger,*core,p2p,protocol);
    CryptoPQ::Hash256 genesisId{},txid{};std::copy(chain.data,chain.data+32,genesisId.begin());
    const auto id=getObjectHash(ordinary.tx);std::copy(id.data,id.data+32,txid.begin());
    auto proof=makePqPaymentProof(genesisId,txid,{owner.viewPub,owner.spendPub,44},{{0,ordinary.outputRhos[0]}});
    COMMAND_RPC_CHECK_TRANSACTION_PROOF::request request{};request.transaction_id=Common::podToHex(id);
    request.destination_address=encodePqAddress(pqWalletAddress(owner,parameters::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX),pqBech32Hrp(true));
    request.signature=encodePqPaymentProof(proof,true);COMMAND_RPC_CHECK_TRANSACTION_PROOF::response response{};
    ASSERT_TRUE(CompactPqRpcTestAccess::check(rpc,request,response));EXPECT_TRUE(response.spend_authority_valid);EXPECT_EQ(response.received_amount,400u);
    proof.entries[0].rho[0]^=1;request.signature=encodePqPaymentProof(proof,true);
    ASSERT_TRUE(CompactPqRpcTestAccess::check(rpc,request,response));EXPECT_FALSE(response.spend_authority_valid);EXPECT_EQ(response.received_amount,0u);
  }
  const auto note=receive(deposit,0,owner,chain);
  const auto transfer=buildCompactPqTransaction({note},{{{owner.viewPub,owner.spendPub,hidden-fee,0},true}},{ownerAuth},chain,fee);
  EXPECT_FALSE(CompactPqChainTestAccess::at(core->get_blockchain_storage(),transfer,16));
  ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp));timestamp+=step;
  EXPECT_FALSE(CompactPqChainTestAccess::at(core->get_blockchain_storage(),transfer,16));
  EXPECT_TRUE(CompactPqChainTestAccess::at(core->get_blockchain_storage(),transfer,17));
  const auto publicSpend=buildPqTransaction(ledger.spendableInputs(),{{owner.viewPub,owner.spendPub,350}},
      owner.spendPub,owner.spendSk,0,{},signing);
  for(const auto& tx:{transfer,publicSpend})ASSERT_TRUE(admit(*core,tx));
  ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp,{transfer,publicSpend}));timestamp+=step;
  EXPECT_EQ(reserve(*core),hidden-fee);
  ASSERT_TRUE(core->deinit());core.reset(new Core(currency,nullptr,logger,dispatcher));ASSERT_TRUE(core->init(config,minerConfig,false));
  gen.setBlockchain(&core->get_blockchain_storage());EXPECT_EQ(reserve(*core),hidden-fee);
  for(const auto& tx:{deposit,ordinary.tx,transfer,publicSpend}){
    Transaction stored;ASSERT_TRUE(core->getTransaction(getObjectHash(tx),stored,false));EXPECT_EQ(toBinaryArray(stored),toBinaryArray(tx));
  }
  core->get_blockchain_storage().rollbackBlockchainTo(14);EXPECT_EQ(reserve(*core),0u);
  ledger.rollbackToHeight(15);EXPECT_EQ(ledger.balance(),0u);
  for(const auto& tx:{deposit,ordinary.tx}){
    BlockInfo used,failed;EXPECT_TRUE(core->get_blockchain_storage().checkTransactionInputs(tx,used,failed));
    bool pooled=false;for(const auto& p:core->getMemoryPool())if(p.id==getObjectHash(tx))pooled=true;
    if(!pooled)ASSERT_TRUE(admit(*core,tx));
  }
  ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp,{deposit,ordinary.tx}));EXPECT_EQ(reserve(*core),hidden);
  ASSERT_TRUE(core->deinit());
}
TEST(CompactChain,BlockVerifyBudgetTemplateAndAdmissionCooldown){
  struct CountingCore : Core {
    using Core::Core;
    mutable std::atomic<unsigned> workerChecks{0};
    mutable std::atomic<uint32_t> lastWorkerHeight{0};
    bool prevalidateBlockProofOfWork(const Block& b, PrevalidatedBlockProof& proof) const override {
      ++workerChecks;
      lastWorkerHeight = get_block_height(b);
      return Core::prevalidateBlockProofOfWork(b, proof);
    }
  };
  Logging::ConsoleLogger logger(Logging::ERROR);
  const auto currency=CurrencyBuilder(logger).testnet(true).compactPqActivationHeight(15)
      .compactPqBlockVerifyBudget(1).currency();
  auto path=std::filesystem::temp_directory_path()/(std::string("compact-budget-")+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directory(path));
  CoreConfig config;config.configFolder=path.string();MinerConfig minerConfig;System::Dispatcher dispatcher;
  auto core=std::make_unique<CountingCore>(currency,nullptr,logger,dispatcher);ASSERT_TRUE(core->init(config,minerConfig,false));
  test_generator gen(currency);gen.setBlockchain(&core->get_blockchain_storage());AccountBase miner;miner.generate();
  const auto chain=currency.genesisBlockHash();Block genesis;ASSERT_TRUE(core->getBlockByHash(chain,genesis));
  std::vector<size_t> sizes;gen.addBlock(genesis,0,0,sizes,0);
  uint64_t timestamp=static_cast<uint64_t>(std::time(nullptr))-86400;const auto step=currency.difficultyTarget()*10;
  for(unsigned i=0;i<14;++i){ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp));timestamp+=step;}
  const auto owner=derivePqWalletKeys(CryptoPQ::SeedMaster{{105}});
  PqInputAuth minerAuth;minerAuth.spendPub=miner.pqSpendPk();minerAuth.spendSk=miner.pqSpendSk();
  const uint64_t fee=50;
  auto deposit=[&](uint32_t height){
    Block block;if(!core->getBlockByHash(core->getBlockIdByHeight(height),block))throw std::runtime_error("block");
    CompactPqSpendInput funding;funding.source={getObjectHash(block.baseTransaction),0,block.baseTransaction.outputs[0],true,true};
    funding.opening.amount=block.baseTransaction.outputs[0].amount;funding.opening.rho=CryptoPQ::coinbaseRho(miner.pqSpendPk(),height,0);
    return buildCompactPqTransaction({funding},{{{owner.viewPub,owner.spendPub,funding.opening.amount-fee,44,17},true}},{minerAuth},chain,fee);
  };
  const auto a=deposit(1),b=deposit(2),c=deposit(3);
  ASSERT_EQ(parameters::compactPqVerifyWeight(a.inputs.size(),a.outputs.size()),1u);
  const auto prechecks=core->get_blockchain_storage().compactPrecheckCount();
  ASSERT_TRUE(admit(*core,a));ASSERT_TRUE(admit(*core,b));
  EXPECT_EQ(core->get_blockchain_storage().compactPrecheckCount(),prechecks+2);
  // The miner template respects the budget: one of the two pooled compact txs.
  {
    Block tmpl;Difficulty difficulty=0;uint32_t height=0;
    ASSERT_TRUE(core->get_block_template_pq(tmpl,miner.pqViewPk(),miner.pqSpendPk(),difficulty,height,BinaryArray()));
    EXPECT_EQ(tmpl.transactionHashes.size(),1u);
  }
  // Consensus: a block carrying both exceeds the budget and is invalid.
  const auto tip=core->get_tail_id();
  EXPECT_FALSE(mine(*core,currency,gen,miner,timestamp,{a,b}));EXPECT_EQ(core->get_tail_id(),tip);
  Block syncBlock;
  ASSERT_TRUE(prepareBlock(*core,currency,gen,miner,timestamp,{a},syncBlock));
  Checkpoints checkpoints(logger);
  ASSERT_TRUE(checkpoints.add_checkpoint(core->getCurrentBlockchainHeight(),
      Common::podToHex(get_block_hash(syncBlock))));
  core->set_checkpoints(std::move(checkpoints));
  std::optional<PrevalidatedBlockProof> checkpointProof;
  EXPECT_EQ(core->checkCompactBlockPow(syncBlock,checkpointProof),CompactBlockPowStatus::Valid);
  EXPECT_FALSE(checkpointProof);
  core->set_checkpoints(Checkpoints(logger));
  CryptoNoteProtocolHandler handler(currency,dispatcher,*core,nullptr,logger,1);
  NOTIFY_RESPONSE_GET_OBJECTS::request syncResponse{};
  syncResponse.current_blockchain_height=core->getCurrentBlockchainHeight()+1;
  syncResponse.blocks.push_back({Common::asString(toBinaryArray(syncBlock)),{Common::asString(toBinaryArray(a))}});
  CryptoNoteConnectionContext syncContext{};
  syncContext.m_state=CryptoNoteConnectionContext::state_synchronizing;
  syncContext.m_requested_objects.insert(get_block_hash(syncBlock));
  syncContext.m_last_response_height=syncResponse.current_blockchain_height-1;
  BinaryArray response;
  bool handled=false;
  handler.handleCommand(true,NOTIFY_RESPONSE_GET_OBJECTS::ID,LevinProtocol::encode(syncResponse),
      response,syncContext,handled);
  ASSERT_TRUE(handled);
  ASSERT_EQ(core->get_tail_id(),get_block_hash(syncBlock));
  timestamp+=step;

  // Replay the same compact block and its valid child through the parallel sync path.
  const auto syncHeight=core->getCurrentBlockchainHeight()-1;
  ASSERT_TRUE(mine(*core,currency,gen,miner,timestamp));
  Block syncChild;
  ASSERT_TRUE(core->getBlockByHash(core->get_tail_id(),syncChild));
  core->get_blockchain_storage().rollbackBlockchainTo(syncHeight-1);
  ASSERT_EQ(core->get_tail_id(),tip);
  std::optional<PrevalidatedBlockProof> unknownParentProof;
  EXPECT_EQ(core->checkCompactBlockPow(syncChild,unknownParentProof),CompactBlockPowStatus::MissingParent);
  EXPECT_FALSE(unknownParentProof);
  syncResponse.blocks.push_back({Common::asString(toBinaryArray(syncChild)),{}});
  ++syncResponse.current_blockchain_height;
  CryptoNoteProtocolHandler parallelHandler(currency,dispatcher,*core,nullptr,logger,2);
  for (bool checkpointChild : {false, true}) {
    if (checkpointChild) {
      core->get_blockchain_storage().rollbackBlockchainTo(syncHeight - 1);
      Checkpoints anchors(logger);
      ASSERT_TRUE(anchors.add_checkpoint(syncHeight + 1, Common::podToHex(get_block_hash(syncChild))));
      core->set_checkpoints(std::move(anchors));
    }
    core->workerChecks = 0;
    CryptoNoteConnectionContext replayContext{};
    replayContext.m_state = CryptoNoteConnectionContext::state_synchronizing;
    replayContext.m_requested_objects.insert(get_block_hash(syncBlock));
    replayContext.m_requested_objects.insert(get_block_hash(syncChild));
    replayContext.m_last_response_height = syncResponse.current_blockchain_height - 1;
    handled = false;
    parallelHandler.handleCommand(true, NOTIFY_RESPONSE_GET_OBJECTS::ID, LevinProtocol::encode(syncResponse),
                                  response, replayContext, handled);
    ASSERT_TRUE(handled);
    ASSERT_EQ(core->get_tail_id(), get_block_hash(syncChild));
    EXPECT_EQ(core->workerChecks.load(), checkpointChild ? 1u : 2u);
    if (checkpointChild) EXPECT_EQ(core->lastWorkerHeight.load(), syncHeight);
  }
  core->set_checkpoints(Checkpoints(logger));
  timestamp+=step;

  Block liteBlock;
  ASSERT_TRUE(prepareBlock(*core,currency,gen,miner,timestamp,{b},liteBlock));
  NOTIFY_NEW_LITE_BLOCK::request liteResponse{};
  liteResponse.current_blockchain_height=core->getCurrentBlockchainHeight()+1;
  liteResponse.block=Common::asString(toBinaryArray(liteBlock));
  CryptoNoteConnectionContext announcementContext{};
  announcementContext.m_state=CryptoNoteConnectionContext::state_normal;
  handled=false;
  handler.handleCommand(true,NOTIFY_NEW_LITE_BLOCK::ID,LevinProtocol::encode(liteResponse),
      response,announcementContext,handled);
  ASSERT_TRUE(handled);
  ASSERT_EQ(core->get_tail_id(),get_block_hash(liteBlock));
  timestamp+=step;
  // A proof that fails behind valid signatures is rejected at admission, and the
  // spent outpoint is then refused at admission even with an honest proof ...
  auto bad=c;bad.compactProof[bad.compactProof.size()/2]^=1;
  CryptoPQ::Hash256 digest;ASSERT_TRUE(compactPqSigningDigest(bad,chain,0,digest));
  bad.pqSignatures[0]=CryptoPQ::dsa_sign(minerAuth.spendSk,digest.data(),digest.size());
  const auto work=compactPqVerificationWork();
  EXPECT_FALSE(admit(*core,bad));EXPECT_EQ(compactPqVerificationWork()-work,1u);
  EXPECT_FALSE(admit(*core,c));EXPECT_EQ(compactPqVerificationWork()-work,1u);
  // ... while blocks are never judged by the cool-down: a block's own
  // transactions arrive kept-by-block (the P2P NOTIFY_NEW_BLOCK path), skip
  // phase one, and are fully verified by block validation instead.
  {tx_verification_context tvc{};ASSERT_TRUE(core->handle_incoming_tx(toBinaryArray(c),tvc,true));EXPECT_FALSE(tvc.m_verification_failed);}
  Block fullBlock;
  ASSERT_TRUE(prepareBlock(*core,currency,gen,miner,timestamp,{c},fullBlock));
  NOTIFY_NEW_BLOCK::request fullResponse{};
  fullResponse.current_blockchain_height=core->getCurrentBlockchainHeight()+1;
  fullResponse.b={Common::asString(toBinaryArray(fullBlock)),{Common::asString(toBinaryArray(c))}};
  handled=false;
  handler.handleCommand(true,NOTIFY_NEW_BLOCK::ID,LevinProtocol::encode(fullResponse),
      response,announcementContext,handled);
  ASSERT_TRUE(handled);
  ASSERT_EQ(core->get_tail_id(),get_block_hash(fullBlock));
  ASSERT_TRUE(core->deinit());
}
TEST(CompactChain,CompetingForkRestoresReserveAndHiddenInputs){
  Logging::ConsoleLogger logger(Logging::ERROR);
  const auto currency=CurrencyBuilder(logger).testnet(true).compactPqActivationHeight(15).currency();
  const auto root=std::filesystem::temp_directory_path()/(std::string("compact-fork-")+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
  ASSERT_TRUE(std::filesystem::create_directories(root/"left"));ASSERT_TRUE(std::filesystem::create_directory(root/"right"));
  CoreConfig leftConfig,rightConfig;leftConfig.configFolder=(root/"left").string();rightConfig.configFolder=(root/"right").string();
  MinerConfig minerConfig;System::Dispatcher dispatcher;
  auto left=std::make_unique<Core>(currency,nullptr,logger,dispatcher);
  auto right=std::make_unique<Core>(currency,nullptr,logger,dispatcher);
  ASSERT_TRUE(left->init(leftConfig,minerConfig,false));ASSERT_TRUE(right->init(rightConfig,minerConfig,false));
  test_generator gen(currency);gen.setBlockchain(&left->get_blockchain_storage());AccountBase miner;miner.generate();
  const auto chain=left->getBlockIdByHeight(0);ASSERT_EQ(chain,right->getBlockIdByHeight(0));
  Block genesis;ASSERT_TRUE(left->getBlockByHash(chain,genesis));std::vector<size_t> empty;gen.addBlock(genesis,0,0,empty,0);
  uint64_t timestamp=static_cast<uint64_t>(std::time(nullptr))-86400;const auto step=currency.difficultyTarget()*10;
  const auto mirror=[&](Core& from,Core& to){
    Block block;if(!from.getBlockByHash(from.get_tail_id(),block))return false;
    std::vector<BinaryArray> bodies;
    for (const auto& id : block.transactionHashes) {
      Transaction tx;
      if (!from.getTransaction(id, tx, false)) return false;
      bodies.push_back(toBinaryArray(tx));
    }
    block_verification_context context{};
    to.acceptNetworkBlock(block, bodies, nullptr, context, false);
    return context.m_added_to_main_chain && !context.m_verification_failed;
  };
  for(unsigned i=0;i<14;++i){ASSERT_TRUE(mine(*left,currency,gen,miner,timestamp));timestamp+=step;ASSERT_TRUE(mirror(*left,*right));}
  Block first;ASSERT_TRUE(left->getBlockByHash(left->getBlockIdByHeight(1),first));
  const uint64_t amount=first.baseTransaction.outputs.at(0).amount,fee=50;
  CompactPqSpendInput funding;funding.source.prevTxid=getObjectHash(first.baseTransaction);funding.source.output=first.baseTransaction.outputs[0];
  funding.source.exists=funding.source.spendable=true;funding.opening.amount=amount;funding.opening.rho=CryptoPQ::coinbaseRho(miner.pqSpendPk(),1,0);
  PqInputAuth minerAuth;minerAuth.spendPub=miner.pqSpendPk();minerAuth.spendSk=miner.pqSpendSk();
  const auto owner=derivePqWalletKeys(CryptoPQ::SeedMaster{{91}});
  const auto deposit=buildCompactPqTransaction({funding},{{{owner.viewPub,owner.spendPub,amount/2,0},true},{{owner.viewPub,owner.spendPub,amount-amount/2-fee,0},true}},{minerAuth},chain,fee);
  ASSERT_TRUE(admit(*left,deposit));
  // The receiving node first sees this transaction inside the accepted block.
  ASSERT_EQ(right->getPoolTransactionsCount(), 0u);
  struct PoolReader : ICoreObserver {
    explicit PoolReader(Core& core) : core(core) {}
    Core& core;
    std::future<size_t> count;
    unsigned updates = 0;
    void blockchainUpdated() override {
      if (++updates != 1) return;
      count = std::async(std::launch::async, [this] { return core.getPoolTransactionsCount(); });
      // An independent pool reader must be able to finish inside the callback.
      EXPECT_EQ(count.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    }
  } observer(*right);
  ASSERT_TRUE(mine(*left,currency,gen,miner,timestamp,{deposit}));timestamp+=step;
  ASSERT_TRUE(right->addObserver(&observer));
  const bool applied = mirror(*left, *right);
  EXPECT_FALSE(mirror(*left, *right));
  ASSERT_TRUE(right->removeObserver(&observer));
  ASSERT_TRUE(applied);
  ASSERT_EQ(observer.updates, 1u);
  ASSERT_EQ(observer.count.get(), 0u);
  ASSERT_EQ(reserve(*left),amount-fee);ASSERT_EQ(reserve(*right),amount-fee);
  ASSERT_EQ(right->getPoolTransactionsCount(), 0u);
  const auto forkParent=left->get_tail_id();
  auto a=receive(deposit,0,owner,chain),b=receive(deposit,1,owner,chain);
  PqInputAuth auth;auth.spendPub=owner.spendPub;auth.spendSk=owner.spendSk;
  const auto transfer=buildCompactPqTransaction({a,b},{{{owner.viewPub,owner.spendPub,amount-2*fee,0},true},{{owner.viewPub,owner.spendPub,0,0},true}},{auth,auth},chain,fee);
  ASSERT_TRUE(admit(*left,transfer));ASSERT_TRUE(mine(*left,currency,gen,miner,timestamp,{transfer}));timestamp+=step;
  ASSERT_EQ(reserve(*left),amount-2*fee);ASSERT_EQ(right->get_tail_id(),forkParent);
  auto received=receive(transfer,0,owner,chain);
  const auto withdrawal=buildCompactPqTransaction({received},{{{owner.viewPub,owner.spendPub,amount-3*fee,0},false}},{auth},chain,fee);
  // Feed honestly generated blocks from an independently maintained competing
  // chain into normal Core admission until cumulative work selects that fork.
  bool switched=false;unsigned branchBlocks=0;
  for(;branchBlocks<6&&!switched;++branchBlocks){
    gen.setBlockchain(&right->get_blockchain_storage());ASSERT_TRUE(mine(*right,currency,gen,miner,timestamp+7));timestamp+=step;
    Block block;ASSERT_TRUE(right->getBlockByHash(right->get_tail_id(),block));block_verification_context context{};
    PrevalidatedBlockProof precomputed;
    ASSERT_TRUE(left->prevalidateBlockProofOfWork(block,precomputed));
    std::optional<PrevalidatedBlockProof> proof=precomputed;
    EXPECT_EQ(left->checkCompactBlockPow(block,proof),CompactBlockPowStatus::Valid);
    left->handle_incoming_block(block,context,false,false);ASSERT_FALSE(context.m_verification_failed);
    switched=left->get_tail_id()==right->get_tail_id();
  }
  ASSERT_TRUE(switched);ASSERT_GE(branchBlocks,2u);EXPECT_EQ(reserve(*left),amount-fee);
  EXPECT_TRUE(left->get_blockchain_storage().haveTransaction(getObjectHash(deposit)));
  EXPECT_FALSE(left->get_blockchain_storage().haveTransaction(getObjectHash(transfer)));
  BlockInfo restoredUsed,restoredFailed,orphanUsed,orphanFailed;
  EXPECT_TRUE(left->get_blockchain_storage().checkTransactionInputs(transfer,restoredUsed,restoredFailed));
  EXPECT_FALSE(left->get_blockchain_storage().checkTransactionInputs(withdrawal,orphanUsed,orphanFailed));
  // Restart on the selected fork, then confirm the restored input spend and
  // public withdrawal through normal admission. No forced rollback API is used.
  const auto selectedTip=left->get_tail_id();ASSERT_TRUE(left->deinit());left.reset();
  left=std::make_unique<Core>(currency,nullptr,logger,dispatcher);ASSERT_TRUE(left->init(leftConfig,minerConfig,false));
  ASSERT_EQ(left->get_tail_id(),selectedTip);ASSERT_EQ(reserve(*left),amount-fee);
  bool pooled=false;for(const auto& tx:left->getMemoryPool())if(tx.id==getObjectHash(transfer))pooled=true;
  if(!pooled)ASSERT_TRUE(admit(*left,transfer));
  gen.setBlockchain(&left->get_blockchain_storage());ASSERT_TRUE(mine(*left,currency,gen,miner,timestamp,{transfer}));timestamp+=step;
  ASSERT_EQ(reserve(*left),amount-2*fee);ASSERT_TRUE(admit(*left,withdrawal));
  ASSERT_TRUE(mine(*left,currency,gen,miner,timestamp,{withdrawal}));ASSERT_EQ(reserve(*left),0u);
  ASSERT_TRUE(left->deinit());ASSERT_TRUE(right->deinit());
}

}
int main(int argc,char** argv){testing::InitGoogleTest(&argc,argv);return RUN_ALL_TESTS();}
