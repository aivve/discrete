#pragma once
// Known-answer vectors for the HARDENED package, regenerated
// 2026-11-26 after the second transcript change on top of 1e356d8c:
// per-repetition Schwartz-Zippel combiner seeds in accumulate2 and
// one domain per exact-l2 block in accumulate_l2 (see
// docs/COMPACT-PQ-HARDENING.md, "Schwartz-Zippel domains and N1
// forgery negative"). Every entry moved again.
// (History: 2026-11-25 regeneration after the F1(b) transcript fix,
// kept below as compactProofVectorsHardenedNov25; 2026-11-24 after
// the shape1/shape2 pinv fixes.)
// Deterministic: mixed_test drives every case from one fixed PRNG
// stream with test-only coins, so these constants are stable
// across runs and platforms for the same package code. Only the
// 4-note entries are asserted as KAT by mixed_test; every entry
// is asserted for count and every case for verify/negatives.
struct CompactProofVector { size_t size; const char* sha3; };
static const CompactProofVector compactProofVectors[] = {
  {23349, "226f07325c24d37b88c61f69903d56d39cee3ed5c8aa9ae6553ad9cf7ea96027"},
  {25659, "b83ee92fbb15a211e1555fe7a0c7bc20bec43c7b6b2376289ab8ecff12f7d947"},
  {23342, "a2104218261e9d7231f45b9991ebde7925be51415f9fe84bd6fbb26fdbe01353"},
  {25653, "ba48a9a239e49300fe930d644e458b7bb001bfaf0c05f7ecaa12050c4d8a9bf7"},
  {28617, "9236252a81ea4db8a9d58bb85e86370c8c399b4e18aabbd4582b2a6bd10628ec"},
  {25637, "308cad2937fc4bf7fe0ea763730834910f74ce5d04930b046f7398a4c8927f6e"},
  {28619, "46204c116b2910af5e22a5f2dd6357b27a0a187ffde01afa9466859c0552e79b"},
  {30834, "60e8ea10b53d32eb6c854344b69ca9fd47593b695862185cfbd6bbf49e7151ff"},
  {25650, "8847885048663842ec51089eca51d8623c75f2a695a0eb5522988ba06693d4ad"},
  {25647, "b3878a1077801d4ca0f4f4703ee9f15f9a83a4439cf75a98247c021c8a9a6875"},
  {30853, "c83bce1e70c46447c30dd1fac2d089234d5af96e97fac7dae13a6af99d2f4184"},
  {28607, "0cf7cbaa21b8d2d8b7ad8f9b5060da4b70b2c515946e7dfe685c9fe11cf07668"},
  {30862, "30562da26d301ce598bf880b5ceb61940893895f34d5e58c81b37c71077129ca"},
  {30829, "59dfe8fb9f148ef8584455169d73ed1921fbf4aaa177c7f73b17747070135f8c"},
  {30827, "c9ea470c306071b93ad63ddc1478ff5e3b23f85d29852b5471f3c0e4acd888e3"},
  {30846, "a98e5ce2ba4ad2e1612339e36fbd0372f834621a00eb428930eaf03818b62b3a"},
  {30851, "4f41ccdd2a9a3fd28d9f96c2ba258a38cd6e0eecf934de63d438856878e13932"},
  {30839, "ea3e2297a838f9a64bc12df8437de0805c5865ced2c22824ef0f6ec7fe77a517"},
  {30843, "da2637184eb4503c38c78b2cca58be2bd04aaffd145180ec887d971c05c3c12f"},
  {30841, "7ccdce282df8cfb148e676f7ed0af7277d34fd95a108e0ed131a3815c2a20822"},
  {30834, "507a174f57567508615b09ce4c736bb4a4acc3af410e2dd79bb00db97c8416b6"},
  {30845, "2d43a8435e232af10539c6d493591e90bfde6d9bc68c2c7bb327be5229db485f"},
  {30839, "17f6b989e3ef2f4a912ec2960808f3cb995043c5c0179495a9779dd593ece31a"},
  {30845, "7ac66c39b139d12d6831b13c429cc988d57ac76f795eda5a5e73e78a24b783d1"},
};

// 2026-11-25 vectors (1e356d8c: F1(b) fix only), retained as a
// cross-version reference. They do NOT verify under the current
// transcript.
static const CompactProofVector compactProofVectorsHardenedNov25[] = {
  {23348, "6216f1ec587bdbc27afbbe7f73618ff27a71c2cb553586e396207b9de1e2d492"},
  {25660, "a42016697fdd868ed7afae2e58b2b14abef085f61a19a4475a4e3dc8e93aa637"},
  {23342, "01ab981406d17078eebfa95b8614c2b6fd43130bcd43ca772bb46ed5f8618303"},
  {25651, "e305c8197feaed52719b2d404a53a7b38bffe02d8609333cc4c7c38cfc4d2a99"},
  {28618, "95342dc2b922685247e106119606ad84cc482a5ad9c4b6882182513c9cfb5006"},
  {25638, "47871c1e602de5cd1433d140102e96154dd2e4f9b1456e0bb3513d1dcff9a58f"},
  {28619, "0c34c0655c57dda3028d7ab0f59b80d7c70586b47de45cba4facef88d8f5db13"},
  {30834, "30bd6cce4eb1d3b9005f6c51d423c914a0243d43d34e40f0031e025b196bfdc4"},
  {25650, "82600abdb677f5ba6cdecb0098047f5404b517d2125034b04a85f7a40efadc24"},
  {25647, "c99c8fdda9260c4709c2cf4c9ac3a588c4187f42de89c0ea042b91e63a03e14e"},
  {30854, "6c1e706fa5d592331335d6438ca1c646c60c265299db82dfd94fcb4ac343db37"},
  {28608, "c985c52fe2266133b7c12550d977a9ee2f454a89b3fff62076e31ebe8c180032"},
  {30862, "b99b725106b507587df01a5580c8b6bea93374354c3bd73dd2ec4f38ade32373"},
  {30830, "d765ad2ea7888d7953a4829ddec6dbb954edf49ee679acbb3ffc69052cd84181"},
  {30827, "21429f1a2113ce6cf2f07f07205acd27a03738072a7aeb19b1db21e4e5d170dc"},
  {30845, "9742847248b6c20904324d1b04b5185cf2d6c80938615cb05ed792cbe9615915"},
  {30851, "218247ac876250d658e25a4130ba392b005982a99429106baf53a363c35198b1"},
  {30840, "2632184e6ae0b42a538e0043d69b6c3a7df3d0a0b8fe335638f0cd481a82ad74"},
  {30842, "078f7e9e98e835df979919d682ec97c1d0ff99572a268d0b7b03f2a39aa2a7cc"},
  {30840, "993e90d02891f5ca932ec3bb24745227dd2714d922e1e83b99760330a28832fe"},
  {30835, "84b63fd12fd45ccf839a8294e9ad1d2e3e923bc232d2447a4cb7584d99e8ae8b"},
  {30845, "bbcd28e6182dcd99c9a000db5f90703940572f91edb74c3ddccb815b90859024"},
  {30840, "45fce9ad01566fc12e5ce19a64f9c089146826f1322bb1d919c07b812144ef12"},
  {30843, "4c6de3116c8b1bff88f7dea6a0eb69492ec538ae45e29e71373869f8bd112b76"},
};

// Frozen September (v1-era, pre-hardening) vectors, retained as a
// negative cross-version reference: these size/hash constants
// describe proofs of the September package (transcript v1,
// unsourced matrix, KAPPA=128 parameter sets). They are NOT
// expected to verify under the hardened package -- the domain
// separation alone (v2 tags + parameter-set digest) makes v1
// proofs reject, and the standalone harness cross-version modes
// exercise that mechanism. Kept so the v1 KAT is never lost.
static const CompactProofVector compactProofVectorsSeptemberV1[] = {
  {25899, "0c6f8d615f6beb1d50f7ab64e830896cd7241044e819a0a47a044905e8dbb96f"},
  {25919, "b4d8f7bef7976462ef5a01cc4442eb308e248c36427849fdfc4d123ebcee8b1b"},
  {25906, "e733ad5b88855d6a9d15392ec74d08493ea9c138dabe5ab58887d8517dd9eab5"},
  {25895, "736e664163d4262d183b83a66d0d3d30baedcf89bd4d585dac01f6edc0487118"},
  {25881, "6baa3728ba48d619ee58444f572d70ef567def54367c16598d9ce3d76deffb51"},
  {25887, "fd559de99190f955d3135a0ce2bf462768c4803546b7bea8d45f6f15566e208b"},
  {25909, "68030163c1483c181a7039660b5ec8a5181ce3fcdc311780650c4d14025b11a7"},
  {25906, "92d8111da6360afd045b6fa5b68c7b90e15a933885dc3f1cbe45b5c3a074329a"},
  {25878, "b766b98e442b644c0188a5e06eb68ca1c87efe4c98aed4fa03caa0f7137b4eab"},
  {25889, "f2e100593e152108240e6f248b2d4e66f53543a95492adec0f981399dd01e64b"},
  {25899, "e005c16aa4e06c2a59e054b4099d0812fd378ec4801983b44e63e0f285cd0243"},
  {25892, "ca9d5447306db9b60340563f8d3d1371e8af6aaf5f4f30c3b1cb3bf862af773e"},
  {25911, "81ca867244c5a6c8c499e5a7ae456919a473c1dd04b026948420570bed812861"},
  {25892, "ad659f262edfe5fa5d6a427916e468e4e9a3c14ae4836be8a6902b150bba6d37"},
  {25890, "867783fa930aaf72f64426a7479e0c16a97c090b8315dbc716ebf23e75ea690d"},
  {25894, "c1fc4f0364bf992868a2db198c54fec99e64af5b5e59a9b1939156b872719512"},
  {25915, "519072737201a0792fe06a23f9a0c529518ef3053438ca6b58fa6cdbe6d84bdb"},
  {25907, "ed1d58793530588506e5752edaac20195b331e3849b645ac4baad475935b3dab"},
  {25888, "1c215db1c0fc2371bf544e3c39a442aced7bf7193a497056b20a47e490e7df78"},
  {25898, "e6ef474b4a8d00a58a21fa828a36a590c851d48edb6ca917addbf27fe3ff9862"},
  {25904, "155114698b052933f9a9aae61cc291397961b0a621b570cf810ca684df9dd257"},
  {25881, "3b8c402ca65b36047caad2f9fdc39482a471397f7a2e1cd75bb76175c3b9f3b4"},
  {25898, "4be271c3a033a6ec544e437ae1d40bfd75c6548fed15dbc94c330f8b5f61def9"},
  {25891, "f79c0c39d91a53816b8b1dbdf56e618c14c2066820b13fedcab8354ee3ad963e"},
};
