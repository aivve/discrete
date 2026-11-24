#pragma once
// Known-answer vectors for the HARDENED package, regenerated
// 2026-11-24 after the shape1 and shape2 pinv fixes (see
// docs/COMPACT-PQ-HARDENING.md, "Shape1 production-mask fix").
// The shape2 correction moved only the five 2-note entries
// (cases 2, 4, 6, 9, 10); all other entries are unchanged.
// Deterministic: mixed_test drives every case from one fixed PRNG
// stream with test-only coins, so these constants are stable
// across runs and platforms for the same package code. Only the
// 4-note entries are asserted as KAT by mixed_test; every entry
// is asserted for count and every case for verify/negatives.
struct CompactProofVector { size_t size; const char* sha3; };
static const CompactProofVector compactProofVectors[] = {
  {23347, "24e7d27eaa34783e294e259522b8e52f468a1efa15ba674255504c251e4ecd6a"},
  {25660, "4dabfeb8aae2604a26a8a36b833d91ed63d4e1d53da0d96f6454745b34d86053"},
  {23320, "7d782fefaeaa616cc05a92774a940220508f3ddf8d2360c562d7522604ba9044"},
  {25652, "65eea3ee4cd9b36f102eb39218df6ef8cbdbc5385a55f9caacc352ad5f2d0a17"},
  {28617, "30a5144b13232fc6e6a9b6f351862a807aa6cfcf7c8a16ae46f51ef4c7e23a94"},
  {25647, "b59b452a7787a260846b87077b941563574034ef0f24bc7ae7e5f1df3d88dce2"},
  {28619, "24baad84a3fc82668bbcff34fd1ad958218ecc3910b17c3588d2be5b6f233f94"},
  {30833, "d33baa430bb3f18326c352d2e2aa521bad3d66999d9de7660f6be4a27b03b3dd"},
  {25651, "e6ecf5192a7d4f9d17f08d31689d055a42f962469385d2f9b02b407c007b5117"},
  {25646, "aedceaf1073e509880a34db9062cf90fee73a3d3a9bb5829828e7de2e3fb6659"},
  {30852, "9e9b5e33f31121cb025cb2f8ae88723c562aca3d3e2d7b8880f040a7665c4ecc"},
  {28607, "566ad993a7fe7089e84948c8bc9571a467cc91486411de391c68c4795bc527a9"},
  {30862, "e120260a7f84725c5d6af7a4d794302f2ccc331e58bf34de331c4ae3ba5d9aa2"},
  {30829, "a598384e3d212557de2b647be6a0a7f08ff93761690aa04273cd2f2086f95806"},
  {30826, "2dc14ea4d1f485cd7352c1e5751312b8126ebff4ec155b79ac67b6b34a39b4b7"},
  {30846, "f68b41ce8935269d3abf65e9d846e7984cea096ff6d0d1f76df9c7faf7f5a50e"},
  {30851, "d07ad4aba81c0f8126180a68cd8932a415c1c4f7b63573cf874325a4922e2c3f"},
  {30839, "8df1f8700a59de9a07c78023f20f4e5cd5d8f0acebb467058adb71e2346ddf64"},
  {30843, "4c8831123d448d41adf1249e4e32b8ec4d937061291eb91fe6e2fef4b6299622"},
  {30841, "3039aa671d6db81cdd832ee11ec2f195488a42883c2c7dec8105c545f35f3177"},
  {30835, "a311f156e2ddf60ac152e6a5046904a1ebca1cecd1044ed736f57215f80d6302"},
  {30846, "cf80f8c30d671e09ee0dde148908db4c241e23e9f26261dfd1899a4a87f8af8e"},
  {30840, "8f8f217ec69a398bc48b8ede3de1c2b9c0c4f979cc4c8e78b749e10bec8c7d8f"},
  {30845, "aadd90c9197b668c5873f6280c0523e2305fe92abf0afc1ff54fafbc9a1f0c81"},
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
