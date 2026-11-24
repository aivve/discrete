#pragma once
// Frozen known-answer vectors agreed by Windows clang-cl, Linux GCC and
// Linux ASan/UBSan qualification on 2026-09-10. Test-only deterministic coins.
// Never regenerate these constants as part of a test run.
//
// Stage-2 prep note (2026-11-24): these are PRE-HARDENING (v1-era) vectors.
// They are retained deliberately in two roles: (1) the last known-good KAT
// for the September package, and (2) negative cross-version reference --
// hardened-package proofs differ in size and domain, and v1 proofs must
// reject under the hardened verifier (the standalone harness cross-version
// modes exercise that mechanism). Regeneration against the hardened package
// is BLOCKED by the shape1 finding in docs/COMPACT-PQ-HARDENING.md
// (Stage-2 prep section): mixed_test fails its first case at verify, so
// these constants stay frozen until that is fixed.
struct CompactProofVector { size_t size; const char* sha3; };
static const CompactProofVector compactProofVectors[] = {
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
