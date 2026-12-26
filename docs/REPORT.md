# CapnProtoCodeCert Technical Report (`v1.0.0`)

**Target:** [`capnproto/capnproto`](https://github.com/capnproto/capnproto) release tag `v1.6.1` (commit `354f098fb7c927abedfcf5cc1b913bbe3abc28db`, MIT)  
**Author:** Jordan D. Endres (`Independent Researcher`, Madison, WI; ORCID `0009-0007-1081-324X`; `https://jordanendres.com`) with AI assistance from Antigravity (`Gemini 4 Neon (XHigh)`)  
**Non-Affiliation:** Independent personal research; not affiliated with, endorsed by, or sponsored by Cloudflare, Sandstorm Development Group, the Cap'n Proto maintainers, Google LLC, or Google DeepMind.

---

## 1. Executive Summary

`CapnProtoCodeCert` is a Pure-`Init` Lean `4.37.0` real-code formal verification and C++17 ASan+UBSan differential testing suite for the zero-copy wire reader/builder (`capnp/layout.c++`, `capnp/serialize.c++`), dynamic schema validator (`capnp/schema-loader.c++`), HTTP/1.1 & WebSocket framing engine (`kj/compat/http.c++`), and zlib stream wrapper (`kj/compat/gzip.c++`) of `capnproto/capnproto@v1.6.1` [1, 2]. All formal proofs compile with `0` Mathlib, `0` `sorry`, `0` `native_decide`, `0` `Classical.choice`, and `0` `Quot.sound` (axioms strictly `<= {propext}`), consuming verbatim vendored `ConstellationCore v1.8.0` [7] across 8 core pillars (`MemLayout`, `ByteSec`, `CryptoPrim`, `Protocol`, `WireJson`, `CertComb`, `PairwiseWitness`, `BugCert`; `33` canon references, `PIN_VERIFIED`, `0` duplicate candidates).

The repository proves **120** project-owned public theorems (**104** zero-axiom `[]`, **16** `[propext]`) alongside **368** vendored canon theorems (**488** public theorems total), pins **25** anonymous headline restatements and **56** `#guard_msgs` axiom checks in `lean/Challenge.lean`, refutes **10/10** lowercase negative controls (`lean/neg/neg_01..10_*.lean`), achieves **200/200** bit-exact parity (`100` accept / `100` reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `max_abs_drift = 0.0`, `PASS_EXACT_PARITY`) against **45** compiled live C++17 ASan+UBSan `capnproto/capnproto@v1.6.1` translation units [3], and catches **10/10** historical and mutant reversions (`H1`–`H8`, `M1`–`M2`) inside disposable `TemporaryDirectory()` executions (`live_repo_unchanged = true`). Anti-Goodhart Dual-TCB accounting places the Tier-1 specification at **2.0572%** (`105 / 5,104` project-owned LOC excluding `5,169` code LOC of vendored canon; `1.0221%` across `10,273` full-repo LOC; exact `0`-LOC delta vs `rc trust-audit boundary`).

---

## 2. Upstream Pin & Historical Security Grounding (`v1.6.1`)

Upstream `capnproto/capnproto` is shallow-cloned read-only into gitignored `third_party/capnproto/` at tag `v1.6.1` (commit `354f098fb7c927abedfcf5cc1b913bbe3abc28db`, MIT). Thirty-six core files—the primary `capnp/` and `kj/` implementation sources and headers, `LICENSE`, `RELEASE_VERSION`, and six 2022–2026 official `security-advisories/*.md` documents—are LF-canonically SHA-256-locked in `artifacts/upstream_pin.json` and audited live by `scripts/audit_live_capnproto.py`.

Eight already-patched historical vulnerability classes (`H1`–`H8`) plus two structural zero-copy mutants (`M1`–`M2`) are formally specified, proved, and tested defensively:

1. **H1 (`CVE-2022-46149`, `GHSA-qqff-4vw4-f6hx` / `GHSA-4595-5542-72c5`, commits `25d34c67` & `7b67df79`):** `WireHelpers::getWritableListPointer` (`layout.c++:1335-1340`) and `ListBuilder::getPointerElement` (`layout.h:1200-1207`) preserve `ptr` at the element start and add `structDataSize / 8` on pointer access so `ListBuilder::asReader()` never double-shifts into out-of-bounds memory.
2. **H2 (`GHSA-q823-6r32-vvqx` & `2026-03-12-0`, commits `3c09a051` & `28731820`):** `FlatArrayMessageReader` (`serialize.c++:44-50`) rejects `segmentCount == 0` (`raw = 0xFFFFFFFF` 32-bit wrap), and `InputStreamMessageReader` (`serialize.c++:188-206`) accumulates `uint64_t totalWords` instead of 32-bit `uint` so multi-segment sums cannot wrap below `traversalLimitInWords`.
3. **H3 (`GHSA-4595-5542-72c5`, commit `3fb511f2`):** `SchemaLoader::Impl::isGroupReferenceValid` (`schema-loader.c++:2219-2240`), `isGroupScopeConsistent` (`2251-2256`), and `applyStructSizeRequirement` (`2295-2328`, recursive propagation `2322-2326`) verify exact group ownership (`scopeId == parentId`, struct-group kind) and recursively propagate nested group size growth to the enclosing root struct.
4. **H4 (`GHSA-q823-6r32-vvqx`, commits `7eb41479` & `691582b5`):** `SchemaLoader` (`schema-loader.c++:427-482`) widens `discriminantOffset` and `slot.getOffset()` to `uint64_t` before bit/pointer multiplication (eliminating 32-bit wrap) and enforces strict `nonDiscriminantPos < fields.size()` (preventing off-by-one OOB write to `membersByDiscriminant`).
5. **H5 (`CVE-2026-32240`, `GHSA-vpcq-mx5v-32wm`, commit `2744b3c0`):** `HttpInputStreamImpl::readChunkHeader` (`kj/compat/http.c++:1475-1476`) enforces an overflow-checked 64-bit hexadecimal accumulator (`value <= (uint64_t(kj::maxValue) >> 4)`) consistent with RFC 9112 Section 7.1 [4], rejecting `>= 2^64` chunk sizes that previously wrapped modulo `2^64`.
6. **H6 (`CVE-2026-32239`, `GHSA-qjx3-pp3m-9jpm` & `GHSA-q823-6r32-vvqx`, commits `2744b3c0` & `69a58715`):** KJ-HTTP `Content-Length` parsing requires a leading ASCII digit (`'0'..'9'`) with zero trailing garbage before `strtoull` (rejecting negative values like `"-1"`), and `consumeHeaderName` (`kj/compat/http.c++:919-942`) forbids whitespace before `':'` per RFC 9112 Section 5.1 [4].
7. **H7 (`CVE-2023-48230`, `GHSA-4595-5542-72c5` & `GHSA-6gc6-qj5v-2x7h`, commits `e7f22da9`, `d4a7e272` & `15b29e96`):** `kj::WebSocket` (`kj/compat/http.c++`) enforces RFC 6455 [5] control-frame length `<= 125`, non-fragmentation (`FIN = 1`), zero reserved bits on control/continuation frames per RFC 7692 [6] (`RSV1 = 0`), and exact control-frame payload allocation without the 4-byte compression-trailer heap leak during interleaved fragmented compressed messages.
8. **H8 (`GHSA-6gc6-qj5v-2x7h`, commit `96f52630`):** `GzipOutputContext::setInput` and `GzipInputStream::readImpl` (`kj/compat/gzip.c++`) guard `in.size() <= UINT_MAX` and clamp `maxBytes` to `kj::min(maxBytes, UINT_MAX)` before casting to zlib `uInt`, preventing 64-to-32-bit silent truncation and inflated byte-produced accounting.
9. **M1 (`CAPNPROTO-MUT-M1`):** `WireHelpers::followFars` (`layout.c++:571-618`) enforces 2-word landing-pad containment for double-far pointers (`(1 + isDoubleFar) * POINTER_SIZE_IN_WORDS`) and 8-byte word alignment; weakening the guard to 1 word exposes a live heap-buffer-overflow on double-far pads placed at the final word of a segment.
10. **M2 (`CAPNPROTO-MUT-M2`):** `WireHelpers::readStructPointer` (`layout.c++`) and `ReadLimiter` (`arena.h`) enforce `nestingLimit > 0` (default `64`) and monotonic non-zero per-object read-amplification accounting (`max(1, objWords)`); disabling `nestingLimit > 0` admits unbounded pointer-chain recursion.

---

## 3. Five-Pillar Pure-`Init` Lean `4.37.0` Architecture & Exact Axiom Ledger

The Lean proof tree (`lean/lakefile.toml`, `moreLeanArgs = ["-DwarningAsError=true", "-Dwarn.sorry=true"]`) separates a **105-LOC** Tier-1 security specification (`lean/CapnProtoCodeCert/Spec/SecuritySpec.lean`, zero Tier-2 imports) from Tier-2 executable models (`695` LOC) and disjoint machine-checked proofs (`1,870` LOC), re-exporting `CapnProtoCodeCert.BugInjection.All` from root `lean/CapnProtoCodeCert.lean`.

### 3.1 Headline Soundness & Compositional Theorems

- **Pillar 1 (`WireLayoutBounds`):** `CapnProtoCodeCert.Proofs.WireLayoutBounds.cpListPtrAccessClean_sound`, `CapnProtoCodeCert.Proofs.WireLayoutBounds.cpListPtrAccessClean_byte_subwindow`, `CapnProtoCodeCert.Proofs.WireLayoutBounds.cpSegTableClean_sound`, `CapnProtoCodeCert.Proofs.WireLayoutBounds.cpSegTableClean_prefix_partition`, `CapnProtoCodeCert.Proofs.WireLayoutBounds.cpFarLandingClean_sound`, `CapnProtoCodeCert.Proofs.WireLayoutBounds.cpWordOffset_alignPad_fixed`, `CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseSysClean_sound`, `CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseSysClean_words_mono`, `CapnProtoCodeCert.Proofs.WireLayoutBounds.cpCheckTraverseClean_sound`.
- **Pillar 2 (`SchemaLoaderBounds`):** `CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpGroupScopeClean_sound`, `CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpGroupSizePropClean_sound`, `CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpSchemaGroupScope_sound`, `CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpGroupLeafField_in_root_bytes`, `CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpSchemaSlotClean_sound`, `CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpSchemaSlotClean_no_u32_wrap`.
- **Pillar 3 (`HttpFramingBounds`):** `CapnProtoCodeCert.Proofs.HttpFramingBounds.cpParseChunkHexClean_sound`, `CapnProtoCodeCert.Proofs.HttpFramingBounds.cpContentLengthClean_sound`, `CapnProtoCodeCert.Proofs.HttpFramingBounds.cpContentLengthClean_rejects_minus`, `CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHeaderLineClean_sound`, `CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHttpContentHeader_sound`, `CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHeaderLineClean_noCrLf`.
- **Pillar 4 (`WebSocketZlibBounds`):** `CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpWsFrameClean_sound`, `CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpWsInterleavedPing_no_overalloc`, `CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibSetInputClean_sound`, `CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibClampClean_sound`, `CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibProducedClean_sound`, `CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibChunkClamp_sound`, `CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibChunk_progress_and_conservation`.
- **Pillar 5 (`Compositional`, `VectorSchema` & `BugInjection`):** `CapnProtoCodeCert.Proofs.Compositional.capnproto_all_ten_tier1_specs_hold`, `CapnProtoCodeCert.Proofs.Compositional.antiGoodhart_dual_tcb_dominance`, `CapnProtoCodeCert.Proofs.Compositional.antiGoodhart_gaming_refuted`, `CapnProtoCodeCert.Proofs.Compositional.cpBatchSegTableZip_sound`, `CapnProtoCodeCert.Proofs.Compositional.cpWireFrame_and_align_hygiene`, `CapnProtoCodeCert.Proofs.Compositional.cpWitnessIds_pairwise_distinct`, `CapnProtoCodeCert.Proofs.Compositional.cpCampaignSlots_all_pass`, `CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_length`, `CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_accept_count`, `CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_reject_count`, `CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_self_parity_200`, and `CapnProtoCodeCert.BugInjection.all_ten_reversions_disproved`.

### 3.2 Exact Per-Module Public Theorem & Axiom Split (`lean/VerifyAxioms.lean`)

| Module | Public Theorems | Zero-Axiom `[]` | `[propext]` Only | `Classical.choice` / `Quot.sound` / `sorryAx` |
| :--- | :---: | :---: | :---: | :---: |
| `CapnProtoCodeCert.Proofs.WireLayoutBounds` | 15 | 10 | 5 | 0 |
| `CapnProtoCodeCert.Proofs.SchemaLoaderBounds` | 6 | 6 | 0 | 0 |
| `CapnProtoCodeCert.Proofs.HttpFramingBounds` | 11 | 10 | 1 | 0 |
| `CapnProtoCodeCert.Proofs.WebSocketZlibBounds` | 7 | 2 | 5 | 0 |
| `CapnProtoCodeCert.Proofs.Compositional` | 8 | 5 | 3 | 0 |
| `CapnProtoCodeCert.Spec.VectorSchema` | 6 | 4 | 2 | 0 |
| `CapnProtoCodeCert.BugInjection.Historical.H1` | 5 | 5 | 0 | 0 |
| `CapnProtoCodeCert.BugInjection.Historical.H2` | 8 | 8 | 0 | 0 |
| `CapnProtoCodeCert.BugInjection.Historical.H3` | 8 | 8 | 0 | 0 |
| `CapnProtoCodeCert.BugInjection.Historical.H4` | 8 | 8 | 0 | 0 |
| `CapnProtoCodeCert.BugInjection.Historical.H5` | 5 | 5 | 0 | 0 |
| `CapnProtoCodeCert.BugInjection.Historical.H6` | 8 | 8 | 0 | 0 |
| `CapnProtoCodeCert.BugInjection.Historical.H7` | 8 | 8 | 0 | 0 |
| `CapnProtoCodeCert.BugInjection.Historical.H8` | 7 | 7 | 0 | 0 |
| `CapnProtoCodeCert.BugInjection.Mutants.M1` | 5 | 5 | 0 | 0 |
| `CapnProtoCodeCert.BugInjection.Mutants.M2` | 4 | 4 | 0 | 0 |
| `CapnProtoCodeCert.BugInjection` (`All`) | 1 | 1 | 0 | 0 |
| **Total Project-Owned (`VerifyAxioms.lean`)** | **120** | **104** | **16** | **0** |
| **Vendored Canon (`ConstellationCoreSingle.lean` v1.8.0)** | **368** | — | — | **0** |
| **Combined Public Theorems** | **488** | — | — | **0** |

### 3.3 `ConstellationCore v1.8.0` Canon Consumption (`PIN_VERIFIED`)

`lean/Vendor/ConstellationCoreSingle.lean` (`v1.8.0`, SHA-256 `6c03d106dc17f9a59e4173aea73acaeedc53fd0a3c4b6d0042de9156b7b7d0b9`, `285,720 B`, `6,392` raw lines / `5,169` code LOC) is consumed verbatim across `33` canon references verified by `rc trust-audit reuse-audit --require-core-pin --strict` (`PIN_VERIFIED`, `0` duplicate candidates): `CryptoPrim` (`10`), `BugCert` (`5`), `ByteSec` (`5`), `CertComb` (`5`), `MemLayout` (`3`), `Protocol` (`3`), `PairwiseWitness` (`1`), and `WireJson` (`1`).

---

## 4. Live 45-TU C++17 ASan+UBSan Parity & Upstream Fidelity Findings

`cpp_harness/golden_vectors_parity.cpp` links **45** real `capnproto/capnproto@v1.6.1` C++17 translation units across `kj`, `kj-async`, `kj-http`, `kj-gzip`, and `capnp` under WSL2 Ubuntu `clang++ 18.1.3` (`-std=c++17 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -DKJ_USE_FIBERS=1 -DKJ_HAS_ZLIB -lz -lpthread`, `-Wall -Wextra -Werror` on the harness, `0` `extern "C"`). Across all **200** deterministic Lean-emitted golden vectors (`artifacts/golden_vectors.json`, `20` per invariant, `100` accept + `100` reject), live execution against unmodified `v1.6.1` achieves **200/200** exact parity (`agreement_rate = 1.0`, `pearson_r = 1.0`, `max_abs_drift = 0.0`, `PASS_EXACT_PARITY`, `0` ASan/UBSan findings).

**Live Upstream Fidelity Findings Confirmed During Parity Bring-Up:**
1. **`M2` Root Pointer Bootstrap Accounting:** Reading a root struct via `MessageReader::getRootInternal()` (`message.c++:100`) and `PointerReader::getRoot()` (`layout.c++:2707`) charges `2` words to `ReadLimiter` before traversing the body, and an all-zero `makeStructPtr(0, 0, 0)` word decodes as a Cap'n Proto NULL pointer that bypasses `nestingLimit > 0`. The harness therefore constructs non-null struct pointers and sets `opts.traversalLimitInWords = readLimit + 2` (disclosed explicitly in `docs/TRUSTED_BASE.md`).
2. **`H3` Recursive Size Growth vs. Rejection:** `SchemaLoader::Impl::applyStructSizeRequirement` (`schema-loader.c++:2322-2326`) grows enclosing structs/groups recursively up the scope chain rather than rejecting small enclosing roots; `H3` live CVE-reintro verifies both cross-struct hijack rejection (Clause 1) and nested 3-level `root(1)->mid(1)->leaf(8)` size propagation (`rootFinalData == 8` on clean, `1` on reverted, Clause 2).
3. **`H6` Empty `Content-Length` Semantics:** `kj::HttpHeaders::get(CONTENT_LENGTH)` returns `nullptr` for an empty header value (`Content-Length: \r\n`); checking `reqHdrs.get(CONTENT_LENGTH) != nullptr` aligns live `HttpServer` handling bit-for-bit with `cpContentLengthClean`.

---

## 5. Isolated `TemporaryDirectory()` CVE-Reintroduction (`10/10 PASS_BUG_CAUGHT`)

Every surgical reverse patch in `patches/{H1..H8,M1,M2}.diff` passes `git apply --check` on unmodified `third_party/capnproto` and runs strictly inside a disposable `TemporaryDirectory()` copy (`scripts/run_cve_reintro.py`, `clean_baseline_passed = true`, `live_repo_unchanged = true`, `exit_code = 1` on all 10 cases):

| Slot | Disproof Theorem (`BugInjection/`) | Patch SHA-256 (prefix) | Runtime Verdict | Clauses Caught |
| :---: | :--- | :---: | :---: | :--- |
| **H1** | `CapnProtoCodeCert.BugInjection.Historical.H1.buggy_not_safe` | `6887b8a9d33c` | `PASS_BUG_CAUGHT` | `1/1` (`ListBuilder::asReader()` double-shift) |
| **H2** | `CapnProtoCodeCert.BugInjection.Historical.H2.buggy_not_safe` | `ac24bee38b38` | `PASS_BUG_CAUGHT` | `2/2` (`totalWords` wrap + `0xFFFFFFFF` ASan) |
| **H3** | `CapnProtoCodeCert.BugInjection.Historical.H3.buggy_not_safe` | `dbeeb7cdc694` | `PASS_BUG_CAUGHT` | `2/2` (group scope hijack + recursive size prop) |
| **H4** | `CapnProtoCodeCert.BugInjection.Historical.H4.buggy_not_safe` | `5990de2f2c91` | `PASS_BUG_CAUGHT` | `2/2` (32-bit `slot.getOffset()` wrap + `nonDiscriminantPos` OOB) |
| **H5** | `CapnProtoCodeCert.BugInjection.Historical.H5.buggy_not_safe` | `36a358bd3a8a` | `PASS_BUG_CAUGHT` | `1/1` (`2^64` hex chunk-size wrap) |
| **H6** | `CapnProtoCodeCert.BugInjection.Historical.H6.buggy_not_safe` | `d05c9890c617` | `PASS_BUG_CAUGHT` | `2/2` (negative `Content-Length` + space-before-colon) |
| **H7** | `CapnProtoCodeCert.BugInjection.Historical.H7.buggy_not_safe` | `484ee9e60928` | `PASS_BUG_CAUGHT` | `3/3` (interleaved ping leak + >125B + RSV1) |
| **H8** | `CapnProtoCodeCert.BugInjection.Historical.H8.buggy_not_safe` | `77cba482c6b5` | `PASS_BUG_CAUGHT` | `2/2` (`setInput` + `readImpl` `uInt` truncation) |
| **M1** | `CapnProtoCodeCert.BugInjection.Mutants.M1.buggy_not_safe` | `1aa311a36801` | `PASS_BUG_CAUGHT` | `1/1` (double-far 2-word pad ASan OOB) |
| **M2** | `CapnProtoCodeCert.BugInjection.Mutants.M2.buggy_not_safe` | `0b379411568e` | `PASS_BUG_CAUGHT` | `1/1` (`nestingLimit > 0` recursion bypass) |

*Note on `H7` scope:* `CVE-2023-48230` (`e7f22da9`, per-message vs. connection-level compression buffer underrun) is formally proved and disproved in Lean (`cpWsFrameClean_sound` and `h7_clause2_underrun_not_safe`), while `patches/H7.diff` exercises the `1.6.0`/`1.6.1` `d4a7e272` + `15b29e96` guards (interleaved control-frame 4-byte heap leak, `>125B` control limit, and `RSV1` on control frames) at runtime.

---

## 6. Anti-Goodhart Dual TCB, Public HF Export & Disjoint Harbor `1.3` Seeds

- **Anti-Goodhart Dual TCB:** `105` Tier-1 LOC / `5,104` project-owned LOC = **2.0572%** (`<= 5.00%`, transitive Tier-1 closure = `105` LOC / `2.0572%`, `5,169` code LOC vendored canon strictly excluded from denominator; `10,273` full-repo LOC = `1.0221%`; exact `0`-LOC delta vs `rc trust-audit boundary`). See [`docs/TRUSTED_BASE.md`](TRUSTED_BASE.md).
- **Public HF Export (`artifacts/hf_bug_injection_export.json`):** `10` schema-homogeneous `v1.4` rows (`language: "cpp"`, `domain: "cpp_zero_copy_rpc_wire_verifier"`, `auto_embargo_latched: false`).
- **HF-Disjoint Harbor `1.3` Holdout Seeds (`artifacts/codecert_bench_seeds.json`):** `4` seeds targeting disjoint live `v1.6.1` files and symbols (`seed-r1` `capnp::_::PackedInputStream::tryRead` in `serialize-packed.c++`, `seed-r2` `capnp::toException` in `rpc.c++`, `seed-r3` `PathProber::pumpToShorterPath` in `compat/byte-stream.c++`, `seed-r4` `kj::AsyncTee::Buffer::consume` in `kj/async-io.c++`), with `0` file or advisory overlap against `hf_bug_injection_export.json`.

---

## 7. References

1. Cap'n Proto Contributors, "Cap'n Proto: Insanely Fast Data Interchange Format and RPC System (tag `v1.6.1`, commit `354f098fb7c927abedfcf5cc1b913bbe3abc28db`)," GitHub, 2026. https://github.com/capnproto/capnproto/tree/v1.6.1
2. Leonardo de Moura and Sebastian Ullrich, "The Lean 4 Theorem Prover and Programming Language," in *Automated Deduction – CADE 28*, Lecture Notes in Artificial Intelligence, vol. 12699, pp. 625–635, Springer, 2021. https://doi.org/10.1007/978-3-030-79876-5_37
3. Konstantin Serebryany, Derek Bruening, Alexander Potapenko, and Dmitry Vyukov, "AddressSanitizer: A Fast Address Sanity Checker," in *Proceedings of the 2012 USENIX Annual Technical Conference (USENIX ATC 12)*, pp. 309–318, USENIX Association, 2012.
4. Roy T. Fielding, Mark Nottingham, and Julian Reschke, "HTTP/1.1," IETF RFC 9112, June 2022. https://doi.org/10.17487/RFC9112
5. Ian Fette and Alexey Melnikov, "The WebSocket Protocol," IETF RFC 6455, December 2011. https://doi.org/10.17487/RFC6455
6. Takeshi Yoshino, "Compression Extensions for WebSocket," IETF RFC 7692, December 2015. https://doi.org/10.17487/RFC7692
7. Jordan D. Endres, "ConstellationCore v1.8.0: Pure-Init Lean 4.37.0 Shared Proof Canon," Zenodo, 2026. https://doi.org/10.5281/zenodo.25642332 (Concept DOI: https://doi.org/10.5281/zenodo.25448872)
