# Trusted Computing Base & Modeling Boundary Audit (`CapnProtoCodeCert v1.0.0`)

This document freezes the exact Anti-Goodhart Dual-TCB accounting, scanner hardening, live 45-TU C++17 ASan+UBSan harness mechanics, and explicit modeling boundaries for `capnproto-codecert` targeting `capnproto/capnproto@v1.6.1` (`354f098fb7c927abedfcf5cc1b913bbe3abc28db`, MIT).

---

## 1. Anti-Goodhart Dual-TCB Summary (55 Scanned Files, `0`-LOC Delta vs. `rc`)

`scripts/trust_audit.py` enforces the `<= 5.0%` Tier-1 specification budget strictly over the **4-strata project-owned denominator** (`anti_goodhart_vendor_excluded = true`), preventing verbatim vendored `ConstellationCoreSingle.lean` (`5,169` code LOC) from diluting the human-audit ratio.

| Stratum | Scope | Files | Code LOC | Share of Project-Owned (`5,104`) | Share of Full Repo (`10,273`) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Stratum 1: Tier-1 Security Spec** | `lean/CapnProtoCodeCert/Spec/SecuritySpec.lean` | 1 | **105** | **2.0572%** (`<= 5.00%`) | 1.0221% |
| **Stratum 2: Tier-2 Models** | `lean/CapnProtoCodeCert/Spec/{WireLayoutBounds,SchemaLoaderBounds,HttpFramingBounds,WebSocketZlibBounds,VectorSchema}.lean` | 5 | **695** | 13.6168% | 6.7653% |
| **Stratum 3: Disjoint Lean Proofs** | `lean/CapnProtoCodeCert/{Proofs/*,BugInjection/*}`, root, `Challenge`, `VerifyAxioms`, `EmitGoldenVectors` | 40 | **1,870** | 36.6379% | 18.2031% |
| **Stratum 4: Safe Host (C++17 + Python)** | `cpp_harness/golden_vectors_parity.cpp` (`1,059` LOC, `0` `extern "C"`) + `scripts/*.py` + `tests/*.py` (`1,375` LOC) | 8 | **2,434** | 47.6881% | 23.6932% |
| **Project-Owned Subtotal (4-Strata)** | **Anti-Goodhart Denominator (`1 + 2 + 3 + 4`)** | **54** | **5,104** | **100.0000%** | 49.6836% |
| **Stratum 5: Vendored Canon (Excluded)** | `lean/Vendor/ConstellationCoreSingle.lean` (`v1.8.0`, SHA-256 `6c03d106dc17f9a5...`) | 1 | **5,169** | *Excluded* | 50.3164% |
| **Full-Repo Total (5-Strata)** | **All audited `.lean`, `.cpp`, `.py` files (`third_party/` & `neg/` excluded)** | **55** | **10,273** | — | **100.0000%** |

- **Transitive Tier-1 Import Closure:** `Spec/SecuritySpec.lean` imports strictly `Vendor.ConstellationCoreSingle` (`0` Tier-2 `Spec/*` imports; multi-hop BFS closure in `scripts/trust_audit.py`), so the transitive Tier-1 import closure equals `105` LOC (**2.0572%** `<= 5.00%`).
- **Exact Reconciliation with `rc trust-audit boundary`:** `rc trust-audit boundary . --exclude-dir third_party --exclude-dir neg` reports `files_scanned = 55`, `total_loc = 10,273`, `machine_verified_loc = 7,839` (`105 + 695 + 1,870 + 5,169`), `safe_host_loc = 2,434`, `boundary_loc = 0`, `beta_audit = 0.0000%`, `sorry_count = 0` — an exact **`0`-LOC delta** across every stratum.

---

## 2. Per-Module Tier-2 & Host LOC Breakdown (`artifacts/trust_boundary_report.json`)

| File | Language | Stratum | Code LOC |
| :--- | :---: | :--- | :---: |
| `lean/CapnProtoCodeCert/Spec/SecuritySpec.lean` | Lean 4 | `tier1_security_spec` | 105 |
| `lean/CapnProtoCodeCert/Spec/WireLayoutBounds.lean` | Lean 4 | `tier2_model` | 107 |
| `lean/CapnProtoCodeCert/Spec/SchemaLoaderBounds.lean` | Lean 4 | `tier2_model` | 46 |
| `lean/CapnProtoCodeCert/Spec/HttpFramingBounds.lean` | Lean 4 | `tier2_model` | 70 |
| `lean/CapnProtoCodeCert/Spec/WebSocketZlibBounds.lean` | Lean 4 | `tier2_model` | 75 |
| `lean/CapnProtoCodeCert/Spec/VectorSchema.lean` | Lean 4 | `tier2_model` | 397 |
| `cpp_harness/golden_vectors_parity.cpp` | C++17 | `safe_host_cpp17` | 1,059 |
| `scripts/audit_live_capnproto.py` | Python | `safe_host_python` | 86 |
| `scripts/build_comparator.py` | Python | `safe_host_python` | 76 |
| `scripts/run_cpp_witness.py` | Python | `safe_host_python` | 186 |
| `scripts/run_cve_reintro.py` | Python | `safe_host_python` | 147 |
| `scripts/trust_audit.py` | Python | `safe_host_python` | 419 |
| `scripts/verify_all.py` | Python | `safe_host_python` | 149 |
| `tests/test_capnproto_codecert.py` | Python | `safe_host_python` | 312 |

---

## 3. Hardened Scanner & 14/14 Hard-Negative Self-Tests

`scripts/trust_audit.py` audits **every** `.lean`, `.cpp`/`.h`, and `.py` file with zero file exemptions using:
1. A nested-comment, string-literal, and single-line char-literal-aware Lean lexer (preserving primed identifiers such as `s'`).
2. A string/char/C++11-raw-string/C++14-hex-digit-separator-aware C++17 comment stripper running multi-line `extern\s+"` scans (`ffi_extern_c_count == 0`).
3. A Python `ast.parse` + `tokenize` scanner stripping only true AST module/class/function docstrings and rejecting `eval()`/`exec()`/`__import__()`.

All `14/14` hard-negative `--self-test` checks pass, including `anti_goodhart_vendor_excluded`, `reject_zero_tier1_loc`, `reject_silent_pass_mirage_rc0`, `reject_compile_error_spoofing_witness`, `accept_real_witness_failure`, `reject_cpp_comment_string_literal_mask`, `reject_cpp_char_quote_mask`, `reject_cpp_raw_string_mask`, `reject_lean_sorry_after_dash_string_literal`, `reject_lean_char_quote_and_primed_ident`, `reject_python_eval_after_string_literal`, `reject_lean_axiom_in_tier1_security_spec`, `reject_cpp_multiline_extern_c`, and `reject_cpp_hex_digit_separator_mask`.

---

## 4. Separation of Live Parity vs. Unmodified `TempDir` CVE-Reintro

Following the C++ harness transparency rule, we explicitly separate live parity calibration from unmodified `TemporaryDirectory()` CVE-reintro execution:

- **Direct 45-TU Compilation Surface (Zero Macro Hacks, Zero `extern "C"`):** Both parity (`--mode parity`) and CVE-reintro (`--mode cve-witness`) compile and link `45` real `capnproto/capnproto@v1.6.1` C++17 translation units (`kj`, `kj-async`, `kj-http`, `kj-gzip`, `capnp`) with `clang++ 18.1.3 -std=c++17 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -DKJ_USE_FIBERS=1 -DKJ_HAS_ZLIB -lz -lpthread` (`-Wall -Wextra -Werror` on `cpp_harness/golden_vectors_parity.cpp`). Zero `#define private public`, zero `#undef SIZE_MAX`, and zero `extern "C"` blocks appear anywhere in the repository. Unmodified `.o` objects are keyed by `(TU source + all component-tree *.h headers)` SHA-256 so any patched TU or header in a `TemporaryDirectory()` forces fresh recompilation.
- **Direct Upstream Invocations Across All 200 Parity Vectors (`H1`, `H6`, `H8`, `M1`, `M2` Disclosures):**
  - In `evalH1Live`, `if (idx >= listReader.size()) return false;` guards `listReader[idx]` on `H1_REJ_02` and `H1_REJ_07` after live `SegmentArrayMessageReader` + `getAs<List<Data>>()` succeeds so out-of-range caller indices do not trip Cap'n Proto's caller-contract `KJ_IREQUIRE` abort (`capnp/list.h`).
  - In `evalH6ContentLengthLive`, `ContentLengthProbeService` checks `reqHdrs.get(kj::HttpHeaderId::CONTENT_LENGTH) != nullptr` because live `kj::HttpServer` maps an empty `Content-Length: \r\n` header (`H6_REJ_04`) to `HttpNullEntityReader` with `get(CONTENT_LENGTH) == nullptr`.
  - In `evalH8Live`, all `15` `setInput` parity rows (`H8_ACC_01..05`, `H8_REJ_01..10`) invoke live `kj::_::GzipOutputContext::setInput`, and all `5` `readImpl` parity rows (`H8_ACC_06..10`, `maxBytes ∈ {1, 4, 10, 32, 64}`) allocate an exact `std::vector<kj::byte>(maxBytes)` and assert `produced == clamped - expectedAvailOut` directly from live `kj::GzipInputStream::tryRead` (zero inline short-circuits and zero buffer oversizing in parity mode).
  - In `evalM1Live`, all `20/20` vectors construct wire-encodable Cap'n Proto far/double-far messages (`isDoubleFar ∈ {0, 1}`, including unknown landing/target `segId = 9` on `M1_REJ_04`/`M1_REJ_10`) and invoke live `WireHelpers::followFars` with zero synthetic harness checks.
  - In `evalM2Live`, because `MessageReader::getRootInternal()` (`message.c++:100`) and `PointerReader::getRoot()` (`layout.c++:2707`) jointly charge `2` words to `ReadLimiter` before dereferencing the first body struct, parity mode sets `opts.traversalLimitInWords = readLimit + 2` so body traversal tests exact `wordsRead + cpReadCost(objWords) <= readLimit` and `depth + 1 <= maxDepth` boundaries with 1-word and 1-level resolution.
- **Subprocess Crash-Catching Witnesses in `TempDir` CVE-Reintro:** For `H1`, `H2`, `H4` Clause 2 (`discriminantCount = 2`, `fields[0]` disc `0`, `fields[1]` `NO_DISCRIMINANT`, verifying `"discriminantCount did not match fields"` vs. reverted OOB `membersByDiscriminant[2] = 1` + `KJ_ASSERT` / ASan), and `M1`, `probeAcceptOrCrash` runs each mutated witness probe in a forked child process (`fork()`/`waitpid()`), confirming zero sanitizer faults on clean `v1.6.1` while deterministically reporting both silent acceptance and live ASan/UBSan catches with the canonical `WITNESS_*` token and exit code `1`.

---

## 5. Modeling Boundaries & Explicit Assumptions

1. **LP64 Little-Endian Target ABI:** Live parity and CVE-reintro execute on x86_64 LP64 Linux (`WSL2 Ubuntu`, `sizeof(size_t) == 8`, `sizeof(uint) == 4`, `sizeof(uInt) == 4`, little-endian word layout). 32-bit ILP32 targets and big-endian wire decoding paths are outside this v1.0.0 scope.
2. **`H8` >4 GiB Virtual Span Verification (CVE-Reintro Only):** In `runWitness("H8")`, Clause 1 invokes live `kj::_::GzipOutputContext::setInput(dummy, 4294967312ULL)` (which checks `size <= MAX_ZLIB_CHUNK` before reading `in`), and Clause 2 (`probeH8ReadClamp`) decompresses a fixed 10-byte gzip literal (`"0123456789"`) via `kj::GzipInputStream::tryRead(outBuf.data(), 1, 4294967312ULL)` into a 64-byte heap buffer (clean `v1.6.1` clamps `zlibMaxBytes = UINT_MAX` and returns `10`; reverted `patches/H8.diff` truncates `avail_out = 16` and returns `4294967306`). Parity mode (`evalH8Live`) strictly uses exact-sized `std::vector<kj::byte>(maxBytes)` buffers (`<= 64` B).
3. **`H6` `Content-Length` Numeric Overflow Scope:** `cpContentLengthClean` formalizes `CVE-2026-32239`'s non-empty leading-digit ASCII decimal check (`'0'..'9'`, rejecting `"-1"`, `"+5"`, trailing non-digits, and empty values); `strtoull` `ULLONG_MAX` (`ERANGE` > `2^64 - 1`) handling is outside `cpContentLengthClean`'s syntactic predicate.
4. **Network & RPC Scope:** `CapnProtoCodeCert v1.0.0` verifies the synchronous/asynchronous wire layout, `SchemaLoader`, HTTP/1.1 framing, WebSocket framing/compression, and zlib clamping layers (`layout.c++`, `serialize.c++`, `schema-loader.c++`, `kj/compat/http.c++`, `kj/compat/gzip.c++`). Full two-party/three-party capability RPC membrane routing (`capnp/rpc.c++`), packed wire streams (`serialize-packed.c++`), and `capnpc` compiler frontends are outside v1.0.0 scope (four disjoint targets are reserved as Harbor `1.3` holdout seeds in `artifacts/codecert_bench_seeds.json`).
5. **Host Toolchain TCB:** Lean models prove exact arithmetic, slice containment, hex/decimal parsing, frame validation, and transition-system invariants over `Nat`/`Bool`/`List`; `clang++ 18.1.3`, system `zlib`, glibc, and ASan/UBSan runtimes remain part of the host execution TCB.
6. **Defensive-Only Scope:** All `H1`–`H8` witnesses strictly cover already-patched vulnerabilities in `v1.6.1`, and `scripts/audit_live_capnproto.py` confirms `0` unpatched defects (`CLEAR_PUBLIC_PATCHED_UPSTREAM`).
