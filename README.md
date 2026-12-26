<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg" />
    <img alt="CapnProtoCodeCert v1.0.0: Pure-Init Lean 4.37.0 and C++17 ASan+UBSan Verification Suite for capnproto/capnproto v1.6.1" src="assets/hero-light.svg" width="900" />
  </picture>
</p>

# CapnProtoCodeCert (`v1.0.0`)

**Pure-`Init` Lean `4.37.0` & Live 45-TU C++17 ASan+UBSan Real-Code Formal Verification Suite for [`capnproto/capnproto@v1.6.1`](https://github.com/capnproto/capnproto/tree/v1.6.1)**

> **Attribution & Non-Affiliation:** Authored by **Jordan D. Endres** (Independent Researcher, Madison, WI; ORCID [`0009-0007-1081-324X`](https://orcid.org/0009-0007-1081-324X); [jordanendres.com](https://jordanendres.com)) with AI assistance from Antigravity (`Gemini 4 Neon (XHigh)`). Independent personal research; not affiliated with, endorsed by, or sponsored by Cloudflare, Sandstorm Development Group, the Cap'n Proto maintainers, Google LLC, or Google DeepMind.

<!-- fleet:constellation:start -->
Part of the **@inSeas0n Formal Verification Constellation** — building on [`ConstellationCore v1.8.0`](https://doi.org/10.5281/zenodo.25642332) (Concept DOI [`10.5281/zenodo.25448872`](https://doi.org/10.5281/zenodo.25448872)) alongside [`FlatBuffersCodeCert`](https://doi.org/10.5281/zenodo.25642343), [`LlamaCppCodeCert`](https://doi.org/10.5281/zenodo.25552920), and [`QuicheCodeCert`](https://doi.org/10.5281/zenodo.25638771).
<!-- fleet:constellation:end -->

---

## Verified Headline Metrics (`0 B` GPU)

| Dimension | Verified Result | Source Artifact |
| :--- | :--- | :--- |
| **Upstream Target (Read-Only Pin)** | `capnproto/capnproto` tag `v1.6.1` (`354f098fb7c927abedfcf5cc1b913bbe3abc28db`, `MIT`, 36 LF-canonical SHA-256 files) | [`artifacts/upstream_pin.json`](artifacts/upstream_pin.json) |
| **Pure-`Init` Lean `4.37.0` Kernel** | **47** positive modules (46 owned + 1 vendored `ConstellationCoreSingle.lean` v1.8.0), **111/111** Lake jobs, **0** Mathlib, **0** `sorry`, **0** `native_decide` | [`lean/lakefile.toml`](lean/lakefile.toml) |
| **Audited Public Theorems** | **120** project-owned public theorems (**104** zero-axiom `[]`, **16** `[propext]`, **0** `Classical.choice`, **0** `Quot.sound`) + **368** vendored canon = **488** total | [`lean/VerifyAxioms.lean`](lean/VerifyAxioms.lean) |
| **Palomar Challenge & Comparator** | **25** headline `example`s + **56** `#guard_msgs` axiom pins (`41 []`, `15 [propext]`), `comparator.json` == `comparator/capnproto.json` | [`lean/Challenge.lean`](lean/Challenge.lean), [`comparator.json`](comparator.json) |
| **Live 45-TU C++17 ASan+UBSan Parity** | **200/200** deterministic Lean-emitted vectors (**100** accept / **100** reject, `agreement_rate = 1.0`, `pearson_r = 1.0`, `max_abs_drift = 0.0`, `PASS_EXACT_PARITY`, **0** `extern "C"`) | [`artifacts/parity_report.json`](artifacts/parity_report.json) |
| **`BugInjection/` & CVE-Reintro** | **10/10** machine-checked disproofs (`0 sorry`) & **10/10** isolated `TemporaryDirectory()` catches (`PASS_BUG_CAUGHT`, `live_repo_unchanged = true`) | [`artifacts/cve_reintro_report.json`](artifacts/cve_reintro_report.json) |
| **Negative Controls** | **10/10** lowercase `lean/neg/neg_01..10_*.lean` fail kernel checking (`rc = 1`) | [`lean/neg/`](lean/neg/) |
| **Anti-Goodhart Dual TCB** | **2.0572%** Tier-1 (`105 / 5,104` project-owned LOC, vendor excluded; **1.0221%** across `10,273` full-repo LOC; **0-LOC delta** vs `rc trust-audit boundary`, `boundary_loc = 0`) | [`artifacts/trust_boundary_report.json`](artifacts/trust_boundary_report.json) |
| **Live Upstream Security Status** | `CLEAR_PUBLIC_PATCHED_UPSTREAM` (`0` unpatched defects, `auto_embargo_latched = false`, defensive-only) | [`artifacts/live_audit_report.json`](artifacts/live_audit_report.json) |

---

## Formalized Security & Boundary Invariants (`H1`–`H8`, `M1`–`M2`)

| Case | Upstream Anchor | Target Source(s) (`c++/src/`) | Security Property | Canonical Witness Token |
| :---: | :--- | :--- | :--- | :--- |
| **H1** | `CVE-2022-46149`, `7b67df79` | `capnp/layout.c++`, `layout.h` | Inline-composite pointer-list bounds & `ListBuilder::asReader()` offset parity | `WITNESS_H1_LIST_BUILDER_OFFSET_OOB` |
| **H2** | `GHSA-q823-6r32-vvqx`, `3c09a051`, `28731820` | `capnp/serialize.c++` | 64-bit `totalWords` segment sum & non-wrapping `segmentCount != 0` guard | `WITNESS_H2_SEGMENT_TABLE_OVERFLOW` |
| **H3** | `GHSA-4595-5542-72c5`, `3fb511f2` | `capnp/schema-loader.c++` | `SchemaLoader` group scope identity & recursive nested-group size propagation | `WITNESS_H3_SCHEMA_GROUP_SCOPE_BYPASS` |
| **H4** | `GHSA-q823-6r32-vvqx`, `7eb41479`, `691582b5` | `capnp/schema-loader.c++` | 64-bit widened `slot.getOffset()`/`discriminantOffset` & strict `nonDiscriminantPos < fields.size()` | `WITNESS_H4_SCHEMA_OFFSET_OR_DISCRIMINANT_OOB` |
| **H5** | `CVE-2026-32240`, `2744b3c0` | `kj/compat/http.c++` | Overflow-checked 64-bit KJ-HTTP hexadecimal chunk-size accumulator | `WITNESS_H5_HTTP_CHUNK_OVERFLOW` |
| **H6** | `CVE-2026-32239`, `2744b3c0`, `69a58715` | `kj/compat/http.c++` | Leading-digit `Content-Length` rejection of `"-1"` & RFC 9112 no-space-before-colon | `WITNESS_H6_HTTP_NEGATIVE_CL_OR_HEADER_SMUGGLE` |
| **H7** | `CVE-2023-48230`, `d4a7e272`, `15b29e96` | `kj/compat/http.c++` | WebSocket RFC 6455/7692 control-frame `<= 125B`, `RSV1=0`, & zero 4-byte heap leak | `WITNESS_H7_WS_CONTROL_LEAK_OR_LIMIT_BYPASS` |
| **H8** | `GHSA-6gc6-qj5v-2x7h`, `96f52630` | `kj/compat/gzip.c++` | Zlib `uInt` `<= UINT_MAX` input guard & clamped `readImpl` byte accounting | `WITNESS_H8_ZLIB_UINT_TRUNCATION` |
| **M1** | `CAPNPROTO-MUT-M1` (Structural Mutant) | `capnp/layout.c++` | `WireHelpers::followFars` 2-word double-far landing-pad containment & alignment | `WITNESS_M1_DOUBLE_FAR_PAD_OOB` |
| **M2** | `CAPNPROTO-MUT-M2` (Structural Mutant) | `capnp/layout.c++`, `arena.h` | `nestingLimit = 64` recursion ceiling & monotonic `ReadLimiter` read-amplification budget | `WITNESS_M2_NESTING_LIMIT_BYPASS` |

---

## Reproducing All Verification Gates

Run from the repository root (`capnproto-codecert/`):

```bash
# 1. Pure-Init Lean 4.37.0 build, Challenge/VerifyAxioms, & 200-vector LF emission parity
(cd lean && lake build)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true Challenge.lean)
(cd lean && lake env lean -D warningAsError=true -D warn.sorry=true VerifyAxioms.lean)
(cd lean && ./.lake/build/bin/emit_golden_vectors --stdout | diff -u ../artifacts/golden_vectors.json -)

# 2. Shallow-clone pinned read-only upstream capnproto/capnproto@v1.6.1
git clone --depth 1 --branch v1.6.1 https://github.com/capnproto/capnproto.git third_party/capnproto

# 3. Run deterministic verifier, 10/10 isolated TempDir CVE-reintro, Dual-TCB, & pytest
python3 scripts/verify_all.py --strict
python3 scripts/run_cve_reintro.py --pretty
python3 scripts/trust_audit.py boundary --repo . --self-test --pretty
pytest tests/ -v
```

See [`docs/REPORT.md`](docs/REPORT.md) for the complete technical report, [`docs/TRUSTED_BASE.md`](docs/TRUSTED_BASE.md) for the Anti-Goodhart Dual-TCB and modeling boundary audit, and [`SECURITY.md`](SECURITY.md) for the defensive-only disclosure policy.

## Licensing

Code is licensed under **MIT** ([`LICENSE`](LICENSE)), data and verification receipts under **CC0-1.0** ([`LICENSE-DATA-CC0`](LICENSE-DATA-CC0)), and documentation under **CC-BY-4.0** ([`LICENSE-DOCS-CC-BY-4.0`](LICENSE-DOCS-CC-BY-4.0)). Upstream `capnproto/capnproto` (`third_party/capnproto/`, gitignored) is licensed **MIT**.
