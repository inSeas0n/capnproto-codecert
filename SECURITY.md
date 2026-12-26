# Security Policy

## Scope and Defensive-Only Stance

`CapnProtoCodeCert` is a defensive-only formal verification and regression-testing suite
targeting **`capnproto/capnproto` release tag `v1.6.1`** (commit `354f098fb7c927abedfcf5cc1b913bbe3abc28db`,
MIT License).

- All eight historical vulnerability families (`H1`–`H8`) formalized in this repository correspond
  to **publicly disclosed and already-patched** upstream issues in `capnproto/capnproto <= v1.6.1`
  (`CVE-2022-46149`, `CVE-2023-48230`, `CVE-2026-32239`, `CVE-2026-32240`, `GHSA-q823-6r32-vvqx`,
  `GHSA-4595-5542-72c5`, `GHSA-6gc6-qj5v-2x7h`, and `2026-03-12-0-segment-count-overflow`).
- All 200/200 live WSL2 C++17 ASan+UBSan golden vectors pass on unmodified `capnproto@v1.6.1`
  (`PASS_EXACT_PARITY`, `unpatched_defects_found: 0`, `auto_embargo_latched: false`,
  `CLEAR_PUBLIC_PATCHED_UPSTREAM`).
- No weaponized exploits or remote attack payloads are included; `patches/` contains strictly
  minimal reverse diffs executed in disposable `TemporaryDirectory()` copies for non-vacuity
  regression verification.

## Reporting a Vulnerability

If you discover a new security issue in upstream Cap'n Proto or KJ, report it privately to the
upstream maintainers via the official Cap'n Proto security disclosure channels:

- GitHub Security Advisories: <https://github.com/capnproto/capnproto/security/advisories/new>
- Upstream Security Policy & Advisories: <https://github.com/capnproto/capnproto/tree/v2/security-advisories>

For bugs in the Lean 4 formalization, comparator scripts, or harness of `CapnProtoCodeCert`
itself, please open an issue or contact Jordan D. Endres.
