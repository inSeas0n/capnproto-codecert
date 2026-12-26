# BugInjection Historical `H6` (`CVE-2026-32239`)

- **Target**: `c++/src/kj/compat/http.c++`
- **Patch**: `patches/H6.diff` (SHA-256 `d05c9890c617e6e3e7fd293cbbf5fdddc1ea1879b02f2a8119ba9df05a681556`)
- **Lean Disproof**: `CapnProtoCodeCert.BugInjection.Historical.H6.buggy_not_safe` (`0 sorry`, `0 Classical.choice`, `0 Quot.sound`)
- **Canonical Witness Token**: `WITNESS_H6_HTTP_NEGATIVE_CL_OR_HEADER_SMUGGLE`

Revert 2744b3c0 negative Content-Length guard and 69a58715 RFC 9112 space-before-colon rejection.
