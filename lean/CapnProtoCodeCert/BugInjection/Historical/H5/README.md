# BugInjection Historical `H5` (`CVE-2026-32240`)

- **Target**: `c++/src/kj/compat/http.c++`
- **Patch**: `patches/H5.diff` (SHA-256 `36a358bd3a8aaa57d87bb6203c3b6c1fa54f1c115b29226464188ea30a072fd2`)
- **Lean Disproof**: `CapnProtoCodeCert.BugInjection.Historical.H5.buggy_not_safe` (`0 sorry`, `0 Classical.choice`, `0 Quot.sound`)
- **Canonical Witness Token**: `WITNESS_H5_HTTP_CHUNK_OVERFLOW`

Revert 2744b3c0 KJ-HTTP hex chunk-size 64-bit overflow guard in HttpInputStreamImpl::readChunkHeader.
