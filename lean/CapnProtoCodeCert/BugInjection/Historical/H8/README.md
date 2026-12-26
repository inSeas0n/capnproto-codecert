# BugInjection Historical `H8` (`GHSA-6gc6-qj5v-2x7h`)

- **Target**: `c++/src/kj/compat/gzip.c++`
- **Patch**: `patches/H8.diff` (SHA-256 `77cba482c6b53f7fb45305e5404128e1f2f36ec9d773dee3ab327f613be230b0`)
- **Lean Disproof**: `CapnProtoCodeCert.BugInjection.Historical.H8.buggy_not_safe` (`0 sorry`, `0 Classical.choice`, `0 Quot.sound`)
- **Canonical Witness Token**: `WITNESS_H8_ZLIB_UINT_TRUNCATION`

Revert 96f52630 zlib uInt count clamping in GzipOutputContext::setInput and GzipInputStream::readImpl.
