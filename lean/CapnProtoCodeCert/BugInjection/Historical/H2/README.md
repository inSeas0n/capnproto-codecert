# BugInjection Historical `H2` (`GHSA-q823-6r32-vvqx`)

- **Target**: `c++/src/capnp/serialize.c++`
- **Patch**: `patches/H2.diff` (SHA-256 `ac24bee38b38af609bf0b22fa4641a14b525883161bacbb87e28edb6b3410e17`)
- **Lean Disproof**: `CapnProtoCodeCert.BugInjection.Historical.H2.buggy_not_safe` (`0 sorry`, `0 Classical.choice`, `0 Quot.sound`)
- **Canonical Witness Token**: `WITNESS_H2_SEGMENT_TABLE_OVERFLOW`

Revert 3c09a051 (32-bit totalWords segment size wrap) and 28731820 (0xFFFFFFFF segment count overflow) in serialize.c++.
