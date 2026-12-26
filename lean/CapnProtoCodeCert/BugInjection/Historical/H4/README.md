# BugInjection Historical `H4` (`GHSA-q823-6r32-vvqx`)

- **Target**: `c++/src/capnp/schema-loader.c++`
- **Patch**: `patches/H4.diff` (SHA-256 `5990de2f2c9183648a4a89ee45f83dff2b7a0d934bcff967acbcb1b5044bf737`)
- **Lean Disproof**: `CapnProtoCodeCert.BugInjection.Historical.H4.buggy_not_safe` (`0 sorry`, `0 Classical.choice`, `0 Quot.sound`)
- **Canonical Witness Token**: `WITNESS_H4_SCHEMA_OFFSET_OR_DISCRIMINANT_OOB`

Revert 7eb41479 (64-bit slot/discriminant offset widening) and 691582b5 (nonDiscriminantPos < fields.size() strict bound).
