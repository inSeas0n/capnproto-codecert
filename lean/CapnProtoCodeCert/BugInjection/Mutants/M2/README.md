# BugInjection Mutants `M2` (`CAPNPROTO-MUT-M2`)

- **Target**: `c++/src/capnp/layout.c++`
- **Patch**: `patches/M2.diff` (SHA-256 `0b379411568e4ac332b7e2e380266ab8443891deeb883581a1a3197e5099bd19`)
- **Lean Disproof**: `CapnProtoCodeCert.BugInjection.Mutants.M2.buggy_not_safe` (`0 sorry`, `0 Classical.choice`, `0 Quot.sound`)
- **Canonical Witness Token**: `WITNESS_M2_NESTING_LIMIT_BYPASS`

Mutant M2: disable nestingLimit > 0 guard in WireHelpers::readStructPointer.
