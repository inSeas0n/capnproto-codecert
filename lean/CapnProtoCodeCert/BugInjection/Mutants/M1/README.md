# BugInjection Mutants `M1` (`CAPNPROTO-MUT-M1`)

- **Target**: `c++/src/capnp/layout.c++`
- **Patch**: `patches/M1.diff` (SHA-256 `1aa311a368014e748420b14258923b3ff21d0b2f5bbd87b3d165ff3eac4828ad`)
- **Lean Disproof**: `CapnProtoCodeCert.BugInjection.Mutants.M1.buggy_not_safe` (`0 sorry`, `0 Classical.choice`, `0 Quot.sound`)
- **Canonical Witness Token**: `WITNESS_M1_DOUBLE_FAR_PAD_OOB`

Mutant M1: weaken double-far landing-pad bounds check in WireHelpers::followFars from 2 words to 1 word.
