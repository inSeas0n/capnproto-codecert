# BugInjection Historical `H7` (`GHSA-6gc6-qj5v-2x7h`)

- **Target**: `c++/src/kj/compat/http.c++`
- **Patch**: `patches/H7.diff` (SHA-256 `484ee9e60928c0361a439552a0d33bb7b099e46c49e6726b419b1673f757bee9`)
- **Lean Disproof**: `CapnProtoCodeCert.BugInjection.Historical.H7.buggy_not_safe` (`0 sorry`, `0 Classical.choice`, `0 Quot.sound`)
- **Canonical Witness Token**: `WITNESS_H7_WS_CONTROL_LEAK_OR_LIMIT_BYPASS`

Revert 15b29e96 (WebSocket interleaved control-frame 4-byte heap leak + 125-byte limit) and d4a7e272 (RSV1 on control/continuation).
