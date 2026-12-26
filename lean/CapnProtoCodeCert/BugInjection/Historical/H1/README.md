# BugInjection Historical `H1` (`CVE-2022-46149`)

- **Target**: `c++/src/capnp/layout.c++`, `c++/src/capnp/layout.h`
- **Patch**: `patches/H1.diff` (SHA-256 `6887b8a9d33cc8a3bbebce4b1697cbec3476f3ead53882d18ae426d5e41bcf0a`)
- **Lean Disproof**: `CapnProtoCodeCert.BugInjection.Historical.H1.buggy_not_safe` (`0 sorry`, `0 Classical.choice`, `0 Quot.sound`)
- **Canonical Witness Token**: `WITNESS_H1_LIST_BUILDER_OFFSET_OOB`

Revert 7b67df79 ListBuilder/ListReader composite pointer-list data-section offset parity (CVE-2022-46149 companion).
