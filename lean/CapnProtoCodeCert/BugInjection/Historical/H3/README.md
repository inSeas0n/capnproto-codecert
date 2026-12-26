# BugInjection Historical `H3` (`GHSA-4595-5542-72c5`)

- **Target**: `c++/src/capnp/schema-loader.c++`
- **Patch**: `patches/H3.diff` (SHA-256 `dbeeb7cdc694378814bc6b1e9359bebcc34bd5786641f01d9cf0268400800839`)
- **Lean Disproof**: `CapnProtoCodeCert.BugInjection.Historical.H3.buggy_not_safe` (`0 sorry`, `0 Classical.choice`, `0 Quot.sound`)
- **Canonical Witness Token**: `WITNESS_H3_SCHEMA_GROUP_SCOPE_BYPASS`

Revert 3fb511f2 SchemaLoader group scope identity check and recursive nested-group size propagation.
