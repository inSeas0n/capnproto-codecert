# Palomar Comparator Bundle (`CapnProtoCodeCert`)

This directory mirrors root [`comparator.json`](../comparator.json) (`palomar-comparator-v1`)
at `comparator/capnproto.json` for deterministic independent Lean 4 kernel replay.

- **Challenge module**: `Challenge` (`lean/Challenge.lean`)
- **Solution module**: `CapnProtoCodeCert` (`lean/CapnProtoCodeCert.lean`, re-exporting `CapnProtoCodeCert.BugInjection.All`)
- **Lean toolchain**: `leanprover/lean4:v4.37.0` (Pure-`Init`, `0` Mathlib, `0` `Classical.choice`, `0` `Quot.sound`, `0` `sorryAx`, `0` `native_decide`)
- **Permitted axioms**: `["propext"]`
- **Target upstream**: `capnproto/capnproto` tag `v1.6.1` (`354f098fb7c927abedfcf5cc1b913bbe3abc28db`, MIT License)

Rebuild and verify bit-for-bit parity from the repository root:

```bash
python3 scripts/build_comparator.py --repo .
python3 scripts/verify_all.py --strict
```
