import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.BugInjection.Historical.H5.NonVacuity

namespace CapnProtoCodeCert.BugInjection.Historical.H5

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.HttpFramingBounds

/-- Constructive refutation of Tier-1 `HttpChunkHexSpec` for reverted `H5` (`CVE-2026-32240`):
    reverted parser returns `some 0` on `"10000000000000000"`, violating `hexExactNat bs 0 = some 0`. -/
theorem buggy_not_safe : ¬ HttpChunkHexSpec cpParseChunkHexReverted := by
  intro hSafe
  have h := hSafe h5HexOverflow 0 h5_reverted_wraps_zero
  have hbad : ¬ (hexExactNat h5HexOverflow 0 = some 0) := by decide
  exact hbad h.2.1

theorem h5_bool_disproof :
    ¬ (∀ bs : List Nat,
        (match cpParseChunkHexReverted bs with
         | none => true
         | some v => decide (hexExactNat bs 0 = some v)) = true) :=
  disproof
    (fun bs : List Nat =>
      match cpParseChunkHexReverted bs with
      | none => true
      | some v => decide (hexExactNat bs 0 = some v))
    h5HexOverflow
    rfl

end CapnProtoCodeCert.BugInjection.Historical.H5
