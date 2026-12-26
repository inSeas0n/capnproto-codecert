import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.BugInjection.Historical.H2.NonVacuity

namespace CapnProtoCodeCert.BugInjection.Historical.H2

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.WireLayoutBounds

/-- Constructive refutation of Tier-1 `SegmentTableBoundsSpec` for reverted `H2` (`3c09a051`). -/
theorem buggy_not_safe : ¬ SegmentTableBoundsSpec cpSegTableReverted := by
  intro hSafe
  have h := hSafe h2ArrayWords h2SegCountRaw h2Seg0Words h2Seg1Words h2TravLimit h2_reverted_accepts
  have hbad : ¬ (h2Seg0Words + h2Seg1Words ≤ h2TravLimit) := by decide
  exact hbad h.2.2.2.1

/-- Second-clause refutation (`28731820`): `0xFFFFFFFF` segment count wrap bypasses `segCountRaw < 511`. -/
theorem h2_clause2_count_overflow_not_safe : ¬ SegmentTableBoundsSpec cpSegTableReverted := by
  intro hSafe
  have h := hSafe 4 h2OverflowCountRaw 0 0 1024 h2_count_overflow_reverted_accepts
  have hbad : ¬ (h2OverflowCountRaw < 511) := by decide
  exact hbad h.1

theorem h2_bool_disproof :
    ¬ (∀ t : Nat × Nat × Nat × Nat × Nat,
        (!(cpSegTableReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2) ||
          decide (t.2.2.1 + t.2.2.2.1 ≤ t.2.2.2.2)) = true) :=
  disproof
    (fun t : Nat × Nat × Nat × Nat × Nat =>
      !(cpSegTableReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2) ||
        decide (t.2.2.1 + t.2.2.2.1 ≤ t.2.2.2.2))
    (h2ArrayWords, h2SegCountRaw, h2Seg0Words, h2Seg1Words, h2TravLimit)
    rfl

end CapnProtoCodeCert.BugInjection.Historical.H2
