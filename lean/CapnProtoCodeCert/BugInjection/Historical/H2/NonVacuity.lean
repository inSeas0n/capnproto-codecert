import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.WireLayoutBounds
import CapnProtoCodeCert.BugInjection.Historical.H2.Witness

namespace CapnProtoCodeCert.BugInjection.Historical.H2

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.WireLayoutBounds

theorem h2_clean_rejects :
    cpSegTableClean h2ArrayWords h2SegCountRaw h2Seg0Words h2Seg1Words h2TravLimit = false := rfl

theorem h2_reverted_accepts :
    cpSegTableReverted h2ArrayWords h2SegCountRaw h2Seg0Words h2Seg1Words h2TravLimit = true := rfl

theorem h2_count_overflow_clean_rejects :
    cpSegTableClean 4 h2OverflowCountRaw 0 0 1024 = false := rfl

theorem h2_count_overflow_reverted_accepts :
    cpSegTableReverted 4 h2OverflowCountRaw 0 0 1024 = true := rfl

theorem h2_nonvacuous :
    cpSegTableClean h2ArrayWords h2SegCountRaw h2Seg0Words h2Seg1Words h2TravLimit = false ∧
    ¬ (cpSegTableReverted h2ArrayWords h2SegCountRaw h2Seg0Words h2Seg1Words h2TravLimit = false) ∧
    (fun t : Nat × Nat × Nat × Nat × Nat => cpSegTableClean t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2) ≠
    (fun t : Nat × Nat × Nat × Nat × Nat => cpSegTableReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2) :=
  nonvacuous (P := fun b : Bool => b = false)
    (clean := fun t : Nat × Nat × Nat × Nat × Nat => cpSegTableClean t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2)
    (buggy := fun t : Nat × Nat × Nat × Nat × Nat => cpSegTableReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2)
    (h2ArrayWords, h2SegCountRaw, h2Seg0Words, h2Seg1Words, h2TravLimit)
    h2_clean_rejects (by decide)

end CapnProtoCodeCert.BugInjection.Historical.H2
