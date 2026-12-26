import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.BugInjection.Historical.H1.NonVacuity

namespace CapnProtoCodeCert.BugInjection.Historical.H1

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.WireLayoutBounds

/-- Constructive refutation of Tier-1 `CompositePtrListSpec` for reverted `H1` (`7b67df79`). -/
theorem buggy_not_safe : ¬ CompositePtrListSpec cpListPtrAccessReverted := by
  intro hSafe
  have h := hSafe h1SegWords h1BaseWord h1WordCount h1ElemCount h1DataWords h1PtrCount h1Idx 8 h1_reverted_oob
  have hbad : ¬ (8 + 1 ≤ h1SegWords) := by decide
  exact hbad h.2.2.2.2.2.2

theorem h1_bool_disproof :
    ¬ (∀ t : Nat × Nat × Nat × Nat × Nat × Nat × Nat,
        (match cpListPtrAccessReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2 with
         | none => true
         | some p => decide (p + 1 ≤ t.1)) = true) :=
  disproof
    (fun t : Nat × Nat × Nat × Nat × Nat × Nat × Nat =>
      match cpListPtrAccessReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2 with
      | none => true
      | some p => decide (p + 1 ≤ t.1))
    (h1SegWords, h1BaseWord, h1WordCount, h1ElemCount, h1DataWords, h1PtrCount, h1Idx)
    rfl

end CapnProtoCodeCert.BugInjection.Historical.H1
