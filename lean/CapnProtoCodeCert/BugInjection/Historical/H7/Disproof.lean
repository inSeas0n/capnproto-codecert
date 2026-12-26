import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.BugInjection.Historical.H7.NonVacuity

namespace CapnProtoCodeCert.BugInjection.Historical.H7

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.WebSocketZlibBounds

/-- Constructive refutation of Tier-1 `WebSocketFrameSpec` Clause 1 (`15b29e96` control-frame
    4-byte uninitialized heap over-allocation). -/
theorem buggy_not_safe : ¬ WebSocketFrameSpec cpWsFrameRevertedControl := by
  intro hSafe
  have h := hSafe h7PingOpcode true false false true true h7PayloadLen h7MaxSize 20 false h7_ctrl_reverted_overallocs
  have hctrl := h.2.2.2.2.1 (by decide)
  have hbad : ¬ (20 = h7PayloadLen) := by decide
  exact hbad hctrl.2.2.1

/-- Second-clause refutation (`CVE-2023-48230` `e7f22da9`): 4-byte deflate trailer underrun on
    2-byte uncompressed data frame. -/
theorem h7_clause2_underrun_not_safe : ¬ WebSocketFrameSpec cpWsFrameRevertedUnderrun := by
  intro hSafe
  have h := hSafe h7BinOpcode true false false false true h7SmallLen h7MaxSize 2 true h7_underrun_reverted_decompresses
  have hdec := h.2.2.2.2.2 rfl
  have hbad : ¬ (4 ≤ 2) := by decide
  exact hbad hdec.2.1

theorem h7_bool_disproof :
    ¬ (∀ l : Nat,
        (match cpWsFrameRevertedControl h7PingOpcode true false false true true l h7MaxSize with
         | none => true
         | some (a, _) => decide (a = l)) = true) :=
  disproof
    (fun l : Nat =>
      match cpWsFrameRevertedControl h7PingOpcode true false false true true l h7MaxSize with
      | none => true
      | some (a, _) => decide (a = l))
    h7PayloadLen
    rfl

end CapnProtoCodeCert.BugInjection.Historical.H7
