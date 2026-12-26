import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.BugInjection.Mutants.M1.NonVacuity

namespace CapnProtoCodeCert.BugInjection.Mutants.M1

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.WireLayoutBounds

/-- Constructive refutation of Tier-1 `FarLandingPadSpec` for mutant `M1`. -/
theorem buggy_not_safe : ¬ FarLandingPadSpec cpFarLandingMutant := by
  intro hSafe
  have h := hSafe m1Seg1Words m1Seg2Words m1PadOff m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords m1_mutant_accepts
  cases h.2 with
  | inl h0 => exact absurd h0.1 (by decide)
  | inr h1 =>
    have hbad : ¬ (m1PadOff + 2 ≤ m1Seg1Words) := by decide
    exact hbad h1.2.1

theorem m1_bool_disproof :
    ¬ (∀ p : Nat,
        (!(cpFarLandingMutant m1Seg1Words m1Seg2Words p m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords) ||
          decide (p + 2 ≤ m1Seg1Words)) = true) :=
  disproof
    (fun p : Nat =>
      !(cpFarLandingMutant m1Seg1Words m1Seg2Words p m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords) ||
        decide (p + 2 ≤ m1Seg1Words))
    m1PadOff
    rfl

end CapnProtoCodeCert.BugInjection.Mutants.M1
