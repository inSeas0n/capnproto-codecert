import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.WireLayoutBounds
import CapnProtoCodeCert.BugInjection.Mutants.M1.Witness

namespace CapnProtoCodeCert.BugInjection.Mutants.M1

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.WireLayoutBounds

theorem m1_clean_rejects :
    cpFarLandingClean m1Seg1Words m1Seg2Words m1PadOff m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords = false := rfl

theorem m1_mutant_accepts :
    cpFarLandingMutant m1Seg1Words m1Seg2Words m1PadOff m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords = true := rfl

theorem m1_nonvacuous :
    cpFarLandingClean m1Seg1Words m1Seg2Words m1PadOff m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords = false ∧
    ¬ (cpFarLandingMutant m1Seg1Words m1Seg2Words m1PadOff m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords = false) ∧
    (fun p : Nat => cpFarLandingClean m1Seg1Words m1Seg2Words p m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords) ≠
    (fun p : Nat => cpFarLandingMutant m1Seg1Words m1Seg2Words p m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords) :=
  nonvacuous (P := fun b : Bool => b = false)
    (clean := fun p : Nat => cpFarLandingClean m1Seg1Words m1Seg2Words p m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords)
    (buggy := fun p : Nat => cpFarLandingMutant m1Seg1Words m1Seg2Words p m1IsDoubleFar m1PadKind m1PadIsDoubleFar m1TargetOff m1ObjWords)
    m1PadOff
    m1_clean_rejects (by decide)

end CapnProtoCodeCert.BugInjection.Mutants.M1
