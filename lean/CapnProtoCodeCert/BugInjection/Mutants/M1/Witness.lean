import CapnProtoCodeCert.Spec.WireLayoutBounds

namespace CapnProtoCodeCert.BugInjection.Mutants.M1

/-- `M1` (`layout.c++:586` `followFars`): 8-word landing segment with double-far pointer at
    `padOff = 7` (`padOff + 1 = 8 ≤ 8`, but `padOff + 2 = 9 > 8`, reading `pad + 1` OOB!). -/
def m1Seg1Words : Nat := 8
def m1Seg2Words : Nat := 8
def m1PadOff : Nat := 7
def m1IsDoubleFar : Nat := 1
def m1PadKind : Nat := 2
def m1PadIsDoubleFar : Nat := 0
def m1TargetOff : Nat := 0
def m1ObjWords : Nat := 2

end CapnProtoCodeCert.BugInjection.Mutants.M1
