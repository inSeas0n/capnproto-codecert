import CapnProtoCodeCert.Spec.WireLayoutBounds

namespace CapnProtoCodeCert.BugInjection.Mutants.M2

/-- `M2` (`layout.c++:786,2186,2277`): `maxDepth = 1`, `readLimit = 100`.
    Two nested dereferences reach `depth = 2 > 1` with `violated = true` under `cpTraverseSysMutant`. -/
def m2MaxDepth : Nat := 1
def m2ReadLimit : Nat := 100

end CapnProtoCodeCert.BugInjection.Mutants.M2
