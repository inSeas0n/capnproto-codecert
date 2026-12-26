import CapnProtoCodeCert.Spec.WireLayoutBounds

namespace CapnProtoCodeCert.BugInjection.Historical.H2

/-- `W2a` (`3c09a051`): Two segments whose 32-bit sizes sum to `2^32 + 1` (`2147483649 + 2147483648`)
    wrap modulo `2^32` to `1 ≤ travLimit = 1024` in reverted 32-bit `size_t totalWords`. -/
def h2ArrayWords : Nat := 16
def h2SegCountRaw : Nat := 1
def h2Seg0Words : Nat := 2147483649
def h2Seg1Words : Nat := 2147483648
def h2TravLimit : Nat := 1024

/-- `W2b` (`28731820`): `firstWord[0] = 0xFFFFFFFF = 4294967295` wraps `segmentCount = 0` in 32-bit. -/
def h2OverflowCountRaw : Nat := 4294967295

end CapnProtoCodeCert.BugInjection.Historical.H2
