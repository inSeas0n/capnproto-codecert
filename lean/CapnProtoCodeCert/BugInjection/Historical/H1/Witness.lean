import CapnProtoCodeCert.Spec.WireLayoutBounds

namespace CapnProtoCodeCert.BugInjection.Historical.H1

/-- `W1` (`CVE-2022-46149` / `7b67df79`): 8-word segment, composite list at word 0 with
    `wordCount = 6`, `elemCount = 2`, `dataWords = 2`, `ptrCount = 1`, `idx = 1`.
    Clean access lands at word `0 + 1 + 1*3 + 2 = 6` (`6 + 1 = 7 ≤ 7 ≤ 8`).
    Reverted double-shift lands at word `0 + 1 + 1*3 + 2 + 2 = 8` (`8 + 1 = 9 > 8`, OOB!). -/
def h1SegWords : Nat := 8
def h1BaseWord : Nat := 0
def h1WordCount : Nat := 6
def h1ElemCount : Nat := 2
def h1DataWords : Nat := 2
def h1PtrCount : Nat := 1
def h1Idx : Nat := 1

end CapnProtoCodeCert.BugInjection.Historical.H1
