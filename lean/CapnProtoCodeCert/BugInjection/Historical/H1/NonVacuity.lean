import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.WireLayoutBounds
import CapnProtoCodeCert.BugInjection.Historical.H1.Witness

namespace CapnProtoCodeCert.BugInjection.Historical.H1

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.WireLayoutBounds

theorem h1_clean_in_bounds :
    cpListPtrAccessClean h1SegWords h1BaseWord h1WordCount h1ElemCount h1DataWords h1PtrCount h1Idx = some 6 := rfl

theorem h1_reverted_oob :
    cpListPtrAccessReverted h1SegWords h1BaseWord h1WordCount h1ElemCount h1DataWords h1PtrCount h1Idx = some 8 := rfl

theorem h1_nonvacuous :
    cpListPtrAccessClean h1SegWords h1BaseWord h1WordCount h1ElemCount h1DataWords h1PtrCount h1Idx = some 6 ∧
    ¬ (cpListPtrAccessReverted h1SegWords h1BaseWord h1WordCount h1ElemCount h1DataWords h1PtrCount h1Idx = some 6) ∧
    (fun t : Nat × Nat × Nat × Nat × Nat × Nat × Nat =>
      cpListPtrAccessClean t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2) ≠
    (fun t : Nat × Nat × Nat × Nat × Nat × Nat × Nat =>
      cpListPtrAccessReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2) :=
  nonvacuous (P := fun o : Option Nat => o = some 6)
    (clean := fun t : Nat × Nat × Nat × Nat × Nat × Nat × Nat =>
      cpListPtrAccessClean t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2)
    (buggy := fun t : Nat × Nat × Nat × Nat × Nat × Nat × Nat =>
      cpListPtrAccessReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2)
    (h1SegWords, h1BaseWord, h1WordCount, h1ElemCount, h1DataWords, h1PtrCount, h1Idx)
    h1_clean_in_bounds (by decide)

end CapnProtoCodeCert.BugInjection.Historical.H1
