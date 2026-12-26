import CapnProtoCodeCert.Spec.WireLayoutBounds
open CapnProtoCodeCert.Spec.WireLayoutBounds
-- Negative control: reverted H1 double-shifted pointer word 8 must NOT be in bounds (< 8)
theorem neg_01 : (match cpListPtrAccessReverted 8 0 6 2 2 1 1 with | none => false | some p => decide (p + 1 ≤ 8)) = true := by decide
