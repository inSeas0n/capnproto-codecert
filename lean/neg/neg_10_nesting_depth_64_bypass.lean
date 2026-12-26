import CapnProtoCodeCert.Spec.WireLayoutBounds
open CapnProtoCodeCert.Spec.WireLayoutBounds
-- Negative control: clean M2 must NOT admit nesting depth 64 at maxDepth = 64
theorem neg_10 : cpCheckTraverseClean 64 64 0 1 8388608 = true := by decide
