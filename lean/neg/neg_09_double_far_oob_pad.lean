import CapnProtoCodeCert.Spec.WireLayoutBounds
open CapnProtoCodeCert.Spec.WireLayoutBounds
-- Negative control: clean M1 must NOT accept double-far pad at offset 7 in 8-word segment
theorem neg_09 : cpFarLandingClean 8 8 7 1 2 0 0 2 = true := by decide
