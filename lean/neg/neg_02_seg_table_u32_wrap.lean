import CapnProtoCodeCert.Spec.WireLayoutBounds
open CapnProtoCodeCert.Spec.WireLayoutBounds
-- Negative control: clean H2 must NOT accept 32-bit wrapped segment sizes summing to 2^32 + 1
theorem neg_02 : cpSegTableClean 16 1 2147483649 2147483648 1024 = true := by decide
