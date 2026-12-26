import CapnProtoCodeCert.Spec.WebSocketZlibBounds
open CapnProtoCodeCert.Spec.WebSocketZlibBounds
-- Negative control: clean H8 setInput must NOT accept size 2^32 + 16
theorem neg_08 : cpZlibSetInputClean 4294967312 = true := by decide
