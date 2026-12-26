import CapnProtoCodeCert.Spec.WebSocketZlibBounds
open CapnProtoCodeCert.Spec.WebSocketZlibBounds
-- Negative control: clean H7 must NOT allocate 20 bytes (+4 uninit) for 16-byte interleaved Ping
theorem neg_07 : cpWsFrameClean 9 true false false true true 16 1024 = some (20, false) := by decide
