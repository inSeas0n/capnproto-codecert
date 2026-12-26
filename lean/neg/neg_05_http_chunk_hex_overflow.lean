import CapnProtoCodeCert.Spec.HttpFramingBounds
open CapnProtoCodeCert.Spec.HttpFramingBounds
-- Negative control: clean H5 must NOT parse 2^64 hex chunk size as some 0
theorem neg_05 : cpParseChunkHexClean [49, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48] = some 0 := by decide
