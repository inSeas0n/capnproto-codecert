import CapnProtoCodeCert.Spec.HttpFramingBounds
open CapnProtoCodeCert.Spec.HttpFramingBounds
-- Negative control: clean H6 must NOT accept negative Content-Length '-1'
theorem neg_06 : cpContentLengthClean [45, 49] = true := by decide
