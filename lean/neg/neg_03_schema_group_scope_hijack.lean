import CapnProtoCodeCert.Spec.SchemaLoaderBounds
open CapnProtoCodeCert.Spec.SchemaLoaderBounds
-- Negative control: clean H3 must NOT accept cross-struct group scope hijack
theorem neg_03 : cpGroupScopeClean 10 30 20 1 1 1 20 = true := by decide
