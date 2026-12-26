import CapnProtoCodeCert.Spec.SchemaLoaderBounds
open CapnProtoCodeCert.Spec.SchemaLoaderBounds
-- Negative control: clean H4 must NOT accept 32-bit overflowing slotOffset = 0x03FFFFFF
theorem neg_04 : cpSchemaSlotClean 1 0 0 0 0 1 64 0 67108863 = true := by decide
