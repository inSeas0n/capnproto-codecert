import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.BugInjection.Historical.H4.NonVacuity

namespace CapnProtoCodeCert.BugInjection.Historical.H4

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.SchemaLoaderBounds

/-- Constructive refutation of Tier-1 `SchemaSlotOffsetSpec` Clause 1 (`7eb41479` 32-bit slot wrap). -/
theorem buggy_not_safe : ¬ SchemaSlotOffsetSpec cpSchemaSlotReverted := by
  intro hSafe
  have h := hSafe h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr h4SlotOffset h4_reverted_accepts
  have hbad : ¬ (h4FieldBits * (h4SlotOffset + 1) ≤ h4DataWords * 64) := by decide
  exact hbad h.2.2.1

/-- Second-clause refutation (`691582b5`): `nonDiscPos == fieldsCount` off-by-one write. -/
theorem h4_clause2_off_by_one_not_safe : ¬ SchemaSlotOffsetSpec cpSchemaSlotReverted := by
  intro hSafe
  have h := hSafe 1 0 0 0 h4OobPos h4OobFields 64 0 0 h4_oob_disc_reverted_accepts
  have hbad : ¬ (h4OobPos < h4OobFields) := by decide
  exact hbad h.1

theorem h4_bool_disproof :
    ¬ (∀ s : Nat,
        (!(cpSchemaSlotReverted h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr s) ||
          decide (h4FieldBits * (s + 1) ≤ h4DataWords * 64)) = true) :=
  disproof
    (fun s : Nat =>
      !(cpSchemaSlotReverted h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr s) ||
        decide (h4FieldBits * (s + 1) ≤ h4DataWords * 64))
    h4SlotOffset
    rfl

end CapnProtoCodeCert.BugInjection.Historical.H4
