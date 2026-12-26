import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SchemaLoaderBounds
import CapnProtoCodeCert.BugInjection.Historical.H4.Witness

namespace CapnProtoCodeCert.BugInjection.Historical.H4

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SchemaLoaderBounds

theorem h4_clean_rejects :
    cpSchemaSlotClean h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr h4SlotOffset = false := rfl

theorem h4_reverted_accepts :
    cpSchemaSlotReverted h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr h4SlotOffset = true := rfl

theorem h4_oob_disc_clean_rejects :
    cpSchemaSlotClean 1 0 0 0 h4OobPos h4OobFields 64 0 0 = false := rfl

theorem h4_oob_disc_reverted_accepts :
    cpSchemaSlotReverted 1 0 0 0 h4OobPos h4OobFields 64 0 0 = true := rfl

theorem h4_nonvacuous :
    cpSchemaSlotClean h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr h4SlotOffset = false ∧
    ¬ (cpSchemaSlotReverted h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr h4SlotOffset = false) ∧
    (fun s : Nat => cpSchemaSlotClean h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr s) ≠
    (fun s : Nat => cpSchemaSlotReverted h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr s) :=
  nonvacuous (P := fun b : Bool => b = false)
    (clean := fun s : Nat => cpSchemaSlotClean h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr s)
    (buggy := fun s : Nat => cpSchemaSlotReverted h4DataWords h4PtrCount h4DiscCount h4DiscOffset h4NonDiscPos h4FieldsCount h4FieldBits h4IsPtr s)
    h4SlotOffset
    h4_clean_rejects (by decide)

end CapnProtoCodeCert.BugInjection.Historical.H4
