import CapnProtoCodeCert.Spec.SchemaLoaderBounds

namespace CapnProtoCodeCert.BugInjection.Historical.H4

/-- `W4a` (`7eb41479`): 1-word struct (`dataSizeInBits = 64`) with 64-bit slot at
    `slotOffset = 67108863` (`0x03FFFFFF`): `64 * (67108863 + 1) = 2^32 ≡ 0 (mod 2^32) ≤ 64`. -/
def h4DataWords : Nat := 1
def h4PtrCount : Nat := 0
def h4DiscCount : Nat := 0
def h4DiscOffset : Nat := 0
def h4NonDiscPos : Nat := 0
def h4FieldsCount : Nat := 1
def h4FieldBits : Nat := 64
def h4IsPtr : Nat := 0
def h4SlotOffset : Nat := 67108863

/-- `W4b` (`691582b5`): `nonDiscPos = fieldsCount = 2` writes 16 bits past `membersByDiscriminant`. -/
def h4OobPos : Nat := 2
def h4OobFields : Nat := 2

end CapnProtoCodeCert.BugInjection.Historical.H4
