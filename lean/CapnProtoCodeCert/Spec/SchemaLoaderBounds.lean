import Vendor.ConstellationCoreSingle

namespace CapnProtoCodeCert.Spec.SchemaLoaderBounds

open ConstellationCore.CryptoPrim

/-- Clean `H3` Clause 1 (`GHSA-4595-5542-72c5` `3fb511f2`, `schema-loader.c++:2219-2256`):
    Models `SchemaLoader::Impl::isGroupReferenceValid` and `isGroupScopeConsistent`.
    Rejects `parentId = 0`, self-scope `groupId = parentId`, conflicting recorded parent,
    and any loaded node under `groupId` that is not a group scoped to `parentId`. -/
def cpGroupScopeClean (parentId groupId recordedParent isLoaded isStruct isGroup nodeScopeId : Nat) : Bool :=
  decide (parentId ≠ 0) &&
  decide (groupId ≠ parentId) &&
  (decide (recordedParent = 0) || decide (recordedParent = parentId)) &&
  (decide (isLoaded = 0) ||
    (decide (isStruct = 1) && decide (isGroup = 1) && decide (nodeScopeId = parentId)))

/-- Reverted `H3` Clause 1 (`3fb511f2` pre-fix): omits `groupScopes` binding and
    `nodeScopeId = parentId` verification, trusting the group's self-declared `scopeId`. -/
def cpGroupScopeReverted (parentId groupId _recordedParent isLoaded isStruct _isGroup _nodeScopeId : Nat) : Bool :=
  decide (parentId ≠ 0) &&
  decide (groupId ≠ parentId) &&
  (decide (isLoaded = 0) || decide (isStruct = 1))

/-- Clean `H3` Clause 2 (`GHSA-4595-5542-72c5` `3fb511f2`, `schema-loader.c++:522`
    `applyStructSizeRequirement`): propagates nested group size requirements all the way
    up the scope chain (`leaf ≤ mid ≤ root`) to the top-level owning struct. -/
def cpGroupSizePropClean (rootData rootPtrs midData midPtrs leafData leafPtrs : Nat) : Bool :=
  decide (leafData ≤ midData) &&
  decide (midData ≤ rootData) &&
  decide (leafPtrs ≤ midPtrs) &&
  decide (midPtrs ≤ rootPtrs)

/-- Reverted `H3` Clause 2 (`3fb511f2` pre-fix): grows only the immediate parent `mid`
    (`leaf ≤ mid`) without propagating the grown size up to `root`. -/
def cpGroupSizePropReverted (_rootData _rootPtrs midData midPtrs leafData leafPtrs : Nat) : Bool :=
  decide (leafData ≤ midData) &&
  decide (leafPtrs ≤ midPtrs)

/-- Clean `H4` (`GHSA-q823-6r32-vvqx` `7eb41479` & `691582b5`, `schema-loader.c++:425-485`):
    Models `SchemaValidator::validate` on structs:
    - 64-bit widened union discriminant check `(discOffset + 1) * 16 ≤ dataWords * 64`
    - Strict `<` bound `nonDiscPos < fieldsCount` on `membersByDiscriminant`
    - 64-bit widened slot bounds `fieldBits * (slotOffset + 1) ≤ dataWords * 64`
      and pointer slot check `isPtr = 0 ∨ slotOffset + 1 ≤ ptrCount`. -/
def cpSchemaSlotClean
    (dataWords ptrCount discCount discOffset nonDiscPos fieldsCount fieldBits isPtr slotOffset : Nat) : Bool :=
  let dataBits := dataWords * 64
  let discOk :=
    decide (discCount = 0) ||
    (decide (2 ≤ discCount) && decide (discCount ≤ fieldsCount) &&
     decide ((discOffset + 1) * 16 ≤ dataBits))
  let ptrOk := decide (isPtr = 0) || decide (slotOffset + 1 ≤ ptrCount)
  discOk &&
  decide (nonDiscPos < fieldsCount) &&
  decide (fieldBits * (slotOffset + 1) ≤ dataBits) &&
  ptrOk

/-- Reverted `H4` (`7eb41479` & `691582b5` pre-fix): evaluates `(discOffset + 1) * 16`
    and `fieldBits * (slotOffset + 1)` in 32-bit modular arithmetic (`% POW32`) and uses
    non-strict `nonDiscPos ≤ fieldsCount` (16-bit heap buffer overrun). -/
def cpSchemaSlotReverted
    (dataWords ptrCount discCount discOffset nonDiscPos fieldsCount fieldBits isPtr slotOffset : Nat) : Bool :=
  let dataBits := dataWords * 64
  let discOk :=
    decide (discCount = 0) ||
    (decide (2 ≤ discCount) && decide (discCount ≤ fieldsCount) &&
     decide (((discOffset + 1) * 16) % POW32 ≤ dataBits))
  let ptrOk := decide (isPtr = 0) || decide (slotOffset + 1 ≤ ptrCount)
  discOk &&
  decide (nonDiscPos ≤ fieldsCount) &&
  decide ((fieldBits * (slotOffset + 1)) % POW32 ≤ dataBits) &&
  ptrOk

end CapnProtoCodeCert.Spec.SchemaLoaderBounds
