import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.Spec.SchemaLoaderBounds

namespace CapnProtoCodeCert.Proofs.SchemaLoaderBounds

open ConstellationCore.CertComb
open ConstellationCore.CryptoPrim
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.SchemaLoaderBounds

/-- `H3` Clause 1 (`GHSA-4595-5542-72c5` `3fb511f2`, `schema-loader.c++:2219-2256`):
    Group reference validation enforces non-zero non-self `parentId`, unique parent binding,
    and loaded group scope equality. -/
theorem cpGroupScopeClean_sound
    (parentId groupId recordedParent isLoaded isStruct isGroup nodeScopeId : Nat)
    (h : cpGroupScopeClean parentId groupId recordedParent isLoaded isStruct isGroup nodeScopeId = true) :
    parentId ≠ 0 ∧ groupId ≠ parentId ∧
    (recordedParent = 0 ∨ recordedParent = parentId) ∧
    (isLoaded = 0 ∨ (isStruct = 1 ∧ isGroup = 1 ∧ nodeScopeId = parentId)) := by
  unfold cpGroupScopeClean at h
  have h123 := bool_and_left h
  have h4 := bool_and_right h
  have h12 := bool_and_left h123
  have h3 := bool_and_right h123
  have hp0 : parentId ≠ 0 := of_decide_eq_true (bool_and_left h12)
  have hgp : groupId ≠ parentId := of_decide_eq_true (bool_and_right h12)
  have hrec : recordedParent = 0 ∨ recordedParent = parentId := by
    cases bool_or_cases h3 with
    | inl hl => exact Or.inl (of_decide_eq_true hl)
    | inr hr => exact Or.inr (of_decide_eq_true hr)
  have hload : isLoaded = 0 ∨ (isStruct = 1 ∧ isGroup = 1 ∧ nodeScopeId = parentId) := by
    cases bool_or_cases h4 with
    | inl hl => exact Or.inl (of_decide_eq_true hl)
    | inr hr =>
      have hr12 := bool_and_left hr
      exact Or.inr ⟨of_decide_eq_true (bool_and_left hr12),
                    of_decide_eq_true (bool_and_right hr12),
                    of_decide_eq_true (bool_and_right hr)⟩
  exact ⟨hp0, hgp, hrec, hload⟩

/-- `H3` Clause 2 (`GHSA-4595-5542-72c5` `3fb511f2`, `applyStructSizeRequirement`):
    Transitive size propagation through an intermediate nested group guarantees the top-level
    owning struct dominates the leaf group's data words and pointer count. -/
theorem cpGroupSizePropClean_sound (rootData rootPtrs midData midPtrs leafData leafPtrs : Nat)
    (h : cpGroupSizePropClean rootData rootPtrs midData midPtrs leafData leafPtrs = true) :
    leafData ≤ rootData ∧ leafPtrs ≤ rootPtrs := by
  unfold cpGroupSizePropClean at h
  have h123 := bool_and_left h
  have hmp : midPtrs ≤ rootPtrs := of_decide_eq_true (bool_and_right h)
  have h12 := bool_and_left h123
  have hlp : leafPtrs ≤ midPtrs := of_decide_eq_true (bool_and_right h123)
  have hld : leafData ≤ midData := of_decide_eq_true (bool_and_left h12)
  have hmd : midData ≤ rootData := of_decide_eq_true (bool_and_right h12)
  exact ⟨Nat.le_trans hld hmd, Nat.le_trans hlp hmp⟩

/-- `H3` combined Tier-1 soundness certificate (`SchemaGroupScopeSpec`). -/
theorem cpSchemaGroupScope_sound : SchemaGroupScopeSpec cpGroupScopeClean cpGroupSizePropClean :=
  ⟨cpGroupScopeClean_sound, cpGroupSizePropClean_sound⟩

/-- `H3` corollary: a leaf group's field byte offset inside `leafData` words never exceeds the
    owning root struct's allocation (`rootData * 8` bytes). -/
theorem cpGroupLeafField_in_root_bytes (rootData rootPtrs midData midPtrs leafData leafPtrs fieldWord : Nat)
    (hprop : cpGroupSizePropClean rootData rootPtrs midData midPtrs leafData leafPtrs = true)
    (hf : fieldWord + 1 ≤ leafData) :
    fieldWord * 8 + 8 ≤ rootData * 8 := by
  have hd := (cpGroupSizePropClean_sound rootData rootPtrs midData midPtrs leafData leafPtrs hprop).1
  have h1 : fieldWord + 1 ≤ rootData := Nat.le_trans hf hd
  have hmul : (fieldWord + 1) * 8 ≤ rootData * 8 := Nat.mul_le_mul_right 8 h1
  have hexp : (fieldWord + 1) * 8 = fieldWord * 8 + 8 := Nat.succ_mul fieldWord 8
  exact Eq.subst (motive := fun x => x ≤ rootData * 8) hexp hmul

/-- `H4` (`GHSA-q823-6r32-vvqx` `7eb41479` & `691582b5`, `schema-loader.c++:425-485`):
    Clean 64-bit widened `SchemaValidator` checks satisfy `SchemaSlotOffsetSpec`. -/
theorem cpSchemaSlotClean_sound : SchemaSlotOffsetSpec cpSchemaSlotClean := by
  intro dataWords ptrCount discCount discOffset nonDiscPos fieldsCount fieldBits isPtr slotOffset h
  unfold cpSchemaSlotClean at h
  have h123 := bool_and_left h
  have hptr_b := bool_and_right h
  have h12 := bool_and_left h123
  have hslot : fieldBits * (slotOffset + 1) ≤ dataWords * 64 := of_decide_eq_true (bool_and_right h123)
  have hdisc_b := bool_and_left h12
  have hnd : nonDiscPos < fieldsCount := of_decide_eq_true (bool_and_right h12)
  have hdisc : discCount = 0 ∨ (2 ≤ discCount ∧ discCount ≤ fieldsCount ∧ (discOffset + 1) * 16 ≤ dataWords * 64) := by
    cases bool_or_cases hdisc_b with
    | inl hl => exact Or.inl (of_decide_eq_true hl)
    | inr hr =>
      have hr12 := bool_and_left hr
      exact Or.inr ⟨of_decide_eq_true (bool_and_left hr12),
                    of_decide_eq_true (bool_and_right hr12),
                    of_decide_eq_true (bool_and_right hr)⟩
  have hptr : isPtr = 0 ∨ slotOffset + 1 ≤ ptrCount := by
    cases bool_or_cases hptr_b with
    | inl hl => exact Or.inl (of_decide_eq_true hl)
    | inr hr => exact Or.inr (of_decide_eq_true hr)
  exact ⟨hnd, hdisc, hslot, hptr⟩

/-- `H4` corollary: for any valid 64-bit struct (`dataWords < 65536`), a 64-bit slot offset
    passing `cpSchemaSlotClean` is strictly bounded below `2^16` (cannot wrap `uint32_t`). -/
theorem cpSchemaSlotClean_no_u32_wrap (dataWords ptrCount discCount discOffset nonDiscPos fieldsCount slotOffset : Nat)
    (hdw : dataWords < 65536)
    (h : cpSchemaSlotClean dataWords ptrCount discCount discOffset nonDiscPos fieldsCount 64 0 slotOffset = true) :
    64 * (slotOffset + 1) < POW32 := by
  have hs := cpSchemaSlotClean_sound dataWords ptrCount discCount discOffset nonDiscPos fieldsCount 64 0 slotOffset h
  have hle : 64 * (slotOffset + 1) ≤ dataWords * 64 := hs.2.2.1
  have hdw_le : dataWords * 64 ≤ 65535 * 64 := Nat.mul_le_mul_right 64 (Nat.le_of_lt_succ hdw)
  have hlt : 65535 * 64 < POW32 := by decide
  exact Nat.lt_of_le_of_lt (Nat.le_trans hle hdw_le) hlt

end CapnProtoCodeCert.Proofs.SchemaLoaderBounds
