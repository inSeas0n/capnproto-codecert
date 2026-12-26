import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.Spec.WireLayoutBounds

namespace CapnProtoCodeCert.Proofs.WireLayoutBounds

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ConstellationCore.CryptoPrim
open ConstellationCore.MemLayout
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.WireLayoutBounds

/-- Helper: `idx < elemCount` and `0 < ptrCount` imply `idx * (dataWords + ptrCount) + dataWords + 1 ≤ elemCount * (dataWords + ptrCount)`. -/
theorem cp_composite_elem_ptr_in_payload (elemCount dataWords ptrCount idx : Nat)
    (hptr : 0 < ptrCount) (hidx : idx < elemCount) :
    idx * (dataWords + ptrCount) + dataWords + 1 ≤ elemCount * (dataWords + ptrCount) := by
  have hsucc : idx + 1 ≤ elemCount := hidx
  have hmul : (idx + 1) * (dataWords + ptrCount) ≤ elemCount * (dataWords + ptrCount) :=
    Nat.mul_le_mul_right (dataWords + ptrCount) hsucc
  have hexp : (idx + 1) * (dataWords + ptrCount) = idx * (dataWords + ptrCount) + (dataWords + ptrCount) :=
    Nat.succ_mul idx (dataWords + ptrCount)
  have hstep1 : idx * (dataWords + ptrCount) + (dataWords + ptrCount) ≤ elemCount * (dataWords + ptrCount) :=
    Eq.subst (motive := fun x => x ≤ elemCount * (dataWords + ptrCount)) hexp hmul
  have hd1 : dataWords + 1 ≤ dataWords + ptrCount := Nat.add_le_add_left hptr dataWords
  have hadd : idx * (dataWords + ptrCount) + (dataWords + 1) ≤ idx * (dataWords + ptrCount) + (dataWords + ptrCount) :=
    Nat.add_le_add_left hd1 (idx * (dataWords + ptrCount))
  have hassoc : idx * (dataWords + ptrCount) + dataWords + 1 = idx * (dataWords + ptrCount) + (dataWords + 1) :=
    Nat.add_assoc (idx * (dataWords + ptrCount)) dataWords 1
  exact Nat.le_trans (Eq.subst (motive := fun x => x ≤ idx * (dataWords + ptrCount) + (dataWords + ptrCount)) hassoc.symm hadd) hstep1

/-- Helper: extracting `sliceInBounds` containment for a composite list payload `[baseWord, baseWord + 1 + wordCount)`. -/
theorem cp_composite_slice_in_bounds (segWords baseWord wordCount : Nat)
    (h : sliceInBounds baseWord (1 + wordCount) segWords = true) :
    baseWord + 1 + wordCount ≤ segWords := by
  have hs : baseWord + (1 + wordCount) ≤ segWords :=
    (sliceInBounds_sound baseWord (1 + wordCount) segWords h).2.2
  have ha : baseWord + (1 + wordCount) = baseWord + 1 + wordCount := (Nat.add_assoc baseWord 1 wordCount).symm
  exact Eq.subst (motive := fun x => x ≤ segWords) ha hs

/-- `H1` (`CVE-2022-46149` & `GHSA-4595-5542-72c5` `7b67df79`): Clean composite pointer-list
    access satisfies `CompositePtrListSpec`. -/
theorem cpListPtrAccessClean_sound : CompositePtrListSpec cpListPtrAccessClean := by
  intro segWords baseWord wordCount elemCount dataWords ptrCount idx ptrWord h
  unfold cpListPtrAccessClean at h
  dsimp only at h
  cases hc : (decide (0 < ptrCount) && decide (idx < elemCount) &&
              decide (elemCount * (dataWords + ptrCount) ≤ wordCount) &&
              sliceInBounds baseWord (1 + wordCount) segWords)
  · rw [hc] at h; cases h
  · rw [hc] at h
    have hptr_eq : baseWord + 1 + idx * (dataWords + ptrCount) + dataWords = ptrWord := by
      cases h; rfl
    have h123 : (decide (0 < ptrCount) && decide (idx < elemCount) &&
        decide (elemCount * (dataWords + ptrCount) ≤ wordCount)) = true := bool_and_left hc
    have hslice_b : sliceInBounds baseWord (1 + wordCount) segWords = true := bool_and_right hc
    have h12 : (decide (0 < ptrCount) && decide (idx < elemCount)) = true := bool_and_left h123
    have hwc : elemCount * (dataWords + ptrCount) ≤ wordCount := of_decide_eq_true (bool_and_right h123)
    have hptr : 0 < ptrCount := of_decide_eq_true (bool_and_left h12)
    have hidx : idx < elemCount := of_decide_eq_true (bool_and_right h12)
    have hseg : baseWord + 1 + wordCount ≤ segWords := cp_composite_slice_in_bounds segWords baseWord wordCount hslice_b
    have helem : idx * (dataWords + ptrCount) + dataWords + 1 ≤ elemCount * (dataWords + ptrCount) :=
      cp_composite_elem_ptr_in_payload elemCount dataWords ptrCount idx hptr hidx
    have hpay0 : idx * (dataWords + ptrCount) + dataWords + 1 ≤ wordCount := Nat.le_trans helem hwc
    have hpay1 : baseWord + 1 + (idx * (dataWords + ptrCount) + dataWords + 1) ≤ baseWord + 1 + wordCount :=
      Nat.add_le_add_left hpay0 (baseWord + 1)
    have hreassoc : baseWord + 1 + (idx * (dataWords + ptrCount) + dataWords + 1) =
        baseWord + 1 + idx * (dataWords + ptrCount) + dataWords + 1 := by
      rw [← Nat.add_assoc (baseWord + 1) (idx * (dataWords + ptrCount) + dataWords) 1,
          ← Nat.add_assoc (baseWord + 1) (idx * (dataWords + ptrCount)) dataWords]
    have hpay : ptrWord + 1 ≤ baseWord + 1 + wordCount := by
      rw [← hptr_eq]
      exact Eq.subst (motive := fun x => x ≤ baseWord + 1 + wordCount) hreassoc hpay1
    have hseg_ptr : ptrWord + 1 ≤ segWords := Nat.le_trans hpay hseg
    exact ⟨hptr, hidx, hwc, hseg, hptr_eq.symm, hpay, hseg_ptr⟩

/-- `H1` corollary: byte-level subwindow `[ptrWord * 8, ptrWord * 8 + 8)` lies inside `[0, segWords * 8)`. -/
theorem cpListPtrAccessClean_byte_subwindow (segWords baseWord wordCount elemCount dataWords ptrCount idx ptrWord : Nat)
    (h : cpListPtrAccessClean segWords baseWord wordCount elemCount dataWords ptrCount idx = some ptrWord) :
    ptrWord * 8 + 8 ≤ segWords * 8 := by
  have hs := cpListPtrAccessClean_sound segWords baseWord wordCount elemCount dataWords ptrCount idx ptrWord h
  have hmul : (ptrWord + 1) * 8 ≤ segWords * 8 := Nat.mul_le_mul_right 8 hs.2.2.2.2.2.2
  have hexp : (ptrWord + 1) * 8 = ptrWord * 8 + 8 := Nat.succ_mul ptrWord 8
  exact Eq.subst (motive := fun x => x ≤ segWords * 8) hexp hmul

/-- Helper: subtraction-safe two-segment containment implies additive containment. -/
theorem cp_two_seg_add_le (arr hdr s0 s1 : Nat)
    (hh : hdr ≤ arr) (h0 : s0 ≤ arr - hdr) (h1 : s1 ≤ arr - hdr - s0) :
    hdr + s0 + s1 ≤ arr := by
  have ha0 : hdr + s0 ≤ arr := by
    have t := Nat.add_le_add_left h0 hdr
    have eq1 : hdr + (arr - hdr) = arr := Nat.add_sub_of_le hh
    exact Eq.subst (motive := fun x => hdr + s0 ≤ x) eq1 t
  have hsub : arr - hdr - s0 = arr - (hdr + s0) := Nat.sub_sub arr hdr s0
  have h1' : s1 ≤ arr - (hdr + s0) := Eq.subst (motive := fun x => s1 ≤ x) hsub h1
  have t2 := Nat.add_le_add_left h1' (hdr + s0)
  have eq2 : (hdr + s0) + (arr - (hdr + s0)) = arr := Nat.add_sub_of_le ha0
  exact Eq.subst (motive := fun x => hdr + s0 + s1 ≤ x) eq2 t2

/-- Helper: `segCountRaw < 511` implies `segCountRaw + 1 < POW32`, eliminating 32-bit wrap-around. -/
theorem cp_segCount_lt_pow32 (segCountRaw : Nat) (h : segCountRaw < CP_MAX_SEG_COUNT_RAW) :
    segCountRaw + 1 < POW32 := by
  have h1 : segCountRaw + 1 ≤ 511 := h
  have h2 : 511 < POW32 := by decide
  exact Nat.lt_of_le_of_lt h1 h2

/-- `H2` (`GHSA-q823-6r32-vvqx` `3c09a051` & `2026-03-12-0` `28731820`): Clean segment-table
    validation satisfies `SegmentTableBoundsSpec`. -/
theorem cpSegTableClean_sound : SegmentTableBoundsSpec cpSegTableClean := by
  intro arrayWords segCountRaw seg0Words seg1Words travLimit h
  unfold cpSegTableClean at h
  have h12345 := bool_and_left h
  have htrav : seg0Words + seg1Words ≤ travLimit := of_decide_eq_true (bool_and_right h)
  have h1234 := bool_and_left h12345
  have hu64 : seg0Words + seg1Words < POW64 := of_decide_eq_true (bool_and_right h12345)
  have h123 := bool_and_left h1234
  have hs1 : seg1Words ≤ arrayWords - ((segCountRaw + 1) / 2 + 1) - seg0Words :=
    of_decide_eq_true (bool_and_right h1234)
  have h12 := bool_and_left h123
  have hs0 : seg0Words ≤ arrayWords - ((segCountRaw + 1) / 2 + 1) :=
    of_decide_eq_true (bool_and_right h123)
  have hraw : segCountRaw < CP_MAX_SEG_COUNT_RAW := of_decide_eq_true (bool_and_left h12)
  have hhdr : (segCountRaw + 1) / 2 + 1 ≤ arrayWords := of_decide_eq_true (bool_and_right h12)
  have hlt32 : segCountRaw + 1 < POW32 := cp_segCount_lt_pow32 segCountRaw hraw
  have hmod : (segCountRaw + 1) % POW32 = segCountRaw + 1 := Nat.mod_eq_of_lt hlt32
  have hfit : (segCountRaw + 1) / 2 + 1 + seg0Words + seg1Words ≤ arrayWords :=
    cp_two_seg_add_le arrayWords ((segCountRaw + 1) / 2 + 1) seg0Words seg1Words hhdr hs0 hs1
  exact ⟨hraw, hmod, hfit, htrav, hu64⟩

/-- `H2` corollary: `FlatArrayMessageReader` first-segment slice fits inside `arrayWords`. -/
theorem cpSegTableClean_prefix_partition (arrayWords segCountRaw seg0Words seg1Words travLimit : Nat)
    (h : cpSegTableClean arrayWords segCountRaw seg0Words seg1Words travLimit = true) :
    ((segCountRaw + 1) / 2 + 1) + seg0Words ≤ arrayWords := by
  have hs := cpSegTableClean_sound arrayWords segCountRaw seg0Words seg1Words travLimit h
  exact Nat.le_trans (Nat.le_add_right _ seg1Words) hs.2.2.1

/-- `M1` (`layout.c++:571-618` `WireHelpers::followFars`): Clean far & double-far landing-pad
    verification satisfies `FarLandingPadSpec`. -/
theorem cpFarLandingClean_sound : FarLandingPadSpec cpFarLandingClean := by
  intro seg1Words seg2Words padOff isDoubleFar padKind targetSegId targetOff objWords h
  unfold cpFarLandingClean at h
  have halign : (targetOff * 8) % 8 = 0 := Nat.mul_mod_left targetOff 8
  cases hd0 : decide (isDoubleFar = 0)
  · rw [hd0] at h
    cases hd1 : decide (isDoubleFar = 1)
    · rw [hd1] at h; cases h
    · rw [hd1] at h
      have h123 := bool_and_left h
      have hobj : targetOff + objWords ≤ seg2Words :=
        (sliceInBounds_sound targetOff objWords seg2Words (bool_and_right h)).2.2
      have h12 := bool_and_left h123
      have htseg : targetSegId = 2 := of_decide_eq_true (bool_and_right h123)
      have hpad2 : padOff + 2 ≤ seg1Words :=
        (sliceInBounds_sound padOff 2 seg1Words (bool_and_left h12)).2.2
      have hpk : padKind = 2 := of_decide_eq_true (bool_and_right h12)
      have his1 : isDoubleFar = 1 := of_decide_eq_true hd1
      exact ⟨halign, Or.inr ⟨his1, hpad2, hpk, htseg, hobj⟩⟩
  · rw [hd0] at h
    have h123 := bool_and_left h
    have hobj : targetOff + objWords ≤ seg1Words :=
      (sliceInBounds_sound targetOff objWords seg1Words (bool_and_right h)).2.2
    have h12 := bool_and_left h123
    have hpk : padKind < 2 := of_decide_eq_true (bool_and_right h123)
    have htseg : targetSegId = 1 := of_decide_eq_true (bool_and_left h12)
    have hpad1 : padOff + 1 ≤ seg1Words :=
      (sliceInBounds_sound padOff 1 seg1Words (bool_and_right h12)).2.2
    have his0 : isDoubleFar = 0 := of_decide_eq_true hd0
    exact ⟨halign, Or.inl ⟨his0, hpad1, hpk, htseg, hobj⟩⟩

/-- `M1` corollary: 8-byte word alignment is preserved identically by `ConstellationCore.MemLayout.alignPad`. -/
theorem cpWordOffset_alignPad_fixed (targetOff : Nat) :
    alignPad (targetOff * 8) 8 = targetOff * 8 :=
  alignPad_of_mod_zero (targetOff * 8) 8 (by decide) (Nat.mul_mod_left targetOff 8)

/-- `M2` helper: every valid `TraverseState` satisfies `cpTraverseViol s = false`. -/
theorem cpTraverseCoreInv_no_viol (s : TraverseState)
    (hd : s.depth ≤ s.maxDepth) (hl : s.wordsRead ≤ s.readLimit) :
    cpTraverseViol s = false := by
  unfold cpTraverseViol
  have h1 : decide (s.maxDepth < s.depth) = false :=
    decide_eq_false (Nat.not_lt.mpr hd)
  have h2 : decide (s.readLimit < s.wordsRead) = false :=
    decide_eq_false (Nat.not_lt.mpr hl)
  rw [h1, h2]; rfl

/-- `M2` helper: `cpReadCost objWords` is always strictly positive (`1 ≤ cpReadCost objWords`),
    blocking zero-word amplification DoS (`2015-03-02-2-all-cpu-amplification.md`). -/
theorem cpReadCost_pos (objWords : Nat) : 1 ≤ cpReadCost objWords := by
  unfold cpReadCost
  cases h0 : decide (objWords = 0)
  · have hne : objWords ≠ 0 := of_decide_eq_false h0
    cases objWords with
    | zero => exact absurd rfl hne
    | succ k => exact Nat.succ_le_succ (Nat.zero_le k)
  · exact Nat.le_refl 1

/-- `M2` (`layout.c++` `nestingLimit = 64` & `arena.h` `ReadLimiter`): Clean operational
    traversal system satisfies `TraversalBudgetSpec` via `ConstellationCore.Protocol.inv_holds_all_reachable`. -/
theorem cpTraverseSysClean_sound (maxD lim : Nat) :
    TraversalBudgetSpec
      TraverseState.depth TraverseState.maxDepth
      TraverseState.wordsRead TraverseState.readLimit
      (cpTraverseSysClean maxD lim) := by
  intro st hreach
  refine inv_holds_all_reachable
    (cpTraverseSysClean maxD lim)
    (fun s : ObsState TraverseState =>
      s.core.depth ≤ s.core.maxDepth ∧ s.core.wordsRead ≤ s.core.readLimit ∧ s.violated = false)
    ⟨?_, ?_⟩ st hreach
  · intro s0 hinit
    have hc := hinit.1
    have hd0 : s0.core.depth ≤ s0.core.maxDepth := by rw [hc.1]; exact Nat.zero_le _
    have hw0 : s0.core.wordsRead ≤ s0.core.readLimit := by rw [hc.2.1]; exact Nat.zero_le _
    have hv : s0.violated = false := by
      rw [hinit.2]
      exact cpTraverseCoreInv_no_viol s0.core hd0 hw0
    exact ⟨hd0, hw0, hv⟩
  · intro s1 s2 hinv hstep
    rcases s1 with ⟨c1, v1⟩
    rcases s2 with ⟨c2, v2⟩
    rcases hinv with ⟨hd1, hw1, hv1⟩
    rcases hstep with ⟨hcore, hv2⟩
    cases hcore with
    | deref objWords hd hl =>
      have hnv : cpTraverseViol { c1 with depth := c1.depth + 1, wordsRead := c1.wordsRead + cpReadCost objWords } = false :=
        cpTraverseCoreInv_no_viol _ hd hl
      dsimp only at hv1 hv2
      rw [hv1, hnv] at hv2
      exact ⟨hd, hl, hv2⟩
    | leave _ =>
      have hd' : c1.depth - 1 ≤ c1.maxDepth := Nat.le_trans (Nat.sub_le c1.depth 1) hd1
      have hnv : cpTraverseViol { c1 with depth := c1.depth - 1 } = false :=
        cpTraverseCoreInv_no_viol _ hd' hw1
      dsimp only at hv1 hv2
      rw [hv1, hnv] at hv2
      exact ⟨hd', hw1, hv2⟩

/-- `M2` monotonic word-read invariant: `ReadLimiter` consumption is non-decreasing across
    every reachable step (`ConstellationCore.Protocol.EpochMono`). -/
theorem cpTraverseSysClean_words_mono (maxD lim : Nat) :
    EpochMono (cpTraverseSysClean maxD lim) (fun st => st.core.wordsRead) := by
  intro s1 s2 hstep
  rcases s1 with ⟨c1, v1⟩
  rcases s2 with ⟨c2, v2⟩
  rcases hstep with ⟨hcore, _⟩
  cases hcore with
  | deref objWords _ _ => exact Nat.le_add_right c1.wordsRead (cpReadCost objWords)
  | leave _ => exact Nat.le_refl c1.wordsRead

/-- `M2` executable admission check soundness for golden-vector parity. -/
theorem cpCheckTraverseClean_sound (depth maxDepth wordsRead objWords readLimit : Nat)
    (h : cpCheckTraverseClean depth maxDepth wordsRead objWords readLimit = true) :
    depth + 1 ≤ maxDepth ∧ wordsRead + cpReadCost objWords ≤ readLimit ∧
    1 ≤ cpReadCost objWords := by
  unfold cpCheckTraverseClean at h
  exact ⟨of_decide_eq_true (bool_and_left h),
         of_decide_eq_true (bool_and_right h),
         cpReadCost_pos objWords⟩

end CapnProtoCodeCert.Proofs.WireLayoutBounds
