import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.Spec.WebSocketZlibBounds

namespace CapnProtoCodeCert.Proofs.WebSocketZlibBounds

open ConstellationCore.CertComb
open ConstellationCore.CryptoPrim
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.WebSocketZlibBounds

/-- `H7` (`CVE-2023-48230` `e7f22da9`, `GHSA-4595-5542-72c5` `d4a7e272`, & `GHSA-6gc6-qj5v-2x7h`
    `15b29e96`, `kj/compat/http.c++:2614-2700`): Clean WebSocket frame header validation and
    buffer sizing satisfies `WebSocketFrameSpec` (zero 4-byte heap underrun and zero 4-byte
    uninitialized control-frame heap disclosure). -/
theorem cpWsFrameClean_sound : WebSocketFrameSpec cpWsFrameClean := by
  intro opcode isFin rsv1 rsv23 fragComp compNeg payloadLen maxSize allocSize willDecomp h
  unfold cpWsFrameClean at h
  dsimp only at h
  cases rsv23 with
  | true => cases h
  | false =>
    cases hd : decide (opcode < CP_WS_FIRST_CONTROL_OPCODE)
    · -- Control frame (`opcode ≥ 8`)
      rw [hd] at h
      have hge8 : opcode ≥ 8 := Nat.not_lt.mp (of_decide_eq_false hd)
      cases rsv1 with
      | true => cases h
      | false =>
        cases isFin with
        | false => cases h
        | true =>
          cases h125 : decide (CP_WS_MAX_CONTROL_LEN < payloadLen)
          · rw [h125] at h
            cases hmax : decide (maxSize < payloadLen)
            · rw [hmax] at h
              have hne1 : decide (opcode = 1) = false :=
                decide_eq_false (fun heq => absurd (Eq.subst heq hge8) (by decide))
              rw [hne1] at h
              have halloc : payloadLen = allocSize := by cases h; rfl
              have hwill : false = willDecomp := by cases h; rfl
              have hle125 : payloadLen ≤ 125 := Nat.not_lt.mp (of_decide_eq_false h125)
              have hlemax : payloadLen ≤ maxSize := Nat.not_lt.mp (of_decide_eq_false hmax)
              refine ⟨rfl, hlemax, ?_, fun _ => rfl, ?_, ?_⟩
              · rw [← halloc]; exact Nat.le_refl payloadLen
              · intro _; exact ⟨rfl, hle125, halloc.symm, hwill.symm⟩
              · intro hw; rw [← hwill] at hw; cases hw
            · rw [hmax] at h; cases h
          · rw [h125] at h; cases h
    · -- Data frame (`opcode < 8`)
      rw [hd] at h
      have hlt8 : opcode < 8 := of_decide_eq_true hd
      have hnotge8 : ¬ (opcode ≥ 8) := Nat.not_le.mpr hlt8
      cases h0 : decide (opcode = 0)
      · -- Non-continuation data frame (`1 ≤ opcode < 8`)
        rw [h0] at h
        have hne0 : opcode ≠ 0 := of_decide_eq_false h0
        have hfalse_rsv : (rsv1 && (!true || false)) = false := by cases rsv1 <;> rfl
        rw [hfalse_rsv] at h
        cases hrc : (rsv1 && !compNeg)
        · rw [hrc] at h
          cases hmax : decide (maxSize < payloadLen)
          · rw [hmax] at h
            have hlemax : payloadLen ≤ maxSize := Nat.not_lt.mp (of_decide_eq_false hmax)
            cases hres : (isFin && true && (rsv1 || fragComp))
            · rw [hres] at h
              cases htxt : (isFin && decide (opcode = 1))
              · rw [htxt] at h
                have halloc : payloadLen = allocSize := by cases h; rfl
                have hwill : false = willDecomp := by cases h; rfl
                refine ⟨rfl, hlemax, ?_, ?_, ?_, ?_⟩
                · rw [← halloc]; exact Nat.le_refl payloadLen
                · intro hor; cases hor with | inl h8 => exact absurd h8 hnotge8 | inr hz => exact absurd hz hne0
                · intro h8; exact absurd h8 hnotge8
                · intro hw; rw [← hwill] at hw; cases hw
              · rw [htxt] at h
                have halloc : payloadLen + 1 = allocSize := by cases h; rfl
                have hwill : false = willDecomp := by cases h; rfl
                refine ⟨rfl, hlemax, ?_, ?_, ?_, ?_⟩
                · rw [← halloc]; exact Nat.le_add_right payloadLen 1
                · intro hor; cases hor with | inl h8 => exact absurd h8 hnotge8 | inr hz => exact absurd hz hne0
                · intro h8; exact absurd h8 hnotge8
                · intro hw; rw [← hwill] at hw; cases hw
            · rw [hres] at h
              have halloc : payloadLen + 4 = allocSize := by cases h; rfl
              have hwill : true = willDecomp := by cases h; rfl
              have hfin : isFin = true := bool_and_left (bool_and_left hres)
              refine ⟨rfl, hlemax, ?_, ?_, ?_, ?_⟩
              · rw [← halloc]; exact Nat.le_add_right payloadLen 4
              · intro hor; cases hor with | inl h8 => exact absurd h8 hnotge8 | inr hz => exact absurd hz hne0
              · intro h8; exact absurd h8 hnotge8
              · intro _; exact ⟨halloc.symm, by rw [← halloc]; exact Nat.le_add_left 4 payloadLen, hlt8, hfin⟩
          · rw [hmax] at h; cases h
        · rw [hrc] at h; cases h
      · -- Continuation frame (`opcode = 0`)
        rw [h0] at h
        have heq0 : opcode = 0 := of_decide_eq_true h0
        cases rsv1 with
        | true => cases h
        | false =>
          cases hmax : decide (maxSize < payloadLen)
          · rw [hmax] at h
            have hlemax : payloadLen ≤ maxSize := Nat.not_lt.mp (of_decide_eq_false hmax)
            have hne1 : decide (opcode = 1) = false := by rw [heq0]; rfl
            rw [hne1, Bool.and_false] at h
            cases hres : (isFin && true && (false || fragComp))
            · rw [hres] at h
              have halloc : payloadLen = allocSize := by cases h; rfl
              have hwill : false = willDecomp := by cases h; rfl
              refine ⟨rfl, hlemax, ?_, fun _ => rfl, ?_, ?_⟩
              · rw [← halloc]; exact Nat.le_refl payloadLen
              · intro h8; exact absurd h8 hnotge8
              · intro hw; rw [← hwill] at hw; cases hw
            · rw [hres] at h
              have halloc : payloadLen + 4 = allocSize := by cases h; rfl
              have hwill : true = willDecomp := by cases h; rfl
              have hfin : isFin = true := bool_and_left (bool_and_left hres)
              refine ⟨rfl, hlemax, ?_, fun _ => rfl, ?_, ?_⟩
              · rw [← halloc]; exact Nat.le_add_right payloadLen 4
              · intro h8; exact absurd h8 hnotge8
              · intro _; exact ⟨halloc.symm, by rw [← halloc]; exact Nat.le_add_left 4 payloadLen, hlt8, hfin⟩
          · rw [hmax] at h; cases h

/-- `H7` corollary: interleaved Ping (`opcode = 9`) during a fragmented compressed data message
    (`fragComp = true`) NEVER allocates the 4-byte deflate trailer (`allocSize = payloadLen`). -/
theorem cpWsInterleavedPing_no_overalloc (payloadLen maxSize : Nat)
    (h125 : payloadLen ≤ 125) (hmax : payloadLen ≤ maxSize) :
    cpWsFrameClean 9 true false false true true payloadLen maxSize = some (payloadLen, false) := by
  unfold cpWsFrameClean CP_WS_FIRST_CONTROL_OPCODE CP_WS_MAX_CONTROL_LEN
  have hlt125 : decide (125 < payloadLen) = false := decide_eq_false (Nat.not_lt.mpr h125)
  have hltmax : decide (maxSize < payloadLen) = false := decide_eq_false (Nat.not_lt.mpr hmax)
  dsimp only
  rw [hlt125, hltmax]
  rfl

/-- `H8` Clause 1 (`GHSA-6gc6-qj5v-2x7h` `96f52630`, `kj/compat/gzip.c++:58`):
    `GzipOutputContext::setInput` enforces `size < 2^32` with zero modulo-`2^32` truncation. -/
theorem cpZlibSetInputClean_sound (sz : Nat) (h : cpZlibSetInputClean sz = true) :
    sz < POW32 ∧ sz % POW32 = sz := by
  unfold cpZlibSetInputClean at h
  have hle : sz ≤ CP_MAX_ZLIB_CHUNK := of_decide_eq_true h
  have hlt : sz < POW32 := Nat.lt_of_le_of_lt hle (by decide)
  exact ⟨hlt, Nat.mod_eq_of_lt hlt⟩

/-- `H8` Clause 2 (`96f52630`, `kj/compat/gzip.c++:126`):
    `cpZlibClampClean` produces a strictly `< 2^32`, non-truncating chunk `≤ req`. -/
theorem cpZlibClampClean_sound (req : Nat) :
    cpZlibClampClean req < POW32 ∧
    cpZlibClampClean req % POW32 = cpZlibClampClean req ∧
    cpZlibClampClean req ≤ req := by
  unfold cpZlibClampClean
  cases h : decide (req ≤ CP_MAX_ZLIB_CHUNK)
  · have hgt : CP_MAX_ZLIB_CHUNK < req := Nat.lt_of_not_ge (of_decide_eq_false h)
    have hlt : CP_MAX_ZLIB_CHUNK < POW32 := by decide
    have hmod : CP_MAX_ZLIB_CHUNK % POW32 = CP_MAX_ZLIB_CHUNK := by decide
    exact ⟨hlt, hmod, Nat.le_of_lt hgt⟩
  · have hle : req ≤ CP_MAX_ZLIB_CHUNK := of_decide_eq_true h
    have hlt : req < POW32 := Nat.lt_of_le_of_lt hle (by decide)
    exact ⟨hlt, Nat.mod_eq_of_lt hlt, Nat.le_refl req⟩

/-- `H8` Clause 3 (`96f52630`, `kj/compat/gzip.c++:138`):
    `GzipInputStream::readImpl` produced byte count `n = zlibMaxBytes - avail_out` is bounded
    by both `cpZlibClampClean maxBytes` and `maxBytes`, and never exceeds `UINT_MAX`. -/
theorem cpZlibProducedClean_sound (maxBytes availOut n : Nat)
    (h : cpZlibProducedClean maxBytes availOut = some n) :
    n ≤ cpZlibClampClean maxBytes ∧ n ≤ maxBytes ∧ n < POW32 := by
  unfold cpZlibProducedClean at h
  dsimp only at h
  cases hc : decide (availOut ≤ cpZlibClampClean maxBytes)
  · rw [hc] at h; cases h
  · rw [hc] at h
    have hn : cpZlibClampClean maxBytes - availOut = n := by cases h; rfl
    rw [← hn]
    have hcl := cpZlibClampClean_sound maxBytes
    have hsub : cpZlibClampClean maxBytes - availOut ≤ cpZlibClampClean maxBytes :=
      Nat.sub_le (cpZlibClampClean maxBytes) availOut
    exact ⟨hsub, Nat.le_trans hsub hcl.2.2, Nat.lt_of_le_of_lt hsub hcl.1⟩

/-- `H8` combined Tier-1 soundness certificate (`ZlibChunkClampSpec`). -/
theorem cpZlibChunkClamp_sound :
    ZlibChunkClampSpec cpZlibSetInputClean cpZlibClampClean cpZlibProducedClean :=
  ⟨cpZlibSetInputClean_sound, cpZlibClampClean_sound, cpZlibProducedClean_sound⟩

/-- `H8` chunk-loop progress & conservation theorem: for any positive remaining size `rem > 0`,
    `cpZlibClampClean rem > 0` and `cpZlibClampClean rem + (rem - cpZlibClampClean rem) = rem`. -/
theorem cpZlibChunk_progress_and_conservation (rem : Nat) (hpos : 0 < rem) :
    0 < cpZlibClampClean rem ∧
    rem - cpZlibClampClean rem < rem ∧
    cpZlibClampClean rem + (rem - cpZlibClampClean rem) = rem := by
  have hle : cpZlibClampClean rem ≤ rem := (cpZlibClampClean_sound rem).2.2
  have hcpos : 0 < cpZlibClampClean rem := by
    unfold cpZlibClampClean
    cases hc : decide (rem ≤ CP_MAX_ZLIB_CHUNK)
    · have h1 : 0 < CP_MAX_ZLIB_CHUNK := by decide
      exact h1
    · exact hpos
  exact ⟨hcpos, Nat.sub_lt hpos hcpos, Nat.add_sub_of_le hle⟩

end CapnProtoCodeCert.Proofs.WebSocketZlibBounds
