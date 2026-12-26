import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.Spec.HttpFramingBounds

namespace CapnProtoCodeCert.Proofs.HttpFramingBounds

open ConstellationCore.ByteSec
open ConstellationCore.CertComb
open ConstellationCore.CryptoPrim
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.HttpFramingBounds

/-- Helper: every decoded ASCII hex digit satisfies `d < 16`. -/
theorem cpHexDigit_lt_16 (b d : Nat) (h : cpHexDigit b = some d) : d < 16 := by
  unfold cpHexDigit at h
  cases hc1 : (decide (48 ≤ b) && decide (b ≤ 57))
  · rw [hc1] at h
    cases hc2 : (decide (97 ≤ b) && decide (b ≤ 102))
    · rw [hc2] at h
      cases hc3 : (decide (65 ≤ b) && decide (b ≤ 70))
      · rw [hc3] at h; cases h
      · rw [hc3] at h
        have hlo : 65 ≤ b := of_decide_eq_true (bool_and_left hc3)
        have hhi : b ≤ 70 := of_decide_eq_true (bool_and_right hc3)
        cases h
        have h1 : b - 55 ≤ 70 - 55 := Nat.sub_le_sub_right hhi 55
        exact Nat.lt_of_le_of_lt h1 (by decide)
    · rw [hc2] at h
      have hhi : b ≤ 102 := of_decide_eq_true (bool_and_right hc2)
      cases h
      have h1 : b - 87 ≤ 102 - 87 := Nat.sub_le_sub_right hhi 87
      exact Nat.lt_of_le_of_lt h1 (by decide)
  · rw [hc1] at h
    have hhi : b ≤ 57 := of_decide_eq_true (bool_and_right hc1)
    cases h
    have h1 : b - 48 ≤ 57 - 48 := Nat.sub_le_sub_right hhi 48
    exact Nat.lt_of_le_of_lt h1 (by decide)

/-- Helper: single guarded hex-step preserves `< POW64` (`(2^64 - 1) >>> 4 = CP_HEX_CHUNK_PRE_LIMIT`). -/
theorem cpHexStep_lt_pow64 (acc d : Nat)
    (hlim : acc ≤ CP_HEX_CHUNK_PRE_LIMIT) (hd : d < 16) :
    acc * 16 + d < POW64 := by
  have hm : acc * 16 ≤ CP_HEX_CHUNK_PRE_LIMIT * 16 := Nat.mul_le_mul_right 16 hlim
  have hsum : acc * 16 + d < CP_HEX_CHUNK_PRE_LIMIT * 16 + 16 := Nat.add_lt_add_of_le_of_lt hm hd
  have heq : CP_HEX_CHUNK_PRE_LIMIT * 16 + 16 = POW64 := by decide
  exact Eq.subst (motive := fun x => acc * 16 + d < x) heq hsum

/-- Inductive invariant for `cpParseChunkHexAux`: if `acc < POW64` and parsing succeeds with `some v`,
    then `hexExactNat bs acc = some v` and `v < POW64`. -/
theorem cpParseChunkHexAux_sound :
    ∀ (bs : List Nat) (acc v : Nat),
      acc < POW64 →
      cpParseChunkHexAux bs acc = some v →
      hexExactNat bs acc = some v ∧ v < POW64
  | [], acc, v, hacc, h => by
      unfold cpParseChunkHexAux at h
      cases h
      exact ⟨rfl, hacc⟩
  | b :: rest, acc, v, _hacc, h => by
      unfold cpParseChunkHexAux at h
      cases hd : cpHexDigit b with
      | none => rw [hd] at h; cases h
      | some d =>
        rw [hd] at h
        cases hlim : decide (acc ≤ CP_HEX_CHUNK_PRE_LIMIT)
        · rw [hlim] at h; cases h
        · rw [hlim] at h
          have hstep : acc * 16 + d < POW64 :=
            cpHexStep_lt_pow64 acc d (of_decide_eq_true hlim) (cpHexDigit_lt_16 b d hd)
          have hrec := cpParseChunkHexAux_sound rest (acc * 16 + d) v hstep h
          have hbv : hexByteVal b = some d := hd
          refine ⟨?_, hrec.2⟩
          unfold hexExactNat
          rw [hbv]
          exact hrec.1

/-- `H5` (`CVE-2026-32240` `2744b3c0`, `kj/compat/http.c++:1456-1476`): Clean HTTP hex
    chunk-size parser satisfies `HttpChunkHexSpec` (non-empty, exact base-16, `< 2^64`, zero wrap). -/
theorem cpParseChunkHexClean_sound : HttpChunkHexSpec cpParseChunkHexClean := by
  intro bs v h
  cases bs with
  | nil => unfold cpParseChunkHexClean at h; cases h
  | cons b rest =>
    unfold cpParseChunkHexClean at h
    have hs := cpParseChunkHexAux_sound (b :: rest) 0 v (by decide) h
    have hne : b :: rest ≠ [] := fun hc => by cases hc
    exact ⟨hne, hs.1, hs.2, Nat.mod_eq_of_lt hs.2⟩

/-- Helper: `cpAllDecDigits bs = true` implies every byte in `bs` is in `'0'..'9'` (`48..57`). -/
theorem cpAllDecDigits_sound :
    ∀ (bs : List Nat), cpAllDecDigits bs = true → ∀ b, b ∈ bs → 48 ≤ b ∧ b ≤ 57
  | [], _, _, hmem => by cases hmem
  | x :: xs, h, b, hmem => by
      unfold cpAllDecDigits at h
      have hx : cpIsDecDigit x = true := bool_and_left h
      have hxs : cpAllDecDigits xs = true := bool_and_right h
      cases hmem with
      | head _ =>
        unfold cpIsDecDigit at hx
        exact ⟨of_decide_eq_true (bool_and_left hx), of_decide_eq_true (bool_and_right hx)⟩
      | tail _ htail =>
        exact cpAllDecDigits_sound xs hxs b htail

/-- `H6` Clause 1 (`CVE-2026-32239` `2744b3c0`): Clean `Content-Length` validation enforces
    non-empty all-ASCII-digit bytes (forbidding leading `'-'` = `45`). -/
theorem cpContentLengthClean_sound (bs : List Nat) (h : cpContentLengthClean bs = true) :
    bs ≠ [] ∧ ∀ b, b ∈ bs → 48 ≤ b ∧ b ≤ 57 := by
  cases bs with
  | nil => unfold cpContentLengthClean at h; cases h
  | cons x xs =>
    unfold cpContentLengthClean at h
    have hne : x :: xs ≠ [] := fun hc => by cases hc
    have hall : cpAllDecDigits (x :: xs) = true := h
    exact ⟨hne, cpAllDecDigits_sound (x :: xs) hall⟩

/-- `H6` Clause 1 corollary: any byte string starting with `'-'` (`45`) is rejected by `cpContentLengthClean`. -/
theorem cpContentLengthClean_rejects_minus (rest : List Nat) :
    cpContentLengthClean (45 :: rest) = false := by
  unfold cpContentLengthClean cpIsDecDigit
  rfl

/-- Helper: `cpAllHeaderNameBytes bs = true` implies no CR (`13`), LF (`10`), space (`32`), or tab (`9`). -/
theorem cpAllHeaderNameBytes_sound :
    ∀ (bs : List Nat), cpAllHeaderNameBytes bs = true →
      ∀ b, b ∈ bs → b ≠ 13 ∧ b ≠ 10 ∧ b ≠ 32 ∧ b ≠ 9
  | [], _, _, hmem => by cases hmem
  | x :: xs, h, b, hmem => by
      unfold cpAllHeaderNameBytes at h
      have hx : cpIsHeaderNameByte x = true := bool_and_left h
      have hxs : cpAllHeaderNameBytes xs = true := bool_and_right h
      cases hmem with
      | head _ =>
        unfold cpIsHeaderNameByte at hx
        have h1234 := bool_and_left hx
        have h123 := bool_and_left h1234
        have h12 := bool_and_left h123
        have hge33 : 33 ≤ x := of_decide_eq_true (bool_and_left h12)
        have hne13 : x ≠ 13 := fun heq => absurd (Eq.subst heq hge33) (by decide)
        have hne10 : x ≠ 10 := fun heq => absurd (Eq.subst heq hge33) (by decide)
        have hne32 : x ≠ 32 := of_decide_eq_true (bool_and_right h1234)
        have hne9 : x ≠ 9 := of_decide_eq_true (bool_and_right hx)
        exact ⟨hne13, hne10, hne32, hne9⟩
      | tail _ htail =>
        exact cpAllHeaderNameBytes_sound xs hxs b htail

/-- `H6` Clause 2 (`GHSA-q823-6r32-vvqx` `69a58715` & `08ddc350`): Clean HTTP header line
    validation forbids empty names, CR/LF/whitespace in names, space before `':'`, and obs-fold. -/
theorem cpHeaderLineClean_sound (nameBytes : List Nat) (nextByte : Nat) (obsFold : Bool)
    (h : cpHeaderLineClean nameBytes nextByte obsFold = true) :
    nameBytes ≠ [] ∧ nextByte = 58 ∧ obsFold = false ∧
    ∀ b, b ∈ nameBytes → b ≠ 13 ∧ b ≠ 10 ∧ b ≠ 32 ∧ b ≠ 9 := by
  cases nameBytes with
  | nil => unfold cpHeaderLineClean at h; cases h
  | cons x xs =>
    unfold cpHeaderLineClean at h
    have h123 := bool_and_left h
    have hobs_b : (!obsFold) = true := bool_and_right h
    have h12 := bool_and_left h123
    have hcolon : nextByte = 58 := of_decide_eq_true (bool_and_right h123)
    have hname : cpAllHeaderNameBytes (x :: xs) = true := bool_and_left h12
    have hobs : obsFold = false := by
      cases obsFold
      · rfl
      · cases hobs_b
    have hne : x :: xs ≠ [] := fun hc => by cases hc
    exact ⟨hne, hcolon, hobs, cpAllHeaderNameBytes_sound (x :: xs) hname⟩

/-- `H6` combined Tier-1 soundness certificate (`HttpContentHeaderSpec`). -/
theorem cpHttpContentHeader_sound : HttpContentHeaderSpec cpContentLengthClean cpHeaderLineClean :=
  ⟨cpContentLengthClean_sound, cpHeaderLineClean_sound⟩

/-- `H6` corollary via `ConstellationCore.ByteSec.noCrLfInject_sound`: clean header names
    satisfy `ConstellationCore.ByteSec.noCrLfInject` (no `\r` or `\n` anywhere). -/
theorem cpHeaderLineClean_noCrLf (nameBytes : List Nat) (nextByte : Nat) (obsFold : Bool)
    (h : cpHeaderLineClean nameBytes nextByte obsFold = true) :
    ∀ b, b ∈ nameBytes → b ≠ 13 ∧ b ≠ 10 := by
  cases nameBytes with
  | nil => unfold cpHeaderLineClean at h; cases h
  | cons x xs =>
    unfold cpHeaderLineClean at h
    have h123 := bool_and_left h
    have h12 := bool_and_left h123
    have hnc : noCrLfInject (x :: xs) = true := bool_and_right h12
    exact noCrLfInject_sound (x :: xs) hnc

end CapnProtoCodeCert.Proofs.HttpFramingBounds
