import Vendor.ConstellationCoreSingle

namespace CapnProtoCodeCert.Spec.SecuritySpec

open ConstellationCore.Protocol
open ConstellationCore.BugCert
open ConstellationCore.CryptoPrim

/-- P1/H1 (`CVE-2022-46149` & `GHSA-4595-5542-72c5` `7b67df79`): Upgraded composite
    list-of-pointers access keeps `ListBuilder::asReader()` and `ListReader` aligned at the
    unshifted element base, enforces `ptrCount > 0`, and keeps every accessed pointer word
    strictly inside both the composite payload `[baseWord + 1, baseWord + 1 + wordCount)` and
    the enclosing segment `[0, segWords)`. -/
def CompositePtrListSpec (chk : Nat → Nat → Nat → Nat → Nat → Nat → Nat → Option Nat) : Prop :=
  ∀ segWords baseWord wordCount elemCount dataWords ptrCount idx ptrWord : Nat,
    chk segWords baseWord wordCount elemCount dataWords ptrCount idx = some ptrWord →
    0 < ptrCount ∧
    idx < elemCount ∧
    elemCount * (dataWords + ptrCount) ≤ wordCount ∧
    baseWord + 1 + wordCount ≤ segWords ∧
    ptrWord = baseWord + 1 + idx * (dataWords + ptrCount) + dataWords ∧
    ptrWord + 1 ≤ baseWord + 1 + wordCount ∧
    ptrWord + 1 ≤ segWords

/-- P1/H2 (`GHSA-q823-6r32-vvqx` `3c09a051` & `2026-03-12-0` `28731820`): Segment table
    decoding rejects 32-bit `segmentCount = segCountRaw + 1` overflow (`segCountRaw < 511`),
    checks subtraction-safe segment bounds, and bounds 64-bit `totalWords` by `travLimit`
    without modulo-`2^32` wrap-around. -/
def SegmentTableBoundsSpec (chk : Nat → Nat → Nat → Nat → Nat → Bool) : Prop :=
  ∀ arrayWords segCountRaw seg0Words seg1Words travLimit : Nat,
    chk arrayWords segCountRaw seg0Words seg1Words travLimit = true →
    segCountRaw < 511 ∧
    (segCountRaw + 1) % POW32 = segCountRaw + 1 ∧
    (segCountRaw + 1) / 2 + 1 + seg0Words + seg1Words ≤ arrayWords ∧
    seg0Words + seg1Words ≤ travLimit ∧
    seg0Words + seg1Words < POW64

/-- P1/M1 (Mutant, `layout.c++:571-618` `followFars`): Far and double-far landing pads resolve
    a valid segment (`targetSegId = 1` single-far, `2` double-far), stay inside their target
    segments (`1` word single-far, `2` words double-far), enforce landing-pad kind consistency,
    keep the dereferenced object span in bounds, and preserve 8-byte alignment. -/
def FarLandingPadSpec (chk : Nat → Nat → Nat → Nat → Nat → Nat → Nat → Nat → Bool) : Prop :=
  ∀ seg1Words seg2Words padOff isDoubleFar padKind targetSegId targetOff objWords : Nat,
    chk seg1Words seg2Words padOff isDoubleFar padKind targetSegId targetOff objWords = true →
    (targetOff * 8) % 8 = 0 ∧
    ((isDoubleFar = 0 ∧ padOff + 1 ≤ seg1Words ∧ padKind < 2 ∧ targetSegId = 1 ∧
      targetOff + objWords ≤ seg1Words) ∨
     (isDoubleFar = 1 ∧ padOff + 2 ≤ seg1Words ∧ padKind = 2 ∧ targetSegId = 2 ∧
      targetOff + objWords ≤ seg2Words))

/-- P1/M2 (Mutant, `layout.c++` `nestingLimit` & `arena.h` `ReadLimiter`): Operational
    traversal reachability enforces `depth ≤ maxDepth` (default `64`), `wordsRead ≤ readLimit`,
    and never latches a traversal violation. -/
def TraversalBudgetSpec {S : Type} (depthOf maxDepthOf wordsOf limitOf : S → Nat)
    (sys : TransSys (ObsState S)) : Prop :=
  ∀ st : ObsState S, Reachable sys st →
    depthOf st.core ≤ maxDepthOf st.core ∧
    wordsOf st.core ≤ limitOf st.core ∧
    st.violated = false

/-- P2/H3 (`GHSA-4595-5542-72c5` `3fb511f2`, `schema-loader.c++`): Group scope identity
    requires non-zero non-self `parentId`, unique parent binding, exact `scopeId = parentId`
    on loaded group nodes, and transitive size dominance up to the owning top-level struct. -/
def SchemaGroupScopeSpec
    (chkRef : Nat → Nat → Nat → Nat → Nat → Nat → Nat → Bool)
    (chkSize : Nat → Nat → Nat → Nat → Nat → Nat → Bool) : Prop :=
  (∀ parentId groupId recordedParent isLoaded isStruct isGroup nodeScopeId : Nat,
    chkRef parentId groupId recordedParent isLoaded isStruct isGroup nodeScopeId = true →
    parentId ≠ 0 ∧ groupId ≠ parentId ∧
    (recordedParent = 0 ∨ recordedParent = parentId) ∧
    (isLoaded = 0 ∨ (isStruct = 1 ∧ isGroup = 1 ∧ nodeScopeId = parentId))) ∧
  (∀ rootData rootPtrs midData midPtrs leafData leafPtrs : Nat,
    chkSize rootData rootPtrs midData midPtrs leafData leafPtrs = true →
    leafData ≤ rootData ∧ leafPtrs ≤ rootPtrs)

/-- P2/H4 (`GHSA-q823-6r32-vvqx` `7eb41479` & `691582b5`, `schema-loader.c++`): Struct
    schema validation enforces 64-bit non-wrapping discriminant and slot offsets plus strict
    `nonDiscPos < fieldsCount` indexing into `membersByDiscriminant`. -/
def SchemaSlotOffsetSpec (chk : Nat → Nat → Nat → Nat → Nat → Nat → Nat → Nat → Nat → Bool) : Prop :=
  ∀ dataWords ptrCount discCount discOffset nonDiscPos fieldsCount fieldBits isPtr slotOffset : Nat,
    chk dataWords ptrCount discCount discOffset nonDiscPos fieldsCount fieldBits isPtr slotOffset = true →
    nonDiscPos < fieldsCount ∧
    (discCount = 0 ∨ (2 ≤ discCount ∧ discCount ≤ fieldsCount ∧ (discOffset + 1) * 16 ≤ dataWords * 64)) ∧
    fieldBits * (slotOffset + 1) ≤ dataWords * 64 ∧
    (isPtr = 0 ∨ slotOffset + 1 ≤ ptrCount)

/-- Unbounded exact base-16 positional value of an ASCII hex byte list (for `HttpChunkHexSpec`). -/
def hexByteVal (b : Nat) : Option Nat :=
  if decide (48 ≤ b) && decide (b ≤ 57) then some (b - 48)
  else if decide (97 ≤ b) && decide (b ≤ 102) then some (b - 87)
  else if decide (65 ≤ b) && decide (b ≤ 70) then some (b - 55)
  else none

def hexExactNat : List Nat → Nat → Option Nat
  | [], acc => some acc
  | b :: rest, acc =>
    match hexByteVal b with
    | none => none
    | some d => hexExactNat rest (acc * 16 + d)

/-- P3/H5 (`CVE-2026-32240` `2744b3c0`, `kj/compat/http.c++`): Accepted HTTP chunk-size hex
    strings are non-empty, consist exclusively of ASCII hex digits, equal their exact unbounded
    base-16 value, and evaluate strictly below `2^64` with zero modulo-`2^64` wrap-around. -/
def HttpChunkHexSpec (parse : List Nat → Option Nat) : Prop :=
  ∀ (bs : List Nat) (v : Nat),
    parse bs = some v →
    bs ≠ [] ∧
    hexExactNat bs 0 = some v ∧
    v < POW64 ∧
    v % POW64 = v

/-- P3/H6 (`CVE-2026-32239` `2744b3c0` & `GHSA-q823-6r32-vvqx` `69a58715`/`08ddc350`):
    Accepted `Content-Length` byte strings are non-empty, start with ASCII `'0'..'9'` (never
    `'-'` or whitespace), and contain only ASCII decimal digits; accepted HTTP headers forbid
    whitespace before `':'`, CR/LF injection, and obsolete line folding. -/
def HttpContentHeaderSpec
    (chkCl : List Nat → Bool)
    (chkHdr : List Nat → Nat → Bool → Bool) : Prop :=
  (∀ bs : List Nat, chkCl bs = true →
    bs ≠ [] ∧ ∀ b, b ∈ bs → 48 ≤ b ∧ b ≤ 57) ∧
  (∀ (nameBytes : List Nat) (nextByte : Nat) (obsFold : Bool),
    chkHdr nameBytes nextByte obsFold = true →
    nameBytes ≠ [] ∧ nextByte = 58 ∧ obsFold = false ∧
    ∀ b, b ∈ nameBytes → b ≠ 13 ∧ b ≠ 10 ∧ b ≠ 32 ∧ b ≠ 9)

/-- P4/H7 (`CVE-2023-48230` `e7f22da9`, `GHSA-4595-5542-72c5` `d4a7e272`, & `GHSA-6gc6-qj5v-2x7h`
    `15b29e96`): Accepted WebSocket frames forbid RSV2/3, forbid RSV1 on control/continuation or
    unnegotiated links, cap control payloads at `125` bytes with `FIN = true`, and allocate the
    4-byte deflate trailer iff a final data frame will actually be decompressed. -/
def WebSocketFrameSpec
    (chk : Nat → Bool → Bool → Bool → Bool → Bool → Nat → Nat → Option (Nat × Bool)) : Prop :=
  ∀ opcode isFin rsv1 rsv23 fragComp compNeg payloadLen maxSize allocSize willDecomp,
    chk opcode isFin rsv1 rsv23 fragComp compNeg payloadLen maxSize = some (allocSize, willDecomp) →
    rsv23 = false ∧
    payloadLen ≤ maxSize ∧
    payloadLen ≤ allocSize ∧
    ((opcode ≥ 8 ∨ opcode = 0) → rsv1 = false) ∧
    (opcode ≥ 8 → isFin = true ∧ payloadLen ≤ 125 ∧ allocSize = payloadLen ∧ willDecomp = false) ∧
    (willDecomp = true → allocSize = payloadLen + 4 ∧ 4 ≤ allocSize ∧ opcode < 8 ∧ isFin = true)

/-- P4/H8 (`GHSA-6gc6-qj5v-2x7h` `96f52630`, `kj/compat/gzip.c++` & `kj/compat/http.c++`):
    zlib `uInt` chunk clamping keeps every `setInput` and `avail_out` count strictly `< 2^32`
    with zero modulo-`2^32` truncation and bounds reported decompressed bytes by both the clamped
    zlib window and `maxBytes`. -/
def ZlibChunkClampSpec
    (chkInput : Nat → Bool)
    (clamp : Nat → Nat)
    (produced : Nat → Nat → Option Nat) : Prop :=
  (∀ sz : Nat, chkInput sz = true → sz < POW32 ∧ sz % POW32 = sz) ∧
  (∀ req : Nat, clamp req < POW32 ∧ clamp req % POW32 = clamp req ∧ clamp req ≤ req) ∧
  (∀ maxBytes availOut n : Nat,
    produced maxBytes availOut = some n →
    n ≤ clamp maxBytes ∧ n ≤ maxBytes ∧ n < POW32)

/-- P5 (Anti-Goodhart Dual-TCB): Project-owned `Tier-1 ≤ 5%` (strictly excluding vendored
    `ConstellationCoreSingle.lean`) implies inclusive 5-strata `Tier-1 ≤ 5%`. -/
def AntiGoodhartDualTcbSpec (t1 ownedRest vendor : Nat) : Prop :=
  t1 * 20 ≤ t1 + ownedRest →
  t1 * 20 ≤ t1 + ownedRest + vendor

end CapnProtoCodeCert.Spec.SecuritySpec
