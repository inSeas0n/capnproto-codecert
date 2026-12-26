import Vendor.ConstellationCoreSingle

namespace CapnProtoCodeCert.Spec.WireLayoutBounds

open ConstellationCore.ByteSec
open ConstellationCore.CryptoPrim
open ConstellationCore.MemLayout
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Default Cap'n Proto `ReaderOptions::nestingLimit` (`capnp/message.h:76`). -/
def CP_DEFAULT_NESTING_LIMIT : Nat := 64

/-- Default Cap'n Proto `ReaderOptions::traversalLimitInWords` (`capnp/message.h:56`: 64 MiB). -/
def CP_DEFAULT_TRAVERSAL_LIMIT : Nat := 8388608

/-- Maximum `firstWord[0]` raw value (`segmentCount - 1 < 511` -> max 511/512 segments, `serialize.c++:193`). -/
def CP_MAX_SEG_COUNT_RAW : Nat := 511

/-- Clean `H1` (`CVE-2022-46149` `25d34c67` & `GHSA-4595-5542-72c5` `7b67df79`):
    Composite list-of-pointers validation (`layout.c++:2310-2375`, `layout.c++:1335`,
    `layout.h:1200,1227`). Keeps `ptr` at element-0 base (`baseWord + 1`) in both
    `ListReader` and `ListBuilder`, applying `dataWords` once inside `getPointerElement(idx)`. -/
def cpListPtrAccessClean (segWords baseWord wordCount elemCount dataWords ptrCount idx : Nat) : Option Nat :=
  let step := dataWords + ptrCount
  if decide (0 < ptrCount) &&
     decide (idx < elemCount) &&
     decide (elemCount * step ≤ wordCount) &&
     sliceInBounds baseWord (1 + wordCount) segWords then
    some (baseWord + 1 + idx * step + dataWords)
  else
    none

/-- Reverted `H1` (`7b67df79` pre-fix): `ListBuilder` pre-shifts `ptr += dataWords` on
    creation and `asReader().getPointerElement(idx)` adds `dataWords` a second time, causing
    an out-of-bounds read past `baseWord + 1 + wordCount` and `segWords`. -/
def cpListPtrAccessReverted (segWords baseWord wordCount elemCount dataWords ptrCount idx : Nat) : Option Nat :=
  let step := dataWords + ptrCount
  if decide (0 < ptrCount) &&
     decide (idx < elemCount) &&
     decide (elemCount * step ≤ wordCount) &&
     sliceInBounds baseWord (1 + wordCount) segWords then
    some (baseWord + 1 + idx * step + dataWords + dataWords)
  else
    none

/-- Clean `H2` (`GHSA-q823-6r32-vvqx` `3c09a051` & `2026-03-12-0` `28731820`):
    Segment table count/size validation (`serialize.c++:41-80, 183-220`).
    Checks `segCountRaw < 511`, subtraction-safe segment fits, and 64-bit `totalWords ≤ travLimit`. -/
def cpSegTableClean (arrayWords segCountRaw seg0Words seg1Words travLimit : Nat) : Bool :=
  let segCount := segCountRaw + 1
  let headerWords := segCount / 2 + 1
  decide (segCountRaw < CP_MAX_SEG_COUNT_RAW) &&
  decide (headerWords ≤ arrayWords) &&
  decide (seg0Words ≤ arrayWords - headerWords) &&
  decide (seg1Words ≤ arrayWords - headerWords - seg0Words) &&
  decide (seg0Words + seg1Words < POW64) &&
  decide (seg0Words + seg1Words ≤ travLimit)

/-- Reverted `H2` (`3c09a051` + `28731820` pre-fix): omits `segCount != 0` (`segCountRaw < 511`)
    and wraps `totalWords = (seg0Words + seg1Words) % 2^32` (32-bit `size_t` overflow) before
    checking against `travLimit`. -/
def cpSegTableReverted (arrayWords segCountRaw seg0Words seg1Words travLimit : Nat) : Bool :=
  let segCount32 := (segCountRaw + 1) % POW32
  let headerWords := segCount32 / 2 + 1
  let total32 := (seg0Words + seg1Words) % POW32
  decide (headerWords ≤ arrayWords) &&
  decide (total32 ≤ arrayWords - headerWords) &&
  decide (total32 ≤ travLimit)

/-- Clean `M1` (`layout.c++:571-618` `WireHelpers::followFars` + `boundsCheck`):
    Single-far (`isDoubleFar = 0`) validates valid landing segment (`targetSegId = 1`), 1-word
    landing pad, non-far pad kind (`< 2`), and object bounds in `seg1Words`; double-far
    (`isDoubleFar = 1`) validates 2-word landing pad in `seg1Words`, `pad->kind() == FAR`
    (`padKind = 2`), valid target segment (`targetSegId = 2`), and object bounds in `seg2Words`.
    Matches exact upstream `v1.6.1` `followFars` semantics (all word offsets 8-byte aligned). -/
def cpFarLandingClean (seg1Words seg2Words padOff isDoubleFar padKind targetSegId targetOff objWords : Nat) : Bool :=
  if decide (isDoubleFar = 0) then
    decide (targetSegId = 1) &&
    sliceInBounds padOff 1 seg1Words &&
    decide (padKind < 2) &&
    sliceInBounds targetOff objWords seg1Words
  else if decide (isDoubleFar = 1) then
    sliceInBounds padOff 2 seg1Words &&
    decide (padKind = 2) &&
    decide (targetSegId = 2) &&
    sliceInBounds targetOff objWords seg2Words
  else
    false

/-- Mutant `M1`: weakens double-far landing-pad bounds check from `2` words to `1` word
    (`padOff + 1 ≤ seg1Words`), permitting `pad + 1` tag read past `seg1Words`. -/
def cpFarLandingMutant (seg1Words seg2Words padOff isDoubleFar padKind targetSegId targetOff objWords : Nat) : Bool :=
  if decide (isDoubleFar = 0) then
    decide (targetSegId = 1) &&
    sliceInBounds padOff 1 seg1Words &&
    decide (padKind < 2) &&
    sliceInBounds targetOff objWords seg1Words
  else if decide (isDoubleFar = 1) then
    sliceInBounds padOff 1 seg1Words &&
    decide (padKind = 2) &&
    decide (targetSegId = 2) &&
    sliceInBounds targetOff objWords seg2Words
  else
    false

/-- Operational traversal state mirroring `nestingLimit` (`layout.c++:786,2186,2277`)
    and `ReadLimiter` (`arena.h:393-436`). -/
structure TraverseState where
  depth : Nat
  maxDepth : Nat
  wordsRead : Nat
  readLimit : Nat
deriving DecidableEq, Repr

/-- Symmetric violation observer shared identically by clean and mutant traversal systems. -/
def cpTraverseViol (s : TraverseState) : Bool :=
  decide (s.maxDepth < s.depth) || decide (s.readLimit < s.wordsRead)

/-- Initial traversal state (`depth = 0`, `wordsRead = 0`). -/
def cpTraverseInit (maxD lim : Nat) (s : TraverseState) : Prop :=
  s.depth = 0 ∧ s.wordsRead = 0 ∧ s.maxDepth = maxD ∧ s.readLimit = lim

/-- Word cost charged to `ReadLimiter`: `max 1 objWords` (zero-sized amplified objects still charge 1 word). -/
def cpReadCost (objWords : Nat) : Nat :=
  if decide (objWords = 0) then 1 else objWords

/-- Clean `M2` operational step (`nestingLimit > 0` and `ReadLimiter::canRead`). -/
inductive cpTraverseStepClean : TraverseState → TraverseState → Prop where
  | deref (s : TraverseState) (objWords : Nat)
      (hd : s.depth + 1 ≤ s.maxDepth)
      (hl : s.wordsRead + cpReadCost objWords ≤ s.readLimit) :
      cpTraverseStepClean s
        { s with depth := s.depth + 1, wordsRead := s.wordsRead + cpReadCost objWords }
  | leave (s : TraverseState) (hpos : 0 < s.depth) :
      cpTraverseStepClean s { s with depth := s.depth - 1 }

/-- Mutant `M2` operational step: drops `depth + 1 ≤ maxDepth` (`nestingLimit > 0` check). -/
inductive cpTraverseStepMutant : TraverseState → TraverseState → Prop where
  | deref (s : TraverseState) (objWords : Nat)
      (hl : s.wordsRead + cpReadCost objWords ≤ s.readLimit) :
      cpTraverseStepMutant s
        { s with depth := s.depth + 1, wordsRead := s.wordsRead + cpReadCost objWords }
  | leave (s : TraverseState) (hpos : 0 < s.depth) :
      cpTraverseStepMutant s { s with depth := s.depth - 1 }

/-- Clean `ConstellationCore.BugCert.obsSys` for `M2`. -/
def cpTraverseSysClean (maxD lim : Nat) : TransSys (ObsState TraverseState) :=
  obsSys (cpTraverseInit maxD lim) cpTraverseStepClean cpTraverseViol

/-- Mutant `ConstellationCore.BugCert.obsSys` for `M2` (identical observer `cpTraverseViol`). -/
def cpTraverseSysMutant (maxD lim : Nat) : TransSys (ObsState TraverseState) :=
  obsSys (cpTraverseInit maxD lim) cpTraverseStepMutant cpTraverseViol

/-- Executable single-step traversal admission check for golden-vector parity (`M2`). -/
def cpCheckTraverseClean (depth maxDepth wordsRead objWords readLimit : Nat) : Bool :=
  decide (depth + 1 ≤ maxDepth) &&
  decide (wordsRead + cpReadCost objWords ≤ readLimit)

/-- Mutant executable single-step check dropping `depth + 1 ≤ maxDepth`. -/
def cpCheckTraverseMutant (_depth _maxDepth wordsRead objWords readLimit : Nat) : Bool :=
  decide (wordsRead + cpReadCost objWords ≤ readLimit)

end CapnProtoCodeCert.Spec.WireLayoutBounds
