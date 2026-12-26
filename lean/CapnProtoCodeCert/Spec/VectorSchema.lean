import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.WireLayoutBounds
import CapnProtoCodeCert.Spec.SchemaLoaderBounds
import CapnProtoCodeCert.Spec.HttpFramingBounds
import CapnProtoCodeCert.Spec.WebSocketZlibBounds

namespace CapnProtoCodeCert.Spec.VectorSchema

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.WireLayoutBounds
open CapnProtoCodeCert.Spec.SchemaLoaderBounds
open CapnProtoCodeCert.Spec.HttpFramingBounds
open CapnProtoCodeCert.Spec.WebSocketZlibBounds

/-- Canonical golden vector row shared by Pure-Init Lean and the live WSL2 C++17 ASan+UBSan oracle. -/
structure CpGoldenVector where
  vecId : String
  invariant : String
  p1 : Nat
  p2 : Nat
  p3 : Nat
  p4 : Nat
  p5 : Nat
  p6 : Nat
  p7 : Nat
  p8 : Nat
  p9 : Nat
  flag1 : Bool
  flag2 : Bool
  flag3 : Bool
  flag4 : Bool
  flag5 : Bool
  bytes : List Nat
  expectedAccept : Bool
deriving DecidableEq, Repr

/-- Convert a `GoldenVector` into a `ConstellationCore.BugCert.ParityRow`. -/
def toSelfParityRow (idx : Nat) (v : CpGoldenVector) : ParityRow :=
  { rowId := idx, leanAccept := v.expectedAccept, implAccept := v.expectedAccept }

def cpOptIsSome {α : Type} : Option α → Bool
  | none => false
  | some _ => true

def mkH1 (vid : String) (segWords baseWord wordCount elemCount dataWords ptrCount idx : Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "H1", p1 := segWords, p2 := baseWord, p3 := wordCount
    p4 := elemCount, p5 := dataWords, p6 := ptrCount, p7 := idx, p8 := 0, p9 := 0
    flag1 := false, flag2 := false, flag3 := false, flag4 := false, flag5 := false
    bytes := [], expectedAccept := cpOptIsSome (cpListPtrAccessClean segWords baseWord wordCount elemCount dataWords ptrCount idx) }

def mkH2 (vid : String) (arrayWords segCountRaw seg0Words seg1Words travLimit : Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "H2", p1 := arrayWords, p2 := segCountRaw, p3 := seg0Words
    p4 := seg1Words, p5 := travLimit, p6 := 0, p7 := 0, p8 := 0, p9 := 0
    flag1 := false, flag2 := false, flag3 := false, flag4 := false, flag5 := false
    bytes := [], expectedAccept := cpSegTableClean arrayWords segCountRaw seg0Words seg1Words travLimit }

def mkH3 (vid : String) (parentId groupId recordedParent isLoaded isStruct isGroup nodeScopeId : Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "H3", p1 := parentId, p2 := groupId, p3 := recordedParent
    p4 := isLoaded, p5 := isStruct, p6 := isGroup, p7 := nodeScopeId, p8 := 0, p9 := 0
    flag1 := false, flag2 := false, flag3 := false, flag4 := false, flag5 := false
    bytes := [], expectedAccept := cpGroupScopeClean parentId groupId recordedParent isLoaded isStruct isGroup nodeScopeId }

def mkH4 (vid : String) (dataWords ptrCount discCount discOffset nonDiscPos fieldsCount fieldBits isPtr slotOffset : Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "H4", p1 := dataWords, p2 := ptrCount, p3 := discCount
    p4 := discOffset, p5 := nonDiscPos, p6 := fieldsCount, p7 := fieldBits, p8 := isPtr, p9 := slotOffset
    flag1 := false, flag2 := false, flag3 := false, flag4 := false, flag5 := false
    bytes := [], expectedAccept := cpSchemaSlotClean dataWords ptrCount discCount discOffset nonDiscPos fieldsCount fieldBits isPtr slotOffset }

def mkH5 (vid : String) (bs : List Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "H5", p1 := bs.length, p2 := 0, p3 := 0
    p4 := 0, p5 := 0, p6 := 0, p7 := 0, p8 := 0, p9 := 0
    flag1 := false, flag2 := false, flag3 := false, flag4 := false, flag5 := false
    bytes := bs, expectedAccept := cpOptIsSome (cpParseChunkHexClean bs) }

def mkH6Cl (vid : String) (bs : List Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "H6", p1 := bs.length, p2 := 0, p3 := 0
    p4 := 0, p5 := 0, p6 := 0, p7 := 0, p8 := 0, p9 := 0
    flag1 := false, flag2 := false, flag3 := false, flag4 := false, flag5 := false
    bytes := bs, expectedAccept := cpContentLengthClean bs }

def mkH6Hdr (vid : String) (nameBytes : List Nat) (nextByte : Nat) (obsFold : Bool) : CpGoldenVector :=
  { vecId := vid, invariant := "H6", p1 := nextByte, p2 := nameBytes.length, p3 := 0
    p4 := 0, p5 := 0, p6 := 0, p7 := 0, p8 := 0, p9 := 0
    flag1 := true, flag2 := obsFold, flag3 := false, flag4 := false, flag5 := false
    bytes := nameBytes, expectedAccept := cpHeaderLineClean nameBytes nextByte obsFold }

def mkH7 (vid : String) (opcode : Nat) (isFin rsv1 rsv23 fragComp compNeg : Bool) (payloadLen maxSize : Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "H7", p1 := opcode, p2 := payloadLen, p3 := maxSize
    p4 := 0, p5 := 0, p6 := 0, p7 := 0, p8 := 0, p9 := 0
    flag1 := isFin, flag2 := rsv1, flag3 := rsv23, flag4 := fragComp, flag5 := compNeg
    bytes := [], expectedAccept := cpOptIsSome (cpWsFrameClean opcode isFin rsv1 rsv23 fragComp compNeg payloadLen maxSize) }

def mkH8In (vid : String) (sz : Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "H8", p1 := sz, p2 := 0, p3 := 0
    p4 := 0, p5 := 0, p6 := 0, p7 := 0, p8 := 0, p9 := 0
    flag1 := false, flag2 := false, flag3 := false, flag4 := false, flag5 := false
    bytes := [], expectedAccept := cpZlibSetInputClean sz }

def mkH8Out (vid : String) (maxBytes availOut : Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "H8", p1 := maxBytes, p2 := availOut, p3 := 0
    p4 := 0, p5 := 0, p6 := 0, p7 := 0, p8 := 0, p9 := 0
    flag1 := true, flag2 := false, flag3 := false, flag4 := false, flag5 := false
    bytes := [], expectedAccept := cpOptIsSome (cpZlibProducedClean maxBytes availOut) }

def mkM1 (vid : String) (seg1Words seg2Words padOff isDoubleFar padKind padIsDoubleFar targetOff objWords : Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "M1", p1 := seg1Words, p2 := seg2Words, p3 := padOff
    p4 := isDoubleFar, p5 := padKind, p6 := padIsDoubleFar, p7 := targetOff, p8 := objWords, p9 := 0
    flag1 := false, flag2 := false, flag3 := false, flag4 := false, flag5 := false
    bytes := [], expectedAccept := cpFarLandingClean seg1Words seg2Words padOff isDoubleFar padKind padIsDoubleFar targetOff objWords }

def mkM2 (vid : String) (depth maxDepth wordsRead objWords readLimit : Nat) : CpGoldenVector :=
  { vecId := vid, invariant := "M2", p1 := depth, p2 := maxDepth, p3 := wordsRead
    p4 := objWords, p5 := readLimit, p6 := 0, p7 := 0, p8 := 0, p9 := 0
    flag1 := false, flag2 := false, flag3 := false, flag4 := false, flag5 := false
    bytes := [], expectedAccept := cpCheckTraverseClean depth maxDepth wordsRead objWords readLimit }

/-- H1: 20 vectors (10 accept + 10 reject) for `CVE-2022-46149` / `7b67df79` composite pointer lists. -/
def h1Vectors : List CpGoldenVector :=
  [ mkH1 "H1_ACC_01" 8 0 6 2 2 1 0,
    mkH1 "H1_ACC_02" 8 0 6 2 2 1 1,
    mkH1 "H1_ACC_03" 16 0 12 3 3 1 2,
    mkH1 "H1_ACC_04" 16 1 10 2 1 4 1,
    mkH1 "H1_ACC_05" 24 0 20 4 4 1 3,
    mkH1 "H1_ACC_06" 12 2 9 3 1 2 0,
    mkH1 "H1_ACC_07" 32 0 24 4 5 1 3,
    mkH1 "H1_ACC_08" 20 0 15 5 2 1 4,
    mkH1 "H1_ACC_09" 10 0 8 4 0 2 3,
    mkH1 "H1_ACC_10" 18 1 16 2 7 1 1,
    mkH1 "H1_REJ_01" 8 0 6 2 2 0 0,
    mkH1 "H1_REJ_02" 8 0 6 2 2 1 2,
    mkH1 "H1_REJ_03" 8 0 5 2 2 1 1,
    mkH1 "H1_REJ_04" 6 0 6 2 2 1 0,
    mkH1 "H1_REJ_05" 10 4 6 2 2 1 1,
    mkH1 "H1_REJ_06" 16 0 10 4 2 1 0,
    mkH1 "H1_REJ_07" 12 0 8 0 2 1 0,
    mkH1 "H1_REJ_08" 12 0 8 2 4 0 1,
    mkH1 "H1_REJ_09" 10 5 5 1 4 1 0,
    mkH1 "H1_REJ_10" 4 0 4 2 1 1 0 ]

/-- H2: 20 vectors (10 accept + 10 reject) for `3c09a051` + `28731820` segment table bounds. -/
def h2Vectors : List CpGoldenVector :=
  [ mkH2 "H2_ACC_01" 10 0 4 0 1024,
    mkH2 "H2_ACC_02" 16 1 4 4 1024,
    mkH2 "H2_ACC_03" 32 1 10 10 64,
    mkH2 "H2_ACC_04" 64 0 32 0 32,
    mkH2 "H2_ACC_05" 20 1 8 8 16,
    mkH2 "H2_ACC_06" 12 0 1 0 8,
    mkH2 "H2_ACC_07" 24 2 6 6 100,
    mkH2 "H2_ACC_08" 50 3 20 20 40,
    mkH2 "H2_ACC_09" 100 0 64 0 8388608,
    mkH2 "H2_ACC_10" 10 1 2 2 4,
    mkH2 "H2_REJ_01" 16 1 2147483649 2147483648 1024,
    mkH2 "H2_REJ_02" 4 4294967295 0 0 1024,
    mkH2 "H2_REJ_03" 600 511 1 0 1024,
    mkH2 "H2_REJ_04" 600 512 1 0 1024,
    mkH2 "H2_REJ_05" 10 0 10 0 1024,
    mkH2 "H2_REJ_06" 10 1 6 5 1024,
    mkH2 "H2_REJ_07" 32 1 10 10 15,
    mkH2 "H2_REJ_08" 0 0 0 0 1024,
    mkH2 "H2_REJ_09" 1 1 0 0 1024,
    mkH2 "H2_REJ_10" 20 0 16 0 8 ]

/-- H3: 20 vectors (10 accept + 10 reject) for `GHSA-4595-5542-72c5` (`3fb511f2`) SchemaLoader group scope. -/
def h3Vectors : List CpGoldenVector :=
  [ mkH3 "H3_ACC_01" 10 30 0 0 0 0 0,
    mkH3 "H3_ACC_02" 10 30 10 0 0 0 0,
    mkH3 "H3_ACC_03" 10 30 0 1 1 1 10,
    mkH3 "H3_ACC_04" 10 30 10 1 1 1 10,
    mkH3 "H3_ACC_05" 100 200 100 1 1 1 100,
    mkH3 "H3_ACC_06" 42 99 0 1 1 1 42,
    mkH3 "H3_ACC_07" 7 8 7 1 1 1 7,
    mkH3 "H3_ACC_08" 500 501 0 0 0 0 0,
    mkH3 "H3_ACC_09" 1000 2000 1000 1 1 1 1000,
    mkH3 "H3_ACC_10" 77 88 0 1 1 1 77,
    mkH3 "H3_REJ_01" 10 30 20 1 1 1 20,
    mkH3 "H3_REJ_02" 0 30 0 0 0 0 0,
    mkH3 "H3_REJ_03" 30 30 0 1 1 1 30,
    mkH3 "H3_REJ_04" 10 30 20 0 0 0 0,
    mkH3 "H3_REJ_05" 10 30 0 1 0 0 10,
    mkH3 "H3_REJ_06" 10 30 0 1 1 0 10,
    mkH3 "H3_REJ_07" 10 30 0 1 1 1 99,
    mkH3 "H3_REJ_08" 10 30 10 1 1 1 99,
    mkH3 "H3_REJ_09" 10 30 10 1 1 0 10,
    mkH3 "H3_REJ_10" 10 30 10 1 0 1 10 ]

/-- H4: 20 vectors (10 accept + 10 reject) for `7eb41479` & `691582b5` SchemaValidator offsets & discriminant array. -/
def h4Vectors : List CpGoldenVector :=
  [ mkH4 "H4_ACC_01" 1 0 0 0 0 1 64 0 0,
    mkH4 "H4_ACC_02" 2 1 0 0 0 1 64 0 1,
    mkH4 "H4_ACC_03" 2 2 2 0 0 3 32 0 1,
    mkH4 "H4_ACC_04" 1 2 0 0 0 2 0 1 1,
    mkH4 "H4_ACC_05" 4 4 2 15 2 3 64 0 3,
    mkH4 "H4_ACC_06" 1 0 0 0 0 1 16 0 3,
    mkH4 "H4_ACC_07" 1 0 0 0 0 1 8 0 7,
    mkH4 "H4_ACC_08" 1 0 0 0 0 1 1 0 63,
    mkH4 "H4_ACC_09" 3 1 3 11 3 4 0 1 0,
    mkH4 "H4_ACC_10" 2 0 2 7 2 3 32 0 3,
    mkH4 "H4_REJ_01" 1 0 0 0 0 1 64 0 67108863,
    mkH4 "H4_REJ_02" 1 0 0 0 2 2 64 0 0,
    mkH4 "H4_REJ_03" 1 0 2 268435455 0 2 64 0 0,
    mkH4 "H4_REJ_04" 1 0 0 0 0 1 64 0 1,
    mkH4 "H4_REJ_05" 1 1 0 0 0 1 0 1 1,
    mkH4 "H4_REJ_06" 1 0 1 0 0 2 64 0 0,
    mkH4 "H4_REJ_07" 1 0 3 0 0 2 64 0 0,
    mkH4 "H4_REJ_08" 1 0 2 4 0 2 64 0 0,
    mkH4 "H4_REJ_09" 1 0 0 0 3 2 32 0 0,
    mkH4 "H4_REJ_10" 1 0 0 0 0 1 32 0 134217727 ]

/-- H5: 20 vectors (10 accept + 10 reject) for `CVE-2026-32240` (`2744b3c0`) KJ-HTTP hex chunk sizes. -/
def h5Vectors : List CpGoldenVector :=
  [ mkH5 "H5_ACC_01" [48],
    mkH5 "H5_ACC_02" [49],
    mkH5 "H5_ACC_03" [49, 97],
    mkH5 "H5_ACC_04" [70, 70],
    mkH5 "H5_ACC_05" [49, 48, 48, 48],
    mkH5 "H5_ACC_06" [100, 101, 97, 100, 98, 101, 101, 102],
    mkH5 "H5_ACC_07" [55, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102],
    mkH5 "H5_ACC_08" [102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102],
    mkH5 "H5_ACC_09" [48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 49],
    mkH5 "H5_ACC_10" [65, 66, 67, 68, 69, 70],
    mkH5 "H5_REJ_01" [49, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48],
    mkH5 "H5_REJ_02" [49, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 53],
    mkH5 "H5_REJ_03" [102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102, 102],
    mkH5 "H5_REJ_04" [50, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48],
    mkH5 "H5_REJ_05" [],
    mkH5 "H5_REJ_06" [49, 103],
    mkH5 "H5_REJ_07" [45, 49],
    mkH5 "H5_REJ_08" [43, 49],
    mkH5 "H5_REJ_09" [32, 49],
    mkH5 "H5_REJ_10" [48, 120, 49] ]

/-- H6: 20 vectors (10 accept + 10 reject) for `CVE-2026-32239` Content-Length & `69a58715`/`08ddc350` headers. -/
def h6Vectors : List CpGoldenVector :=
  [ mkH6Cl "H6_ACC_01" [48],
    mkH6Cl "H6_ACC_02" [53],
    mkH6Cl "H6_ACC_03" [52, 50],
    mkH6Cl "H6_ACC_04" [49, 48, 50, 52],
    mkH6Cl "H6_ACC_05" [54, 53, 53, 51, 53],
    mkH6Hdr "H6_ACC_06" [72, 111, 115, 116] 58 false,
    mkH6Hdr "H6_ACC_07" [88, 45, 84, 101, 115, 116] 58 false,
    mkH6Hdr "H6_ACC_08" [67, 111, 110, 116, 101, 110, 116, 45, 76, 101, 110, 103, 116, 104] 58 false,
    mkH6Hdr "H6_ACC_09" [85, 115, 101, 114, 45, 65, 103, 101, 110, 116] 58 false,
    mkH6Hdr "H6_ACC_10" [65, 99, 99, 101, 112, 116] 58 false,
    mkH6Cl "H6_REJ_01" [45, 49],
    mkH6Cl "H6_REJ_02" [45, 52, 50],
    mkH6Cl "H6_REJ_03" [43, 53],
    mkH6Cl "H6_REJ_04" [],
    mkH6Cl "H6_REJ_05" [49, 50, 97],
    mkH6Hdr "H6_REJ_06" [72, 111, 115, 116] 32 false,
    mkH6Hdr "H6_REJ_07" [88, 45, 70, 111, 111] 58 true,
    mkH6Hdr "H6_REJ_08" [72, 111, 115, 116] 9 false,
    mkH6Hdr "H6_REJ_09" [88, 13, 10, 89] 58 false,
    mkH6Hdr "H6_REJ_10" [] 58 false ]

/-- H7: 20 vectors (10 accept + 10 reject) for `CVE-2023-48230` + `d4a7e272` + `15b29e96` WebSocket frames. -/
def h7Vectors : List CpGoldenVector :=
  [ mkH7 "H7_ACC_01" 1 true false false false false 5 1024,
    mkH7 "H7_ACC_02" 2 true false false false true 8 1024,
    mkH7 "H7_ACC_03" 2 true true false false true 16 1024,
    mkH7 "H7_ACC_04" 1 true true false false true 12 1024,
    mkH7 "H7_ACC_05" 9 true false false true true 16 1024,
    mkH7 "H7_ACC_06" 9 true false false false false 125 1024,
    mkH7 "H7_ACC_07" 10 true false false true true 4 1024,
    mkH7 "H7_ACC_08" 8 true false false false true 2 1024,
    mkH7 "H7_ACC_09" 0 true false false true true 10 1024,
    mkH7 "H7_ACC_10" 2 false true false false true 6 1024,
    mkH7 "H7_REJ_01" 9 true false false false false 126 1024,
    mkH7 "H7_REJ_02" 9 true true false false true 4 1024,
    mkH7 "H7_REJ_03" 8 true true false false true 2 1024,
    mkH7 "H7_REJ_04" 0 true true false true true 8 1024,
    mkH7 "H7_REJ_05" 9 false false false false false 4 1024,
    mkH7 "H7_REJ_06" 2 true false true false false 4 1024,
    mkH7 "H7_REJ_07" 1 true true false false false 4 1024,
    mkH7 "H7_REJ_08" 2 true false false false false 2048 1024,
    mkH7 "H7_REJ_09" 10 true false false false true 130 1024,
    mkH7 "H7_REJ_10" 8 false false false true true 2 1024 ]

/-- H8: 20 vectors (10 accept + 10 reject) for `GHSA-6gc6-qj5v-2x7h` (`96f52630`) zlib `uInt` chunk clamping. -/
def h8Vectors : List CpGoldenVector :=
  [ mkH8In "H8_ACC_01" 0,
    mkH8In "H8_ACC_02" 16,
    mkH8In "H8_ACC_03" 4096,
    mkH8In "H8_ACC_04" 65536,
    mkH8In "H8_ACC_05" 4294967295,
    mkH8Out "H8_ACC_06" 1024 1014,
    mkH8Out "H8_ACC_07" 65536 0,
    mkH8Out "H8_ACC_08" 4294967295 4294967285,
    mkH8Out "H8_ACC_09" 4294967312 4294967285,
    mkH8Out "H8_ACC_10" 8589934592 4294967200,
    mkH8In "H8_REJ_01" 4294967296,
    mkH8In "H8_REJ_02" 4294967312,
    mkH8In "H8_REJ_03" 4294967399,
    mkH8In "H8_REJ_04" 8589934592,
    mkH8In "H8_REJ_05" 10000000000,
    mkH8Out "H8_REJ_06" 1024 1025,
    mkH8Out "H8_REJ_07" 64 100,
    mkH8Out "H8_REJ_08" 4294967295 4294967296,
    mkH8Out "H8_REJ_09" 4294967312 4294967296,
    mkH8Out "H8_REJ_10" 0 1 ]

/-- M1: 20 vectors (10 accept + 10 reject) for `layout.c++:571-618` far & double-far landing pads. -/
def m1Vectors : List CpGoldenVector :=
  [ mkM1 "M1_ACC_01" 8 8 0 0 0 0 1 2,
    mkM1 "M1_ACC_02" 8 8 4 0 0 0 5 3,
    mkM1 "M1_ACC_03" 16 8 0 0 1 0 1 4,
    mkM1 "M1_ACC_04" 8 8 0 1 2 0 0 2,
    mkM1 "M1_ACC_05" 8 8 6 1 2 0 2 4,
    mkM1 "M1_ACC_06" 16 16 14 1 2 0 0 8,
    mkM1 "M1_ACC_07" 12 12 2 1 2 0 4 4,
    mkM1 "M1_ACC_08" 10 10 8 1 2 0 0 10,
    mkM1 "M1_ACC_09" 6 6 5 0 0 0 0 4,
    mkM1 "M1_ACC_10" 4 4 2 1 2 0 0 1,
    mkM1 "M1_REJ_01" 8 8 7 1 2 0 0 2,
    mkM1 "M1_REJ_02" 8 8 8 1 2 0 0 2,
    mkM1 "M1_REJ_03" 8 8 0 1 0 0 0 2,
    mkM1 "M1_REJ_04" 8 8 0 1 2 1 0 2,
    mkM1 "M1_REJ_05" 8 4 0 1 2 0 3 2,
    mkM1 "M1_REJ_06" 8 8 8 0 0 0 0 2,
    mkM1 "M1_REJ_07" 8 8 0 0 2 0 1 2,
    mkM1 "M1_REJ_08" 8 8 0 0 0 0 7 2,
    mkM1 "M1_REJ_09" 1 8 0 1 2 0 0 1,
    mkM1 "M1_REJ_10" 8 8 0 2 0 0 0 1 ]

/-- M2: 20 vectors (10 accept + 10 reject) for `nestingLimit = 64` & `ReadLimiter` traversal budget. -/
def m2Vectors : List CpGoldenVector :=
  [ mkM2 "M2_ACC_01" 0 64 0 1 100,
    mkM2 "M2_ACC_02" 1 64 10 4 100,
    mkM2 "M2_ACC_03" 63 64 0 1 100,
    mkM2 "M2_ACC_04" 0 1 0 1 1,
    mkM2 "M2_ACC_05" 5 10 50 50 100,
    mkM2 "M2_ACC_06" 0 64 0 0 1,
    mkM2 "M2_ACC_07" 31 64 100 0 101,
    mkM2 "M2_ACC_08" 15 16 1000 24 1024,
    mkM2 "M2_ACC_09" 62 64 8388600 8 8388608,
    mkM2 "M2_ACC_10" 2 4 0 2 10,
    mkM2 "M2_REJ_01" 64 64 0 1 100,
    mkM2 "M2_REJ_02" 1 1 0 1 100,
    mkM2 "M2_REJ_03" 0 0 0 1 100,
    mkM2 "M2_REJ_04" 0 64 100 1 100,
    mkM2 "M2_REJ_05" 0 64 100 0 100,
    mkM2 "M2_REJ_06" 10 64 8388608 1 8388608,
    mkM2 "M2_REJ_07" 5 5 0 2 100,
    mkM2 "M2_REJ_08" 65 64 0 1 8388608,
    mkM2 "M2_REJ_09" 0 64 50 51 100,
    mkM2 "M2_REJ_10" 2 2 10 1 20 ]

/-- All 200 golden vectors across H1..H8 and M1..M2 (100 accept + 100 reject). -/
def allGoldenVectors : List CpGoldenVector :=
  h1Vectors ++ h2Vectors ++ h3Vectors ++ h4Vectors ++ h5Vectors ++
  h6Vectors ++ h7Vectors ++ h8Vectors ++ m1Vectors ++ m2Vectors

def countAccept : List CpGoldenVector → Nat
  | [] => 0
  | v :: rest => (if v.expectedAccept then 1 else 0) + countAccept rest

def countReject : List CpGoldenVector → Nat
  | [] => 0
  | v :: rest => (if v.expectedAccept then 0 else 1) + countReject rest

private theorem cp_countAccept_append : ∀ xs ys : List CpGoldenVector,
    countAccept (xs ++ ys) = countAccept xs + countAccept ys
  | [], _ => (Nat.zero_add _).symm
  | v :: xs, ys => by
    show (if v.expectedAccept then 1 else 0) + countAccept (xs ++ ys) =
         ((if v.expectedAccept then 1 else 0) + countAccept xs) + countAccept ys
    rw [cp_countAccept_append xs ys, Nat.add_assoc]

private theorem cp_countReject_append : ∀ xs ys : List CpGoldenVector,
    countReject (xs ++ ys) = countReject xs + countReject ys
  | [], _ => (Nat.zero_add _).symm
  | v :: xs, ys => by
    show (if v.expectedAccept then 0 else 1) + countReject (xs ++ ys) =
         ((if v.expectedAccept then 0 else 1) + countReject xs) + countReject ys
    rw [cp_countReject_append xs ys, Nat.add_assoc]

private theorem cp_h1_len : h1Vectors.length = 20 := rfl
private theorem cp_h2_len : h2Vectors.length = 20 := rfl
private theorem cp_h3_len : h3Vectors.length = 20 := rfl
private theorem cp_h4_len : h4Vectors.length = 20 := rfl
private theorem cp_h5_len : h5Vectors.length = 20 := rfl
private theorem cp_h6_len : h6Vectors.length = 20 := rfl
private theorem cp_h7_len : h7Vectors.length = 20 := rfl
private theorem cp_h8_len : h8Vectors.length = 20 := rfl
private theorem cp_m1_len : m1Vectors.length = 20 := rfl
private theorem cp_m2_len : m2Vectors.length = 20 := rfl

private theorem cp_h1_acc : countAccept h1Vectors = 10 := rfl
private theorem cp_h2_acc : countAccept h2Vectors = 10 := rfl
private theorem cp_h3_acc : countAccept h3Vectors = 10 := rfl
private theorem cp_h4_acc : countAccept h4Vectors = 10 := rfl
private theorem cp_h5_acc : countAccept h5Vectors = 10 := rfl
private theorem cp_h6_acc : countAccept h6Vectors = 10 := rfl
private theorem cp_h7_acc : countAccept h7Vectors = 10 := rfl
private theorem cp_h8_acc : countAccept h8Vectors = 10 := rfl
private theorem cp_m1_acc : countAccept m1Vectors = 10 := rfl
private theorem cp_m2_acc : countAccept m2Vectors = 10 := rfl

private theorem cp_h1_rej : countReject h1Vectors = 10 := rfl
private theorem cp_h2_rej : countReject h2Vectors = 10 := rfl
private theorem cp_h3_rej : countReject h3Vectors = 10 := rfl
private theorem cp_h4_rej : countReject h4Vectors = 10 := rfl
private theorem cp_h5_rej : countReject h5Vectors = 10 := rfl
private theorem cp_h6_rej : countReject h6Vectors = 10 := rfl
private theorem cp_h7_rej : countReject h7Vectors = 10 := rfl
private theorem cp_h8_rej : countReject h8Vectors = 10 := rfl
private theorem cp_m1_rej : countReject m1Vectors = 10 := rfl
private theorem cp_m2_rej : countReject m2Vectors = 10 := rfl

/-- Exact length certificate: `allGoldenVectors.length = 200` (20 per slot × 10 slots). -/
theorem allGoldenVectors_length : allGoldenVectors.length = 200 := by
  unfold allGoldenVectors
  repeat rw [List.length_append]
  rw [cp_h1_len, cp_h2_len, cp_h3_len, cp_h4_len, cp_h5_len,
      cp_h6_len, cp_h7_len, cp_h8_len, cp_m1_len, cp_m2_len]

/-- Exact balance certificate: 100 accepted golden vectors across all 10 slots. -/
theorem allGoldenVectors_accept_count : countAccept allGoldenVectors = 100 := by
  unfold allGoldenVectors
  repeat rw [cp_countAccept_append]
  rw [cp_h1_acc, cp_h2_acc, cp_h3_acc, cp_h4_acc, cp_h5_acc,
      cp_h6_acc, cp_h7_acc, cp_h8_acc, cp_m1_acc, cp_m2_acc]

/-- Exact balance certificate: 100 rejected golden vectors across all 10 slots. -/
theorem allGoldenVectors_reject_count : countReject allGoldenVectors = 100 := by
  unfold allGoldenVectors
  repeat rw [cp_countReject_append]
  rw [cp_h1_rej, cp_h2_rej, cp_h3_rej, cp_h4_rej, cp_h5_rej,
      cp_h6_rej, cp_h7_rej, cp_h8_rej, cp_m1_rej, cp_m2_rej]

/-- Build indexed `ParityRow` list matching Lean verdicts against themselves. -/
def buildSelfParityRows : Nat → List CpGoldenVector → List ParityRow
  | _, [] => []
  | idx, v :: rest => toSelfParityRow idx v :: buildSelfParityRows (idx + 1) rest

theorem buildSelfParityRows_length : ∀ (idx : Nat) (vs : List CpGoldenVector),
    (buildSelfParityRows idx vs).length = vs.length
  | _, [] => rfl
  | idx, _ :: rest => congrArg Nat.succ (buildSelfParityRows_length (idx + 1) rest)

theorem buildSelfParityRows_allMatch : ∀ (idx : Nat) (vs : List CpGoldenVector),
    allParityMatch (buildSelfParityRows idx vs) = true
  | _, [] => rfl
  | idx, v :: rest => by
    show (parityRowOk (toSelfParityRow idx v) && allParityMatch (buildSelfParityRows (idx + 1) rest)) = true
    have hhd : parityRowOk (toSelfParityRow idx v) = true :=
      parityRowOk_complete (toSelfParityRow idx v) rfl
    rw [hhd, buildSelfParityRows_allMatch (idx + 1) rest]
    rfl

/-- `ConstellationCore.BugCert.countParityMatches_eq_length_of_allMatch` applied to all 200 vectors. -/
theorem allGoldenVectors_self_parity_200 :
    countParityMatches (buildSelfParityRows 0 allGoldenVectors) = 200 := by
  have h1 := countParityMatches_eq_length_of_allMatch
    (buildSelfParityRows 0 allGoldenVectors)
    (buildSelfParityRows_allMatch 0 allGoldenVectors)
  rw [h1, buildSelfParityRows_length 0 allGoldenVectors, allGoldenVectors_length]

end CapnProtoCodeCert.Spec.VectorSchema
