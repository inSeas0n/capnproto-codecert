import Vendor.ConstellationCoreSingle

namespace CapnProtoCodeCert.Spec.HttpFramingBounds

open ConstellationCore.ByteSec
open ConstellationCore.CryptoPrim

/-- Maximum accumulator before multiplying by 16 in `uint64_t`: `(2^64 - 1) >>> 4 = 0x0FFFFFFFFFFFFFFF`
    (`kj/compat/http.c++:1475-1476`). -/
def CP_HEX_CHUNK_PRE_LIMIT : Nat := 1152921504606846975

/-- Decode a single ASCII hexadecimal byte (`'0'..'9'`, `'a'..'f'`, `'A'..'F'`). -/
def cpHexDigit (b : Nat) : Option Nat :=
  if decide (48 ≤ b) && decide (b ≤ 57) then some (b - 48)
  else if decide (97 ≤ b) && decide (b ≤ 102) then some (b - 87)
  else if decide (65 ≤ b) && decide (b ≤ 70) then some (b - 55)
  else none

/-- Recursive accumulator for `HttpInputStreamImpl::readChunkHeader` (`kj/compat/http.c++:1456-1479`)
    with `KJ_REQUIRE(value <= (uint64_t(kj::maxValue) >> 4))` (`kj/compat/http.c++:1475-1476`). -/
def cpParseChunkHexAux : List Nat → Nat → Option Nat
  | [], acc => some acc
  | b :: rest, acc =>
    match cpHexDigit b with
    | none => none
    | some d =>
      if decide (acc ≤ CP_HEX_CHUNK_PRE_LIMIT) then
        cpParseChunkHexAux rest (acc * 16 + d)
      else
        none

/-- Clean `H5` (`CVE-2026-32240` `2744b3c0`, `kj/compat/http.c++:1456-1476`):
    Non-empty hex chunk-size parser with pre-multiply 64-bit overflow guard. -/
def cpParseChunkHexClean : List Nat → Option Nat
  | [] => none
  | b :: rest => cpParseChunkHexAux (b :: rest) 0

/-- Reverted `H5` (`2744b3c0` pre-fix): omits `value <= (maxValue >> 4)`, silently
    wrapping `value * 16 + digit` modulo `2^64`. -/
def cpParseChunkHexRevertedAux : List Nat → Nat → Option Nat
  | [], acc => some acc
  | b :: rest, acc =>
    match cpHexDigit b with
    | none => none
    | some d => cpParseChunkHexRevertedAux rest ((acc * 16 + d) % POW64)

def cpParseChunkHexReverted : List Nat → Option Nat
  | [] => none
  | b :: rest => cpParseChunkHexRevertedAux (b :: rest) 0

/-- ASCII decimal digit predicate (`'0'..'9'`, bytes `48..57`). -/
def cpIsDecDigit (b : Nat) : Bool :=
  decide (48 ≤ b) && decide (b ≤ 57)

/-- Check all bytes are ASCII decimal digits. -/
def cpAllDecDigits : List Nat → Bool
  | [] => true
  | b :: rest => cpIsDecDigit b && cpAllDecDigits rest

/-- Clean `H6` Clause 1 (`CVE-2026-32239` `2744b3c0`, `kj/compat/http.c++:2056-2065`):
    `Content-Length` must be non-empty, begin with `'0'..'9'`, and contain only decimal digits. -/
def cpContentLengthClean : List Nat → Bool
  | [] => false
  | b :: rest => cpIsDecDigit b && cpAllDecDigits rest

/-- Reverted `H6` Clause 1 (`2744b3c0` pre-fix): mirrors pre-fix `strtoull` accepting a
    leading `'-'` (byte `45`) followed by decimal digits and converting it to a huge `uint64_t`. -/
def cpContentLengthReverted : List Nat → Bool
  | [] => false
  | b :: rest =>
    if decide (b = 45) then
      match rest with
      | [] => false
      | d :: ds => cpIsDecDigit d && cpAllDecDigits ds
    else
      cpIsDecDigit b && cpAllDecDigits rest

/-- HTTP header-name byte predicate (`kj/compat/http.c++:481-495`): printable token byte
    excluding CTL (`< 33`), DEL (`127`), whitespace (`32`, `9`), CR (`13`), LF (`10`), and `':'` (`58`). -/
def cpIsHeaderNameByte (b : Nat) : Bool :=
  decide (33 ≤ b) && decide (b ≤ 126) && decide (b ≠ 58) && decide (b ≠ 32) && decide (b ≠ 9)

def cpAllHeaderNameBytes : List Nat → Bool
  | [] => true
  | b :: rest => cpIsHeaderNameByte b && cpAllHeaderNameBytes rest

/-- Clean `H6` Clause 2 (`GHSA-q823-6r32-vvqx` `69a58715` & `08ddc350`, `kj/compat/http.c++:920-942`):
    Rejects empty header names, CR/LF or whitespace in header names, whitespace before `':'`
    (`nextByte = 58`), and obsolete header folding (`obsFold = false`). -/
def cpHeaderLineClean (nameBytes : List Nat) (nextByte : Nat) (obsFold : Bool) : Bool :=
  match nameBytes with
  | [] => false
  | b :: rest =>
    cpAllHeaderNameBytes (b :: rest) &&
    noCrLfInject (b :: rest) &&
    decide (nextByte = 58) &&
    !obsFold

/-- Reverted `H6` Clause 2 (`69a58715` & `08ddc350` pre-fix): allows space (`32`) before `':'`
    and permits obsolete line folding (`obsFold = true`). -/
def cpHeaderLineReverted (nameBytes : List Nat) (nextByte : Nat) (_obsFold : Bool) : Bool :=
  match nameBytes with
  | [] => false
  | b :: rest =>
    cpAllHeaderNameBytes (b :: rest) &&
    noCrLfInject (b :: rest) &&
    (decide (nextByte = 58) || decide (nextByte = 32))

end CapnProtoCodeCert.Spec.HttpFramingBounds
