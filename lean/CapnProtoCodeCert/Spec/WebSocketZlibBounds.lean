import Vendor.ConstellationCoreSingle

namespace CapnProtoCodeCert.Spec.WebSocketZlibBounds

open ConstellationCore.CryptoPrim

/-- RFC 6455 §5.5 maximum payload length for control frames (`kj/compat/http.c++:2636`). -/
def CP_WS_MAX_CONTROL_LEN : Nat := 125

/-- First WebSocket control-frame opcode (`OPCODE_FIRST_CONTROL = 8`, `kj/compat/http.c++:2634`). -/
def CP_WS_FIRST_CONTROL_OPCODE : Nat := 8

/-- Maximum single-call zlib `uInt` count: `uInt(kj::maxValue) = 2^32 - 1` (`kj/compat/gzip.c++:31`). -/
def CP_MAX_ZLIB_CHUNK : Nat := 4294967295

/-- Clean `H7` (`CVE-2023-48230` `e7f22da9`, `GHSA-4595-5542-72c5` `d4a7e272`, &
    `GHSA-6gc6-qj5v-2x7h` `15b29e96`, `kj/compat/http.c++:2614-2700`):
    Validates WebSocket frame header and returns `some (allocSize, willDecompress)`:
    - rejects RSV2/3
    - rejects RSV1 on control (`opcode ≥ 8`), continuation (`opcode = 0`), or unnegotiated links
    - enforces `isFin = true ∧ payloadLen ≤ 125` on control frames
    - enforces `payloadLen ≤ maxSize`
    - reserves 4-byte deflate trailer AND enables decompression iff `isFin && isData && (rsv1 || fragComp)`. -/
def cpWsFrameClean
    (opcode : Nat) (isFin rsv1 rsv23 fragComp compNeg : Bool) (payloadLen maxSize : Nat) :
    Option (Nat × Bool) :=
  let isData := decide (opcode < CP_WS_FIRST_CONTROL_OPCODE)
  if rsv23 then none
  else if rsv1 && (!isData || decide (opcode = 0)) then none
  else if rsv1 && !compNeg then none
  else if !isData && (!isFin || decide (CP_WS_MAX_CONTROL_LEN < payloadLen)) then none
  else if decide (maxSize < payloadLen) then none
  else
    let reserveTrailer := isFin && isData && (rsv1 || fragComp)
    let allocSize :=
      if reserveTrailer then payloadLen + 4
      else if isFin && decide (opcode = 1) then payloadLen + 1
      else payloadLen
    some (allocSize, reserveTrailer)

/-- Reverted `H7` Clause 1 (`GHSA-6gc6-qj5v-2x7h` `15b29e96` pre-fix): omits `payloadLen ≤ 125`
    control-frame cap and drops `isData` from `reserveTrailer` (`isFin && (rsv1 || fragComp)`),
    allocating `payloadLen + 4` uninitialized bytes on interleaved control frames while setting
    `willDecompress = false`. -/
def cpWsFrameRevertedControl
    (opcode : Nat) (isFin rsv1 rsv23 fragComp compNeg : Bool) (payloadLen maxSize : Nat) :
    Option (Nat × Bool) :=
  let isData := decide (opcode < CP_WS_FIRST_CONTROL_OPCODE)
  if rsv23 then none
  else if rsv1 && (!isData || decide (opcode = 0)) then none
  else if rsv1 && !compNeg then none
  else if !isData && !isFin then none
  else if decide (maxSize < payloadLen) then none
  else
    let overAlloc := isFin && (rsv1 || fragComp)
    let allocSize :=
      if overAlloc then payloadLen + 4
      else if isFin && decide (opcode = 1) then payloadLen + 1
      else payloadLen
    let willDecomp := isFin && isData && (rsv1 || fragComp)
    some (allocSize, willDecomp)

/-- Reverted `H7` Clause 2 (`CVE-2023-48230` `e7f22da9` pre-fix): checks `compNeg` instead of
    per-message `isCompressed` during decompression, writing 4 trailer bytes `{00,00,FF,FF}`
    into a buffer allocated without the +4 byte trailer when an uncompressed data frame arrives
    on a compression-negotiated connection. -/
def cpWsFrameRevertedUnderrun
    (opcode : Nat) (isFin rsv1 rsv23 fragComp compNeg : Bool) (payloadLen maxSize : Nat) :
    Option (Nat × Bool) :=
  let isData := decide (opcode < CP_WS_FIRST_CONTROL_OPCODE)
  if rsv23 then none
  else if rsv1 && (!isData || decide (opcode = 0)) then none
  else if rsv1 && !compNeg then none
  else if !isData && (!isFin || decide (CP_WS_MAX_CONTROL_LEN < payloadLen)) then none
  else if decide (maxSize < payloadLen) then none
  else
    let reserveTrailer := isFin && isData && (rsv1 || fragComp)
    let allocSize :=
      if reserveTrailer then payloadLen + 4
      else if isFin && decide (opcode = 1) then payloadLen + 1
      else payloadLen
    let willDecomp := isFin && isData && compNeg
    some (allocSize, willDecomp)

/-- Clean `H8` (`GHSA-6gc6-qj5v-2x7h` `96f52630`, `kj/compat/gzip.c++:31,58,126,138`):
    `GzipOutputContext::setInput` `KJ_REQUIRE(size <= MAX_ZLIB_CHUNK)`. -/
def cpZlibSetInputClean (size : Nat) : Bool :=
  decide (size ≤ CP_MAX_ZLIB_CHUNK)

/-- Reverted `H8` (`96f52630` pre-fix): `setInput` unconditionally accepts any `size`,
    truncating `ctx.avail_in = size % 2^32`. -/
def cpZlibSetInputReverted (_size : Nat) : Bool := true

/-- Clean `H8` output span clamp (`kj::min(maxBytes, MAX_ZLIB_CHUNK)`). -/
def cpZlibClampClean (reqBytes : Nat) : Nat :=
  if decide (reqBytes ≤ CP_MAX_ZLIB_CHUNK) then reqBytes else CP_MAX_ZLIB_CHUNK

/-- Reverted `H8` unclamped pass-through. -/
def cpZlibClampReverted (reqBytes : Nat) : Nat := reqBytes

/-- Clean `H8` `GzipInputStream::readImpl` produced byte count:
    `zlibMaxBytes = min(maxBytes, MAX_ZLIB_CHUNK); n = zlibMaxBytes - availOutAfter`. -/
def cpZlibProducedClean (maxBytes availOutAfter : Nat) : Option Nat :=
  let clamped := cpZlibClampClean maxBytes
  if decide (availOutAfter ≤ clamped) then
    some (clamped - availOutAfter)
  else
    none

/-- Reverted `H8` (`96f52630` pre-fix): truncates `ctx.avail_out = maxBytes % 2^32` before
    `inflate()`, then computes `n = maxBytes - availOutAfter` against unclamped `maxBytes`,
    exposing `>= 4 GiB` of untouched buffer memory when `maxBytes > UINT_MAX`. -/
def cpZlibProducedReverted (maxBytes availOutAfter : Nat) : Option Nat :=
  let truncAvail := maxBytes % POW32
  if decide (availOutAfter ≤ truncAvail) then
    some (maxBytes - availOutAfter)
  else
    none

end CapnProtoCodeCert.Spec.WebSocketZlibBounds
