import CapnProtoCodeCert.Spec.WebSocketZlibBounds

namespace CapnProtoCodeCert.BugInjection.Historical.H8

/-- `W8` (`GHSA-6gc6-qj5v-2x7h` `96f52630`): `maxBytes = 2^32 + 16 = 4294967312`.
    Clean `setInput` rejects (`> UINT_MAX`); reverted truncates `avail_out = 16`, writes 10 bytes
    (`avail_out_after = 6`), and reports `4294967312 - 6 = 4294967306` bytes produced (> 4 GiB!). -/
def h8OversizeBytes : Nat := 4294967312
def h8AvailOutAfter : Nat := 6

end CapnProtoCodeCert.BugInjection.Historical.H8
