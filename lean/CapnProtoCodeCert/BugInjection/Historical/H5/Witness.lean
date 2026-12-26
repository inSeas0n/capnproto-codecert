import CapnProtoCodeCert.Spec.HttpFramingBounds

namespace CapnProtoCodeCert.BugInjection.Historical.H5

/-- `W5` (`CVE-2026-32240` `2744b3c0`): ASCII `"10000000000000000"` (`2^64`, 17 hex digits).
    Clean `v1.6.1` returns `none` (overflow); reverted `<= 1.3.x` wraps modulo `2^64` to `some 0`! -/
def h5HexOverflow : List Nat :=
  [49, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48, 48]

end CapnProtoCodeCert.BugInjection.Historical.H5
