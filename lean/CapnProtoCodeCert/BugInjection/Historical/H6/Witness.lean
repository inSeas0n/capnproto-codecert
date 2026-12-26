import CapnProtoCodeCert.Spec.HttpFramingBounds

namespace CapnProtoCodeCert.BugInjection.Historical.H6

/-- `W6a` (`CVE-2026-32239`): ASCII `"-1"` (`[45, 49]`) accepted by pre-fix `strtoull`. -/
def h6NegContentLength : List Nat := [45, 49]

/-- `W6b` (`69a58715` / `08ddc350`): Header `"Host"` with space (`32`) before colon and `obsFold = true`. -/
def h6HeaderName : List Nat := [72, 111, 115, 116]
def h6SpaceBeforeColon : Nat := 32

end CapnProtoCodeCert.BugInjection.Historical.H6
