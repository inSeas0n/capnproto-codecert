import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.BugInjection.Historical.H6.NonVacuity

namespace CapnProtoCodeCert.BugInjection.Historical.H6

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.HttpFramingBounds

/-- Constructive refutation of Tier-1 `HttpContentHeaderSpec` Clause 1 (`CVE-2026-32239` `"-1"`). -/
theorem buggy_not_safe : ¬ HttpContentHeaderSpec cpContentLengthReverted cpHeaderLineReverted := by
  intro hSafe
  have h := hSafe.1 h6NegContentLength h6_cl_reverted_accepts
  have h45 := h.2 45 (List.Mem.head _)
  have hbad : ¬ (48 ≤ 45) := by decide
  exact hbad h45.1

/-- Second-clause refutation (`69a58715` / `08ddc350`): space before colon & obs-fold accepted. -/
theorem h6_clause2_header_smuggling_not_safe :
    ¬ HttpContentHeaderSpec cpContentLengthClean cpHeaderLineReverted := by
  intro hSafe
  have h := hSafe.2 h6HeaderName h6SpaceBeforeColon true h6_hdr_reverted_accepts
  have hbad : ¬ (h6SpaceBeforeColon = 58) := by decide
  exact hbad h.2.1

theorem h6_bool_disproof :
    ¬ (∀ bs : List Nat,
        (!(cpContentLengthReverted bs) || cpAllDecDigits bs) = true) :=
  disproof
    (fun bs : List Nat => !(cpContentLengthReverted bs) || cpAllDecDigits bs)
    h6NegContentLength
    rfl

end CapnProtoCodeCert.BugInjection.Historical.H6
