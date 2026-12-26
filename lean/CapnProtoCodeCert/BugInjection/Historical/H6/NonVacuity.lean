import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.HttpFramingBounds
import CapnProtoCodeCert.BugInjection.Historical.H6.Witness

namespace CapnProtoCodeCert.BugInjection.Historical.H6

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.HttpFramingBounds

theorem h6_cl_clean_rejects : cpContentLengthClean h6NegContentLength = false := rfl

theorem h6_cl_reverted_accepts : cpContentLengthReverted h6NegContentLength = true := rfl

theorem h6_hdr_clean_rejects : cpHeaderLineClean h6HeaderName h6SpaceBeforeColon true = false := rfl

theorem h6_hdr_reverted_accepts : cpHeaderLineReverted h6HeaderName h6SpaceBeforeColon true = true := rfl

theorem h6_nonvacuous :
    cpContentLengthClean h6NegContentLength = false ∧
    ¬ (cpContentLengthReverted h6NegContentLength = false) ∧
    cpContentLengthClean ≠ cpContentLengthReverted :=
  nonvacuous (P := fun b : Bool => b = false)
    (clean := cpContentLengthClean)
    (buggy := cpContentLengthReverted)
    h6NegContentLength
    h6_cl_clean_rejects (by decide)

end CapnProtoCodeCert.BugInjection.Historical.H6
