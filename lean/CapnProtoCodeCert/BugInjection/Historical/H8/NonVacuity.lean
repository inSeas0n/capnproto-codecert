import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.WebSocketZlibBounds
import CapnProtoCodeCert.BugInjection.Historical.H8.Witness

namespace CapnProtoCodeCert.BugInjection.Historical.H8

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.WebSocketZlibBounds

theorem h8_setinput_clean_rejects : cpZlibSetInputClean h8OversizeBytes = false := rfl

theorem h8_setinput_reverted_accepts : cpZlibSetInputReverted h8OversizeBytes = true := rfl

theorem h8_produced_reverted_inflated :
    cpZlibProducedReverted h8OversizeBytes h8AvailOutAfter = some 4294967306 := rfl

theorem h8_nonvacuous :
    cpZlibSetInputClean h8OversizeBytes = false ∧
    ¬ (cpZlibSetInputReverted h8OversizeBytes = false) ∧
    cpZlibSetInputClean ≠ cpZlibSetInputReverted :=
  nonvacuous (P := fun b : Bool => b = false)
    (clean := cpZlibSetInputClean)
    (buggy := cpZlibSetInputReverted)
    h8OversizeBytes
    h8_setinput_clean_rejects (by decide)

end CapnProtoCodeCert.BugInjection.Historical.H8
