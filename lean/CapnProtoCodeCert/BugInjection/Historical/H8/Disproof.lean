import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.BugInjection.Historical.H8.NonVacuity

namespace CapnProtoCodeCert.BugInjection.Historical.H8

open ConstellationCore.BugCert
open ConstellationCore.CryptoPrim
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.WebSocketZlibBounds

/-- Constructive refutation of Tier-1 `ZlibChunkClampSpec` Clause 1 (`96f52630` `setInput` overflow). -/
theorem buggy_not_safe :
    ¬ ZlibChunkClampSpec cpZlibSetInputReverted cpZlibClampReverted cpZlibProducedReverted := by
  intro hSafe
  have h := hSafe.1 h8OversizeBytes h8_setinput_reverted_accepts
  have hbad : ¬ (h8OversizeBytes < POW32) := by decide
  exact hbad h.1

/-- Second-clause refutation (`96f52630` `readImpl`): reported produced bytes `4294967306 ≥ 2^32`. -/
theorem h8_clause2_produced_overflow_not_safe :
    ¬ ZlibChunkClampSpec cpZlibSetInputClean cpZlibClampClean cpZlibProducedReverted := by
  intro hSafe
  have h := hSafe.2.2 h8OversizeBytes h8AvailOutAfter 4294967306 h8_produced_reverted_inflated
  have hbad : ¬ (4294967306 < POW32) := by decide
  exact hbad h.2.2

theorem h8_bool_disproof :
    ¬ (∀ sz : Nat, (!(cpZlibSetInputReverted sz) || decide (sz < POW32)) = true) :=
  disproof
    (fun sz : Nat => !(cpZlibSetInputReverted sz) || decide (sz < POW32))
    h8OversizeBytes
    rfl

end CapnProtoCodeCert.BugInjection.Historical.H8
