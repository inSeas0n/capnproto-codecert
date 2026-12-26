import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.BugInjection.Mutants.M2.NonVacuity

namespace CapnProtoCodeCert.BugInjection.Mutants.M2

open ConstellationCore.Protocol
open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.WireLayoutBounds

/-- Constructive operational refutation of Tier-1 `TraversalBudgetSpec` for mutant `M2`. -/
theorem buggy_not_safe :
    ¬ TraversalBudgetSpec
        TraverseState.depth TraverseState.maxDepth
        TraverseState.wordsRead TraverseState.readLimit
        (cpTraverseSysMutant m2MaxDepth m2ReadLimit) := by
  intro hSafe
  have h := hSafe m2BreachObs m2_mutant_reaches_breach
  have hv : m2BreachObs.violated = true := rfl
  rw [hv] at h
  cases h.2.2

/-- Observer-violation refutation via `ConstellationCore.BugCert.obsSys_buggy_refutes_safe_of_reach`. -/
theorem m2_obs_disproof :
    ¬ (∀ st : ObsState TraverseState,
        Reachable (cpTraverseSysMutant m2MaxDepth m2ReadLimit) st → st.violated = false) :=
  obsSys_buggy_refutes_safe_of_reach m2_mutant_reaches_breach rfl ReachableFrom.refl

end CapnProtoCodeCert.BugInjection.Mutants.M2
