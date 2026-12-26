import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.WireLayoutBounds
import CapnProtoCodeCert.BugInjection.Mutants.M2.Witness

namespace CapnProtoCodeCert.BugInjection.Mutants.M2

open ConstellationCore.Protocol
open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.WireLayoutBounds

def m2InitObs : ObsState TraverseState :=
  { core := { depth := 0, maxDepth := m2MaxDepth, wordsRead := 0, readLimit := m2ReadLimit },
    violated := false }

def m2Step1Obs : ObsState TraverseState :=
  { core := { depth := 1, maxDepth := m2MaxDepth, wordsRead := 1, readLimit := m2ReadLimit },
    violated := false }

def m2BreachObs : ObsState TraverseState :=
  { core := { depth := 2, maxDepth := m2MaxDepth, wordsRead := 2, readLimit := m2ReadLimit },
    violated := true }

/-- Operational 2-step reachability of the nesting-depth breach under `cpTraverseSysMutant`. -/
theorem m2_mutant_reaches_breach :
    Reachable (cpTraverseSysMutant m2MaxDepth m2ReadLimit) m2BreachObs := by
  have h0 : Reachable (cpTraverseSysMutant m2MaxDepth m2ReadLimit) m2InitObs :=
    Reachable.init ⟨⟨rfl, rfl, rfl, rfl⟩, rfl⟩
  have h1 : Reachable (cpTraverseSysMutant m2MaxDepth m2ReadLimit) m2Step1Obs :=
    Reachable.step h0 ⟨cpTraverseStepMutant.deref m2InitObs.core 1 (by decide), rfl⟩
  exact Reachable.step h1 ⟨cpTraverseStepMutant.deref m2Step1Obs.core 1 (by decide), rfl⟩

theorem m2_nonvacuous :
    cpCheckTraverseClean 1 m2MaxDepth 1 1 m2ReadLimit = false ∧
    ¬ (cpCheckTraverseMutant 1 m2MaxDepth 1 1 m2ReadLimit = false) ∧
    (fun d : Nat => cpCheckTraverseClean d m2MaxDepth 1 1 m2ReadLimit) ≠
    (fun d : Nat => cpCheckTraverseMutant d m2MaxDepth 1 1 m2ReadLimit) :=
  nonvacuous (P := fun b : Bool => b = false)
    (clean := fun d : Nat => cpCheckTraverseClean d m2MaxDepth 1 1 m2ReadLimit)
    (buggy := fun d : Nat => cpCheckTraverseMutant d m2MaxDepth 1 1 m2ReadLimit)
    1 rfl (by decide)

end CapnProtoCodeCert.BugInjection.Mutants.M2
