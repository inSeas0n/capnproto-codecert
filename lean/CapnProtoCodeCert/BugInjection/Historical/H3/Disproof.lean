import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SecuritySpec
import CapnProtoCodeCert.BugInjection.Historical.H3.NonVacuity

namespace CapnProtoCodeCert.BugInjection.Historical.H3

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.SchemaLoaderBounds

/-- Constructive refutation of Tier-1 `SchemaGroupScopeSpec` Clause 1 (`3fb511f2` scope hijack). -/
theorem buggy_not_safe : ¬ SchemaGroupScopeSpec cpGroupScopeReverted cpGroupSizePropReverted := by
  intro hSafe
  have h := hSafe.1 h3ParentId h3GroupId h3RecordedParent h3IsLoaded h3IsStruct h3IsGroup h3NodeScopeId h3_scope_reverted_accepts
  cases h.2.2.1 with
  | inl h0 => exact absurd h0 (by decide)
  | inr heq => exact absurd heq (by decide)

/-- Second-clause refutation (`3fb511f2` transitive nested-group size propagation). -/
theorem h3_clause2_size_prop_not_safe : ¬ SchemaGroupScopeSpec cpGroupScopeClean cpGroupSizePropReverted := by
  intro hSafe
  have h := hSafe.2 h3RootData h3RootPtrs h3MidData h3MidPtrs h3LeafData h3LeafPtrs h3_size_reverted_accepts
  have hbad : ¬ (h3LeafData ≤ h3RootData) := by decide
  exact hbad h.1

theorem h3_bool_disproof :
    ¬ (∀ t : Nat × Nat × Nat × Nat × Nat × Nat × Nat,
        (!(cpGroupScopeReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2) ||
          decide (t.2.2.2.2.2.2 = t.1)) = true) :=
  disproof
    (fun t : Nat × Nat × Nat × Nat × Nat × Nat × Nat =>
      !(cpGroupScopeReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2) ||
        decide (t.2.2.2.2.2.2 = t.1))
    (h3ParentId, h3GroupId, h3RecordedParent, h3IsLoaded, h3IsStruct, h3IsGroup, h3NodeScopeId)
    rfl

end CapnProtoCodeCert.BugInjection.Historical.H3
