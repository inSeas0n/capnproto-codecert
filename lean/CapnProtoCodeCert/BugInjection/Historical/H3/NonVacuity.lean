import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.SchemaLoaderBounds
import CapnProtoCodeCert.BugInjection.Historical.H3.Witness

namespace CapnProtoCodeCert.BugInjection.Historical.H3

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.SchemaLoaderBounds

theorem h3_scope_clean_rejects :
    cpGroupScopeClean h3ParentId h3GroupId h3RecordedParent h3IsLoaded h3IsStruct h3IsGroup h3NodeScopeId = false := rfl

theorem h3_scope_reverted_accepts :
    cpGroupScopeReverted h3ParentId h3GroupId h3RecordedParent h3IsLoaded h3IsStruct h3IsGroup h3NodeScopeId = true := rfl

theorem h3_size_clean_rejects :
    cpGroupSizePropClean h3RootData h3RootPtrs h3MidData h3MidPtrs h3LeafData h3LeafPtrs = false := rfl

theorem h3_size_reverted_accepts :
    cpGroupSizePropReverted h3RootData h3RootPtrs h3MidData h3MidPtrs h3LeafData h3LeafPtrs = true := rfl

theorem h3_nonvacuous :
    cpGroupScopeClean h3ParentId h3GroupId h3RecordedParent h3IsLoaded h3IsStruct h3IsGroup h3NodeScopeId = false ∧
    ¬ (cpGroupScopeReverted h3ParentId h3GroupId h3RecordedParent h3IsLoaded h3IsStruct h3IsGroup h3NodeScopeId = false) ∧
    (fun t : Nat × Nat × Nat × Nat × Nat × Nat × Nat =>
      cpGroupScopeClean t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2) ≠
    (fun t : Nat × Nat × Nat × Nat × Nat × Nat × Nat =>
      cpGroupScopeReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2) :=
  nonvacuous (P := fun b : Bool => b = false)
    (clean := fun t : Nat × Nat × Nat × Nat × Nat × Nat × Nat =>
      cpGroupScopeClean t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2)
    (buggy := fun t : Nat × Nat × Nat × Nat × Nat × Nat × Nat =>
      cpGroupScopeReverted t.1 t.2.1 t.2.2.1 t.2.2.2.1 t.2.2.2.2.1 t.2.2.2.2.2.1 t.2.2.2.2.2.2)
    (h3ParentId, h3GroupId, h3RecordedParent, h3IsLoaded, h3IsStruct, h3IsGroup, h3NodeScopeId)
    h3_scope_clean_rejects (by decide)

end CapnProtoCodeCert.BugInjection.Historical.H3
