import CapnProtoCodeCert.Spec.SchemaLoaderBounds

namespace CapnProtoCodeCert.BugInjection.Historical.H3

/-- `W3a` (`3fb511f2` Clause 1): Small struct `parentId = 10` references group `groupId = 30`
    whose loaded `nodeScopeId = 20` (a larger unrelated struct). -/
def h3ParentId : Nat := 10
def h3GroupId : Nat := 30
def h3RecordedParent : Nat := 20
def h3IsLoaded : Nat := 1
def h3IsStruct : Nat := 1
def h3IsGroup : Nat := 1
def h3NodeScopeId : Nat := 20

/-- `W3b` (`3fb511f2` Clause 2): Nested group `leafData = 8` inside `midData = 8` inside
    unpropagated `rootData = 1`. -/
def h3RootData : Nat := 1
def h3RootPtrs : Nat := 0
def h3MidData : Nat := 8
def h3MidPtrs : Nat := 2
def h3LeafData : Nat := 8
def h3LeafPtrs : Nat := 2

end CapnProtoCodeCert.BugInjection.Historical.H3
