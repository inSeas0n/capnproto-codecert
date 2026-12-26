import CapnProtoCodeCert.BugInjection.Historical.H1.Disproof
import CapnProtoCodeCert.BugInjection.Historical.H2.Disproof
import CapnProtoCodeCert.BugInjection.Historical.H3.Disproof
import CapnProtoCodeCert.BugInjection.Historical.H4.Disproof
import CapnProtoCodeCert.BugInjection.Historical.H5.Disproof
import CapnProtoCodeCert.BugInjection.Historical.H6.Disproof
import CapnProtoCodeCert.BugInjection.Historical.H7.Disproof
import CapnProtoCodeCert.BugInjection.Historical.H8.Disproof
import CapnProtoCodeCert.BugInjection.Mutants.M1.Disproof
import CapnProtoCodeCert.BugInjection.Mutants.M2.Disproof

namespace CapnProtoCodeCert.BugInjection

open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.WireLayoutBounds
open CapnProtoCodeCert.Spec.SchemaLoaderBounds
open CapnProtoCodeCert.Spec.HttpFramingBounds
open CapnProtoCodeCert.Spec.WebSocketZlibBounds

/-- Master 10-slot BugInjection non-vacuity certificate: every historical reversion (`H1–H8`)
    and structural mutant (`M1–M2`) constructively refutes its corresponding Tier-1 specification. -/
theorem all_ten_reversions_disproved :
    (¬ CompositePtrListSpec cpListPtrAccessReverted) ∧
    (¬ SegmentTableBoundsSpec cpSegTableReverted) ∧
    (¬ SchemaGroupScopeSpec cpGroupScopeReverted cpGroupSizePropReverted) ∧
    (¬ SchemaSlotOffsetSpec cpSchemaSlotReverted) ∧
    (¬ HttpChunkHexSpec cpParseChunkHexReverted) ∧
    (¬ HttpContentHeaderSpec cpContentLengthReverted cpHeaderLineReverted) ∧
    (¬ WebSocketFrameSpec cpWsFrameRevertedControl) ∧
    (¬ ZlibChunkClampSpec cpZlibSetInputReverted cpZlibClampReverted cpZlibProducedReverted) ∧
    (¬ FarLandingPadSpec cpFarLandingMutant) ∧
    (¬ TraversalBudgetSpec
        TraverseState.depth TraverseState.maxDepth
        TraverseState.wordsRead TraverseState.readLimit
        (cpTraverseSysMutant Mutants.M2.m2MaxDepth Mutants.M2.m2ReadLimit)) :=
  ⟨Historical.H1.buggy_not_safe,
   Historical.H2.buggy_not_safe,
   Historical.H3.buggy_not_safe,
   Historical.H4.buggy_not_safe,
   Historical.H5.buggy_not_safe,
   Historical.H6.buggy_not_safe,
   Historical.H7.buggy_not_safe,
   Historical.H8.buggy_not_safe,
   Mutants.M1.buggy_not_safe,
   Mutants.M2.buggy_not_safe⟩

end CapnProtoCodeCert.BugInjection
