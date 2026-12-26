import CapnProtoCodeCert

namespace CapnProtoCodeCert.Challenge

open CapnProtoCodeCert.Spec.SecuritySpec
open CapnProtoCodeCert.Spec.WireLayoutBounds
open CapnProtoCodeCert.Spec.SchemaLoaderBounds
open CapnProtoCodeCert.Spec.HttpFramingBounds
open CapnProtoCodeCert.Spec.WebSocketZlibBounds
open CapnProtoCodeCert.Spec.VectorSchema
open CapnProtoCodeCert.Proofs.WireLayoutBounds
open CapnProtoCodeCert.Proofs.SchemaLoaderBounds
open CapnProtoCodeCert.Proofs.HttpFramingBounds
open CapnProtoCodeCert.Proofs.WebSocketZlibBounds
open CapnProtoCodeCert.Proofs.Compositional
open CapnProtoCodeCert.BugInjection

-- Headline theorem restatements (Palomar Challenge.lean: 25 anonymous examples)
example : CompositePtrListSpec cpListPtrAccessClean := cpListPtrAccessClean_sound
example : SegmentTableBoundsSpec cpSegTableClean := cpSegTableClean_sound
example : FarLandingPadSpec cpFarLandingClean := cpFarLandingClean_sound
example (maxD lim : Nat) :
    TraversalBudgetSpec
      TraverseState.depth TraverseState.maxDepth
      TraverseState.wordsRead TraverseState.readLimit
      (cpTraverseSysClean maxD lim) := cpTraverseSysClean_sound maxD lim
example : SchemaGroupScopeSpec cpGroupScopeClean cpGroupSizePropClean := cpSchemaGroupScope_sound
example : SchemaSlotOffsetSpec cpSchemaSlotClean := cpSchemaSlotClean_sound
example : HttpChunkHexSpec cpParseChunkHexClean := cpParseChunkHexClean_sound
example : HttpContentHeaderSpec cpContentLengthClean cpHeaderLineClean := cpHttpContentHeader_sound
example : WebSocketFrameSpec cpWsFrameClean := cpWsFrameClean_sound
example : ZlibChunkClampSpec cpZlibSetInputClean cpZlibClampClean cpZlibProducedClean := cpZlibChunkClamp_sound
example (maxD lim : Nat) :
    CompositePtrListSpec cpListPtrAccessClean ∧
    SegmentTableBoundsSpec cpSegTableClean ∧
    FarLandingPadSpec cpFarLandingClean ∧
    TraversalBudgetSpec
      TraverseState.depth TraverseState.maxDepth
      TraverseState.wordsRead TraverseState.readLimit
      (cpTraverseSysClean maxD lim) ∧
    SchemaGroupScopeSpec cpGroupScopeClean cpGroupSizePropClean ∧
    SchemaSlotOffsetSpec cpSchemaSlotClean ∧
    HttpChunkHexSpec cpParseChunkHexClean ∧
    HttpContentHeaderSpec cpContentLengthClean cpHeaderLineClean ∧
    WebSocketFrameSpec cpWsFrameClean ∧
    ZlibChunkClampSpec cpZlibSetInputClean cpZlibClampClean cpZlibProducedClean :=
  capnproto_all_ten_tier1_specs_hold maxD lim
example (t1 r v : Nat) : AntiGoodhartDualTcbSpec t1 r v := antiGoodhart_dual_tcb_dominance t1 r v
example : allGoldenVectors.length = 200 := allGoldenVectors_length
example : countAccept allGoldenVectors = 100 := allGoldenVectors_accept_count
example : countReject allGoldenVectors = 100 := allGoldenVectors_reject_count
example : ¬ CompositePtrListSpec cpListPtrAccessReverted := Historical.H1.buggy_not_safe
example : ¬ SegmentTableBoundsSpec cpSegTableReverted := Historical.H2.buggy_not_safe
example : ¬ SchemaGroupScopeSpec cpGroupScopeReverted cpGroupSizePropReverted := Historical.H3.buggy_not_safe
example : ¬ SchemaSlotOffsetSpec cpSchemaSlotReverted := Historical.H4.buggy_not_safe
example : ¬ HttpChunkHexSpec cpParseChunkHexReverted := Historical.H5.buggy_not_safe
example : ¬ HttpContentHeaderSpec cpContentLengthReverted cpHeaderLineReverted := Historical.H6.buggy_not_safe
example : ¬ WebSocketFrameSpec cpWsFrameRevertedControl := Historical.H7.buggy_not_safe
example : ¬ ZlibChunkClampSpec cpZlibSetInputReverted cpZlibClampReverted cpZlibProducedReverted := Historical.H8.buggy_not_safe
example : ¬ FarLandingPadSpec cpFarLandingMutant := Mutants.M1.buggy_not_safe
example :
    ¬ TraversalBudgetSpec
        TraverseState.depth TraverseState.maxDepth
        TraverseState.wordsRead TraverseState.readLimit
        (cpTraverseSysMutant Mutants.M2.m2MaxDepth Mutants.M2.m2ReadLimit) :=
  Mutants.M2.buggy_not_safe

end CapnProtoCodeCert.Challenge

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpListPtrAccessClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpListPtrAccessClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpListPtrAccessClean_byte_subwindow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpListPtrAccessClean_byte_subwindow

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpSegTableClean_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpSegTableClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpSegTableClean_prefix_partition' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpSegTableClean_prefix_partition

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpFarLandingClean_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpFarLandingClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpWordOffset_alignPad_fixed' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpWordOffset_alignPad_fixed

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseSysClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseSysClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseSysClean_words_mono' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseSysClean_words_mono

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpCheckTraverseClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpCheckTraverseClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpGroupScopeClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpGroupScopeClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpGroupSizePropClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpGroupSizePropClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpSchemaGroupScope_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpSchemaGroupScope_sound

/-- info: 'CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpGroupLeafField_in_root_bytes' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpGroupLeafField_in_root_bytes

/-- info: 'CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpSchemaSlotClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpSchemaSlotClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpSchemaSlotClean_no_u32_wrap' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.SchemaLoaderBounds.cpSchemaSlotClean_no_u32_wrap

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpParseChunkHexClean_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpParseChunkHexClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpContentLengthClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpContentLengthClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpContentLengthClean_rejects_minus' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpContentLengthClean_rejects_minus

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHeaderLineClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHeaderLineClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHttpContentHeader_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHttpContentHeader_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHeaderLineClean_noCrLf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHeaderLineClean_noCrLf

/-- info: 'CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpWsFrameClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpWsFrameClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpWsInterleavedPing_no_overalloc' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpWsInterleavedPing_no_overalloc

/-- info: 'CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibSetInputClean_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibSetInputClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibClampClean_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibClampClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibProducedClean_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibProducedClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibChunkClamp_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibChunkClamp_sound

/-- info: 'CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibChunk_progress_and_conservation' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WebSocketZlibBounds.cpZlibChunk_progress_and_conservation

/-- info: 'CapnProtoCodeCert.Proofs.Compositional.capnproto_all_ten_tier1_specs_hold' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.Compositional.capnproto_all_ten_tier1_specs_hold

/-- info: 'CapnProtoCodeCert.Proofs.Compositional.antiGoodhart_dual_tcb_dominance' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.Compositional.antiGoodhart_dual_tcb_dominance

/-- info: 'CapnProtoCodeCert.Proofs.Compositional.antiGoodhart_gaming_refuted' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.Compositional.antiGoodhart_gaming_refuted

/-- info: 'CapnProtoCodeCert.Proofs.Compositional.cpBatchSegTableZip_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.Compositional.cpBatchSegTableZip_sound

/-- info: 'CapnProtoCodeCert.Proofs.Compositional.cpWireFrame_and_align_hygiene' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.Compositional.cpWireFrame_and_align_hygiene

/-- info: 'CapnProtoCodeCert.Proofs.Compositional.cpWitnessIds_pairwise_distinct' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.Compositional.cpWitnessIds_pairwise_distinct

/-- info: 'CapnProtoCodeCert.Proofs.Compositional.cpCampaignSlots_all_pass' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.Compositional.cpCampaignSlots_all_pass

/-- info: 'CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_length' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_length

/-- info: 'CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_accept_count' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_accept_count

/-- info: 'CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_reject_count' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_reject_count

/-- info: 'CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_self_parity_200' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_self_parity_200

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H1.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H1.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H2.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H2.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H2.h2_clause2_count_overflow_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H2.h2_clause2_count_overflow_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H3.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H3.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H3.h3_clause2_size_prop_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H3.h3_clause2_size_prop_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H4.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H4.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H4.h4_clause2_off_by_one_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H4.h4_clause2_off_by_one_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H5.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H5.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H6.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H6.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H6.h6_clause2_header_smuggling_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H6.h6_clause2_header_smuggling_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H7.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H7.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H7.h7_clause2_underrun_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H7.h7_clause2_underrun_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H8.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H8.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H8.h8_clause2_produced_overflow_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H8.h8_clause2_produced_overflow_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M1.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M1.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M2.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M2.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.all_ten_reversions_disproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.all_ten_reversions_disproved
