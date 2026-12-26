import CapnProtoCodeCert

/-!
  Pure-`Init` exact axiom verification for all 120 project-owned public theorems
  (104 zero-axiom `[]`, 16 `[propext]`, 0 `Classical.choice`,
   0 `Quot.sound`, 0 `sorryAx`, 0 `native_decide`).
-/

/-- info: 'CapnProtoCodeCert.BugInjection.all_ten_reversions_disproved' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.all_ten_reversions_disproved

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H1.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H1.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H1.h1_bool_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H1.h1_bool_disproof

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H1.h1_clean_in_bounds' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H1.h1_clean_in_bounds

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H1.h1_reverted_oob' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H1.h1_reverted_oob

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H1.h1_nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H1.h1_nonvacuous

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H2.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H2.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H2.h2_clause2_count_overflow_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H2.h2_clause2_count_overflow_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H2.h2_bool_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H2.h2_bool_disproof

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H2.h2_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H2.h2_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H2.h2_reverted_accepts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H2.h2_reverted_accepts

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H2.h2_count_overflow_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H2.h2_count_overflow_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H2.h2_count_overflow_reverted_accepts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H2.h2_count_overflow_reverted_accepts

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H2.h2_nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H2.h2_nonvacuous

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H3.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H3.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H3.h3_clause2_size_prop_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H3.h3_clause2_size_prop_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H3.h3_bool_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H3.h3_bool_disproof

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H3.h3_scope_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H3.h3_scope_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H3.h3_scope_reverted_accepts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H3.h3_scope_reverted_accepts

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H3.h3_size_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H3.h3_size_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H3.h3_size_reverted_accepts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H3.h3_size_reverted_accepts

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H3.h3_nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H3.h3_nonvacuous

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H4.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H4.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H4.h4_clause2_off_by_one_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H4.h4_clause2_off_by_one_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H4.h4_bool_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H4.h4_bool_disproof

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H4.h4_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H4.h4_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H4.h4_reverted_accepts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H4.h4_reverted_accepts

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H4.h4_oob_disc_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H4.h4_oob_disc_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H4.h4_oob_disc_reverted_accepts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H4.h4_oob_disc_reverted_accepts

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H4.h4_nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H4.h4_nonvacuous

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H5.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H5.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H5.h5_bool_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H5.h5_bool_disproof

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H5.h5_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H5.h5_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H5.h5_reverted_wraps_zero' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H5.h5_reverted_wraps_zero

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H5.h5_nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H5.h5_nonvacuous

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H6.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H6.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H6.h6_clause2_header_smuggling_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H6.h6_clause2_header_smuggling_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H6.h6_bool_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H6.h6_bool_disproof

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H6.h6_cl_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H6.h6_cl_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H6.h6_cl_reverted_accepts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H6.h6_cl_reverted_accepts

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H6.h6_hdr_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H6.h6_hdr_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H6.h6_hdr_reverted_accepts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H6.h6_hdr_reverted_accepts

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H6.h6_nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H6.h6_nonvacuous

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H7.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H7.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H7.h7_clause2_underrun_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H7.h7_clause2_underrun_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H7.h7_bool_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H7.h7_bool_disproof

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H7.h7_ctrl_clean_exact' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H7.h7_ctrl_clean_exact

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H7.h7_ctrl_reverted_overallocs' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H7.h7_ctrl_reverted_overallocs

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H7.h7_underrun_clean_exact' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H7.h7_underrun_clean_exact

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H7.h7_underrun_reverted_decompresses' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H7.h7_underrun_reverted_decompresses

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H7.h7_nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H7.h7_nonvacuous

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H8.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H8.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H8.h8_clause2_produced_overflow_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H8.h8_clause2_produced_overflow_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H8.h8_bool_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H8.h8_bool_disproof

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H8.h8_setinput_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H8.h8_setinput_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H8.h8_setinput_reverted_accepts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H8.h8_setinput_reverted_accepts

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H8.h8_produced_reverted_inflated' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H8.h8_produced_reverted_inflated

/-- info: 'CapnProtoCodeCert.BugInjection.Historical.H8.h8_nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Historical.H8.h8_nonvacuous

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M1.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M1.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M1.m1_bool_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M1.m1_bool_disproof

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M1.m1_clean_rejects' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M1.m1_clean_rejects

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M1.m1_mutant_accepts' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M1.m1_mutant_accepts

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M1.m1_nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M1.m1_nonvacuous

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M2.buggy_not_safe' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M2.buggy_not_safe

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M2.m2_obs_disproof' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M2.m2_obs_disproof

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M2.m2_mutant_reaches_breach' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M2.m2_mutant_reaches_breach

/-- info: 'CapnProtoCodeCert.BugInjection.Mutants.M2.m2_nonvacuous' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.BugInjection.Mutants.M2.m2_nonvacuous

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

/-- info: 'CapnProtoCodeCert.Proofs.Compositional.cpWitnessIds_length_ten' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.Compositional.cpWitnessIds_length_ten

/-- info: 'CapnProtoCodeCert.Proofs.Compositional.cpCampaignSlots_all_pass' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.Compositional.cpCampaignSlots_all_pass

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHexDigit_lt_16' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHexDigit_lt_16

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHexStep_lt_pow64' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHexStep_lt_pow64

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpParseChunkHexAux_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpParseChunkHexAux_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpParseChunkHexClean_sound' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpParseChunkHexClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpAllDecDigits_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpAllDecDigits_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpContentLengthClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpContentLengthClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpContentLengthClean_rejects_minus' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpContentLengthClean_rejects_minus

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpAllHeaderNameBytes_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpAllHeaderNameBytes_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHeaderLineClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHeaderLineClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHttpContentHeader_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHttpContentHeader_sound

/-- info: 'CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHeaderLineClean_noCrLf' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.HttpFramingBounds.cpHeaderLineClean_noCrLf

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

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cp_composite_elem_ptr_in_payload' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cp_composite_elem_ptr_in_payload

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cp_composite_slice_in_bounds' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cp_composite_slice_in_bounds

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpListPtrAccessClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpListPtrAccessClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpListPtrAccessClean_byte_subwindow' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpListPtrAccessClean_byte_subwindow

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cp_two_seg_add_le' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cp_two_seg_add_le

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cp_segCount_lt_pow32' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cp_segCount_lt_pow32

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

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseCoreInv_no_viol' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseCoreInv_no_viol

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpReadCost_pos' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpReadCost_pos

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseSysClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseSysClean_sound

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseSysClean_words_mono' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpTraverseSysClean_words_mono

/-- info: 'CapnProtoCodeCert.Proofs.WireLayoutBounds.cpCheckTraverseClean_sound' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Proofs.WireLayoutBounds.cpCheckTraverseClean_sound

/-- info: 'CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_length' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_length

/-- info: 'CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_accept_count' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_accept_count

/-- info: 'CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_reject_count' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_reject_count

/-- info: 'CapnProtoCodeCert.Spec.VectorSchema.buildSelfParityRows_length' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Spec.VectorSchema.buildSelfParityRows_length

/-- info: 'CapnProtoCodeCert.Spec.VectorSchema.buildSelfParityRows_allMatch' does not depend on any axioms -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Spec.VectorSchema.buildSelfParityRows_allMatch

/-- info: 'CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_self_parity_200' depends on axioms: [propext] -/
#guard_msgs (whitespace := lax) in
#print axioms CapnProtoCodeCert.Spec.VectorSchema.allGoldenVectors_self_parity_200
