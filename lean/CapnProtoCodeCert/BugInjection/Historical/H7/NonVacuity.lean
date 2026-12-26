import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.WebSocketZlibBounds
import CapnProtoCodeCert.BugInjection.Historical.H7.Witness

namespace CapnProtoCodeCert.BugInjection.Historical.H7

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.WebSocketZlibBounds

theorem h7_ctrl_clean_exact :
    cpWsFrameClean h7PingOpcode true false false true true h7PayloadLen h7MaxSize = some (16, false) := rfl

theorem h7_ctrl_reverted_overallocs :
    cpWsFrameRevertedControl h7PingOpcode true false false true true h7PayloadLen h7MaxSize = some (20, false) := rfl

theorem h7_underrun_clean_exact :
    cpWsFrameClean h7BinOpcode true false false false true h7SmallLen h7MaxSize = some (2, false) := rfl

theorem h7_underrun_reverted_decompresses :
    cpWsFrameRevertedUnderrun h7BinOpcode true false false false true h7SmallLen h7MaxSize = some (2, true) := rfl

theorem h7_nonvacuous :
    cpWsFrameClean h7PingOpcode true false false true true h7PayloadLen h7MaxSize = some (16, false) ∧
    ¬ (cpWsFrameRevertedControl h7PingOpcode true false false true true h7PayloadLen h7MaxSize = some (16, false)) ∧
    (fun l : Nat => cpWsFrameClean h7PingOpcode true false false true true l h7MaxSize) ≠
    (fun l : Nat => cpWsFrameRevertedControl h7PingOpcode true false false true true l h7MaxSize) :=
  nonvacuous (P := fun o : Option (Nat × Bool) => o = some (16, false))
    (clean := fun l : Nat => cpWsFrameClean h7PingOpcode true false false true true l h7MaxSize)
    (buggy := fun l : Nat => cpWsFrameRevertedControl h7PingOpcode true false false true true l h7MaxSize)
    h7PayloadLen
    h7_ctrl_clean_exact (by decide)

end CapnProtoCodeCert.BugInjection.Historical.H7
