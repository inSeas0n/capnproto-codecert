import Vendor.ConstellationCoreSingle
import CapnProtoCodeCert.Spec.HttpFramingBounds
import CapnProtoCodeCert.BugInjection.Historical.H5.Witness

namespace CapnProtoCodeCert.BugInjection.Historical.H5

open ConstellationCore.BugCert
open CapnProtoCodeCert.Spec.HttpFramingBounds

theorem h5_clean_rejects : cpParseChunkHexClean h5HexOverflow = none := rfl

theorem h5_reverted_wraps_zero : cpParseChunkHexReverted h5HexOverflow = some 0 := rfl

theorem h5_nonvacuous :
    cpParseChunkHexClean h5HexOverflow = none ∧
    ¬ (cpParseChunkHexReverted h5HexOverflow = none) ∧
    cpParseChunkHexClean ≠ cpParseChunkHexReverted :=
  nonvacuous (P := fun o : Option Nat => o = none)
    (clean := cpParseChunkHexClean)
    (buggy := cpParseChunkHexReverted)
    h5HexOverflow
    h5_clean_rejects (by decide)

end CapnProtoCodeCert.BugInjection.Historical.H5
