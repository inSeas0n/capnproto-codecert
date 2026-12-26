import CapnProtoCodeCert.Spec.WebSocketZlibBounds

namespace CapnProtoCodeCert.BugInjection.Historical.H7

/-- `W7a` (`GHSA-6gc6-qj5v-2x7h` `15b29e96`): Interleaved Ping (`opcode = 9`, `FIN = true`,
    `rsv1 = false`, `payloadLen = 16`) during a fragmented compressed data message (`fragComp = true`).
    Clean `v1.6.1` allocates `16`; reverted allocates `20` (4 uninit heap bytes echoed in Pong!). -/
def h7PingOpcode : Nat := 9
def h7PayloadLen : Nat := 16
def h7MaxSize : Nat := 1024

/-- `W7b` (`CVE-2023-48230` `e7f22da9`): Uncompressed Binary frame (`opcode = 2`, `rsv1 = false`,
    `fragComp = false`, `payloadLen = 2`) on compression-negotiated link (`compNeg = true`).
    Reverted writes 4 trailer bytes into 2-byte buffer (heap buffer underrun!). -/
def h7BinOpcode : Nat := 2
def h7SmallLen : Nat := 2

end CapnProtoCodeCert.BugInjection.Historical.H7
