/-!
# The shape of the generated data

`Data.lean` is written by `gen/main.go` from `testdata/vectors.json`; these
are the types it fills in. Every byte string is lowercase hex.
-/

namespace PqNoise.Vectors

/-- One act and `ck` and `h` after it. -/
structure Act where
  act : String
  ck : String
  h : String

/-- One transport message. -/
structure Msg where
  fromInitiator : Bool
  index : Nat
  pt : String
  ct : String

/-- One recorded handshake. -/
structure Vector where
  name : String
  version : Nat
  protocolName : String
  pkSize : Nat
  ctSize : Nat
  responderStatic : String
  initCk : String
  initH : String
  acts : List Act
  initSend : String
  respSend : String
  msgs : List Msg

end PqNoise.Vectors
