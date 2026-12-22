import PqNoise.Handshake

/-!
# Calls out of order do not type check

Each block below is a call the Go machine rejects at run time with
`ErrState`, written against the indexed types. `#guard_msgs` checks that
Lean rejects it with exactly the error shown, so the file builds only if
every one of these calls is a type error. The last four blocks show that the
transport ciphers, the responder's static key and the ephemeral key are
absent from the types of the stages that must not have them, and the final
examples that the ciphers are present where they should be.
-/

namespace PqNoise

variable (S : Suite)

-- An initiator cannot send act three before it has read act two.
/--
error: Application type mismatch: The argument
  st
has type
  State S Role.initiator Stage.start
but is expected to have type
  State S Role.initiator Stage.act2
in the application
  genAct3 S st
-/
#guard_msgs in
example (st : State S .initiator .start) (x : Bytes) := genAct3 S st x

-- An initiator cannot send act one twice: after act one its state is at `.act1`.
/--
error: Application type mismatch: The argument
  st
has type
  State S Role.initiator Stage.act1
but is expected to have type
  State S Role.initiator Stage.start
in the application
  genAct1 S st
-/
#guard_msgs in
example (st : State S .initiator .act1) (a b : Bytes) := genAct1 S st a b

-- An initiator cannot read act four before it has sent act three.
/--
error: Application type mismatch: The argument
  st
has type
  State S Role.initiator Stage.act1
but is expected to have type
  State S Role.initiator Stage.act3
in the application
  recvAct4 S st
-/
#guard_msgs in
example (st : State S .initiator .act1) (a : Bytes) := recvAct4 S st a

-- An initiator cannot skip act two and send act three straight after act one.
/--
error: Application type mismatch: The argument
  st
has type
  State S Role.initiator Stage.act1
but is expected to have type
  State S Role.initiator Stage.act2
in the application
  genAct3 S st
-/
#guard_msgs in
example (st : State S .initiator .act1) (x : Bytes) := genAct3 S st x

-- A responder cannot run an initiator's act.
/--
error: Application type mismatch: The argument
  st
has type
  State S Role.responder Stage.start
but is expected to have type
  State S Role.initiator Stage.act1
in the application
  recvAct2 S st
-/
#guard_msgs in
example (st : State S .responder .start) (a : Bytes) := recvAct2 S st a

-- An initiator cannot run a responder's act.
/--
error: Application type mismatch: The argument
  st
has type
  State S Role.initiator Stage.start
but is expected to have type
  State S Role.responder Stage.start
in the application
  recvAct1 S st
-/
#guard_msgs in
example (st : State S .initiator .start) (a : Bytes) := recvAct1 S st a

-- A responder cannot send act two before it has read act one.
/--
error: Application type mismatch: The argument
  st
has type
  State S Role.responder Stage.start
but is expected to have type
  State S Role.responder Stage.act1
in the application
  genAct2 S st
-/
#guard_msgs in
example (st : State S .responder .start) (x : Bytes) := genAct2 S st x

-- A responder cannot send act four before it has read act three.
/--
error: Application type mismatch: The argument
  st
has type
  State S Role.responder Stage.act2
but is expected to have type
  State S Role.responder Stage.act3
in the application
  genAct4 S st
-/
#guard_msgs in
example (st : State S .responder .act2) (x : Bytes) := genAct4 S st x

-- A responder cannot read act three twice.
/--
error: Application type mismatch: The argument
  st
has type
  State S Role.responder Stage.act3
but is expected to have type
  State S Role.responder Stage.act2
in the application
  recvAct3 S st
-/
#guard_msgs in
example (st : State S .responder .act3) (a : Bytes) := recvAct3 S st a

-- An initiator holds no transport keys before act four.
/--
error: Invalid field `tr`: The environment does not contain `PqNoise.IAct3.tr`, so it is not possible to project the field `tr` from an expression
  st
of type `IAct3 S`
-/
#guard_msgs in
example (st : State S .initiator .act3) := st.tr

-- A responder holds no transport keys before act four.
/--
error: Invalid field `tr`: The environment does not contain `PqNoise.RAct3.tr`, so it is not possible to project the field `tr` from an expression
  st
of type `RAct3 S`
-/
#guard_msgs in
example (st : State S .responder .act3) := st.tr

-- An initiator holds no responder key before act two: only its transport id.
/--
error: Invalid field `rs`: The environment does not contain `PqNoise.IAct1.rs`, so it is not possible to project the field `rs` from an expression
  st
of type `IAct1 S`
-/
#guard_msgs in
example (st : State S .initiator .act1) := st.rs

-- The ephemeral secret key is gone once act two has been read.
/--
error: Invalid field `e`: The environment does not contain `PqNoise.IAct2.e`, so it is not possible to project the field `e` from an expression
  st
of type `IAct2 S`
-/
#guard_msgs in
example (st : State S .initiator .act2) := st.e

-- The final stages do hold the transport ciphers.
example (st : State S .initiator .done) : Cipher × Cipher := (st.tr.send, st.tr.recv)
example (st : State S .responder .done) : Cipher × Cipher := (st.tr.send, st.tr.recv)

end PqNoise
