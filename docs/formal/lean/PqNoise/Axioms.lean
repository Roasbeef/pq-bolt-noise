import PqNoise.Correctness
import PqNoise.Transcript
import PqNoise.Tamper
import PqNoise.Transport
import PqNoise.Hybrid

/-!
# The axioms of the headline theorems

Each block prints the axioms a theorem depends on, and `#guard_msgs` fails
the build if the list changes. Only Lean's standard axioms appear: `propext`,
`Quot.sound` and, for `message_ops` through `omega`, `Classical.choice`. No
`sorryAx` and no axiom of this project's own.
-/

open PqNoise

/-- info: 'PqNoise.handshake_agrees' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms handshake_agrees

/-- info: 'PqNoise.handshake_agrees_correct' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms handshake_agrees_correct

/-- info: 'PqNoise.handshake_agrees_hybrid' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms handshake_agrees_hybrid

/-- info: 'PqNoise.handshake_transcript' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms handshake_transcript

/-- info: 'PqNoise.handshake_transcript_peers' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms handshake_transcript_peers

/-- info: 'PqNoise.transcript_binds' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms transcript_binds

/-- info: 'PqNoise.transcript_version' depends on axioms: [propext] -/
#guard_msgs in
#print axioms transcript_version

/-- info: 'PqNoise.recvAct1_altered' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms recvAct1_altered

/-- info: 'PqNoise.recvAct2_altered' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms recvAct2_altered

/-- info: 'PqNoise.recvAct3_altered' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms recvAct3_altered

/-- info: 'PqNoise.recvAct4_altered' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms recvAct4_altered

/-- info: 'PqNoise.recvAct1_rejects' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms recvAct1_rejects

/-- info: 'PqNoise.recvAct2_wrong_id' depends on axioms: [propext] -/
#guard_msgs in
#print axioms recvAct2_wrong_id

/-- info: 'PqNoise.recvAct4_rejects' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms recvAct4_rejects

/-- info: 'PqNoise.alter_version' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms alter_version

/-- info: 'PqNoise.set_ne' depends on axioms: [propext] -/
#guard_msgs in
#print axioms set_ne

/-- info: 'PqNoise.Cipher.advanceN_eq' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms Cipher.advanceN_eq

/-- info: 'PqNoise.Cipher.nonce_ne' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms Cipher.nonce_ne

/-- info: 'PqNoise.Cipher.nonce_lt' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms Cipher.nonce_lt

/-- info: 'PqNoise.Cipher.advance_rotates' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms Cipher.advance_rotates

/-- info: 'PqNoise.Cipher.advance_keeps_key' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms Cipher.advance_keeps_key

/-- info: 'PqNoise.message_ops' depends on axioms: [propext, Classical.choice, Quot.sound] -/
#guard_msgs in
#print axioms message_ops

/-- info: 'PqNoise.writeAll_cipher' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms writeAll_cipher

/-- info: 'PqNoise.readMsg_writeMsg' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms readMsg_writeMsg

/-- info: 'PqNoise.transport_both_ways' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms transport_both_ways

/-- info: 'PqNoise.chain_eq' depends on axioms: [propext] -/
#guard_msgs in
#print axioms chain_eq
