(* The game is not vacuous on its honest path: an adversary that only
   forwards each act to the session it is meant for makes the initiator
   accept, always.

   LeakAttack.ec already shows that the initiator can accept, but there the
   adversary plays the responder itself. Here both sessions of the game run,
   and the adversary Fwd is a wire. The lemma needs the KEM and the AEAD to
   be correct and the honest distributions to be lossless, and it is about
   the real Mode only. *)

require import AllCore Distr FMap List.
require import Handshake.

module Fwd (O : HSOracles) = {
  proc run(pkR : pkey, pkI : pkey, skI : skey, m1 : act1, esk : skey) : bool = {
    var o2 : act2 option;
    var o3 : act3 option;
    var o4 : act4 option;
    var acc : bool;
    var ok : (word * word) option;

    o2 <@ O.r1(m1);
    o3 <@ O.i2(oget o2);
    o4 <@ O.r3(oget o3);
    acc <@ O.i4(oget o4);
    ok <@ O.test();
    return ok <> None;
  }
}.

module Idle = {
  proc main() : unit = {
  }
}.

section.

declare axiom dec_correct (pk : pkey) (sk : skey) (s : word) (c : ctxt) :
  (pk, sk) \in kg => (s, c) \in enc pk => dec sk c = Some s.

declare axiom kg_ll : is_lossless kg.

declare axiom enc_ll (pk : pkey) (sk : skey) :
  (pk, sk) \in kg => is_lossless (enc pk).

(* An honestly generated public key parses. *)
declare axiom pk_ok_kg (pk : pkey) (sk : skey) : (pk, sk) \in kg => pk_ok pk.

(* The AEAD is correct: what is sealed opens. *)
declare axiom open0_seal0 (k : word) (n : int) (h : hstate) :
  open0 k n h (seal0 k n h).

declare axiom openpk_sealpk (k : word) (n : int) (h : hstate) (p : pkey) :
  openpk k n h (sealpk k n h p) = Some p.

declare axiom openct_sealct (k : word) (n : int) (h : hstate) (c : ctxt) :
  openct k n h (sealct k n h c) = Some c.

lemma fwd_true :
  equiv[KX(RealKey, Fwd).main ~ Idle.main : true ==> res{1}].
proof.
proc; inline Fwd(HS(RealKey)).run.
seq 27 0 : (
  HS.ist{1} = 0 /\ HS.rst{1} = 0 /\ HS.key{1} = None /\
  (HS.pkI{1}, HS.skI{1}) \in kg /\ (m1{1}.`2, HS.esk{1}) \in kg /\
  dec HS.skR{1} m1{1}.`1 <> None /\
  HS.ick{1} = (hkdf ck0 (dec HS.skR{1} m1{1}.`1)).`1 /\
  m1{1}.`3 = seal0 (hkdf ck0 (dec HS.skR{1} m1{1}.`1)).`2 0
               (mixpk (mixct HS.hR{1} m1{1}.`1) m1{1}.`2) /\
  HS.ih{1} = mixtag (mixpk (mixct HS.hR{1} m1{1}.`1) m1{1}.`2) m1{1}.`3).
+ wp; rnd{1}; rnd{1}; rnd{1}; rnd{1}; auto => />.
  rewrite kg_ll /= => -[pkR skR] hR /=.
  rewrite (enc_ll pkR skR hR) /= => -[s1 c1] h1 /= [pkI skI] hI /= [pkE skE] hE /=.
  by rewrite hI hE (dec_correct pkR skR s1 c1 hR h1).
seq 1 0 : (
  HS.ist{1} = 0 /\ HS.rst{1} = 1 /\ HS.key{1} = None /\
  (HS.pkI{1}, HS.skI{1}) \in kg /\
  o2{1} <> None /\ dec HS.esk{1} (oget o2{1}).`1 <> None /\
  HS.rck{1} = (hkdf HS.ick{1} (dec HS.esk{1} (oget o2{1}).`1)).`1 /\
  HS.rtk{1} = (hkdf HS.ick{1} (dec HS.esk{1} (oget o2{1}).`1)).`2 /\
  (oget o2{1}).`2 = seal0 HS.rtk{1} 0 (mixct HS.ih{1} (oget o2{1}).`1) /\
  HS.rh{1} = mixtag (mixct HS.ih{1} (oget o2{1}).`1) (oget o2{1}).`2).
+ inline *; sp.
  rcondt{1} 1; first by auto.
  sp; rcondt{1} 1; first by auto.
  sp; rcondt{1} 1; first by auto => />; smt(open0_seal0).
  sp; rcondt{1} 1; first by auto => />; smt(pk_ok_kg).
  wp; rnd{1}; auto => />.
  by smt(enc_ll dec_correct).
seq 1 0 : (
  HS.ist{1} = 1 /\ HS.rst{1} = 1 /\ HS.key{1} = None /\
  (HS.pkI{1}, HS.skI{1}) \in kg /\
  HS.ick{1} = HS.rck{1} /\ HS.itk{1} = HS.rtk{1} /\
  o3{1} = Some (sealpk HS.rtk{1} 1 HS.rh{1} HS.pkI{1},
                seal0 HS.rtk{1} 2
                  (mixcpk HS.rh{1} (sealpk HS.rtk{1} 1 HS.rh{1} HS.pkI{1}))) /\
  HS.ih{1} = mixtag (mixcpk HS.rh{1} (oget o3{1}).`1) (oget o3{1}).`2).
+ by inline *; auto => />; smt(open0_seal0).
seq 1 0 : (
  HS.ist{1} = 1 /\ HS.key{1} = None /\ o4{1} <> None /\
  openct HS.itk{1} 3 HS.ih{1} (oget o4{1}).`1 <> None /\
  dec HS.skI{1} (oget (openct HS.itk{1} 3 HS.ih{1} (oget o4{1}).`1)) <> None /\
  (oget o4{1}).`2 =
    seal0 (hkdf HS.ick{1}
             (dec HS.skI{1}
                (oget (openct HS.itk{1} 3 HS.ih{1} (oget o4{1}).`1)))).`2 0
      (mixcct HS.ih{1} (oget o4{1}).`1)).
+ inline *; sp.
  rcondt{1} 1; first by auto.
  sp; rcondt{1} 1; first by auto => />; smt(openpk_sealpk).
  sp; rcondt{1} 1; first by auto => />; smt(open0_seal0 openpk_sealpk).
  sp; rcondt{1} 1; first by auto => />; smt(pk_ok_kg openpk_sealpk).
  wp; rnd{1}; auto => />.
  move=> &1 hI; rewrite openpk_sealpk /= (enc_ll _ _ hI) /= => -[s3 c3] h3 /=.
  by rewrite !openct_sealct /= (dec_correct _ _ _ _ hI h3).
by inline *; auto => />; smt(open0_seal0).
qed.

(* An adversary that only forwards makes the initiator accept, always. *)
lemma fwd_accepts &m :
  Pr[KX(RealKey, Fwd).main() @ &m : res] = 1%r.
proof.
have <- : Pr[Idle.main() @ &m : true] = 1%r.
+ by byphoare => //; proc.
by byequiv fwd_true.
qed.

end section.

print fwd_accepts.
