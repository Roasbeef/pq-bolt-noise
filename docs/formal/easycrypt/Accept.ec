(* The game is not vacuous on its honest path: an adversary that only
   forwards each act to the session it is meant for makes the initiator
   accept, always.

   LeakAttack.ec already shows that the initiator can accept, but there the
   adversary plays the responder itself. Here both sessions of the game run,
   and the adversary Fwd is a wire. The lemma needs both halves of the
   hybrid KEM and the AEAD to be correct and the honest distributions to be
   lossless, and it is about the real Mode only. *)

require import AllCore Distr FMap List.
require import Handshake.

module Fwd (O : HSOracles) = {
  proc run(pkR : pkey, pkI : pkey, skI : skey, m1 : act1, esk : skey,
           dskR : dsk) : bool = {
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

(* A hybrid key pair as HK.keygen makes one. *)
op honest (k : pkey * skey) : bool =
  (k.`1.`1, k.`2.`1) \in kg /\ (k.`1.`2, k.`2.`2) \in dkg.

(* The chaining key, key and handshake hash after act one, as both sides
   compute them from the responder's public key, the nonce and the
   initiator's ephemeral key. *)
op ck1 (pkR : pkey) (n : nonce) : word =
  (hkdfn (hkdf3 ck0 (tid pkR)).`1 n).`1.

op tk1 (pkR : pkey) (n : nonce) : word =
  (hkdfn (hkdf3 ck0 (tid pkR)).`1 n).`2.

op h1 (pkR : pkey) (n : nonce) (pkE : pkey) : hstate =
  mixpk (mixn (mixw h0 (hkdf3 ck0 (tid pkR)).`2) n) pkE.

section.

(* The ML-KEM half is perfectly correct and its distributions are lossless
   on honest keys, and an honestly generated ML-KEM public key parses. *)
declare axiom dec_correct (pk : mpk) (sk : msk) (s : word) (c : mct) :
  (pk, sk) \in kg => (s, c) \in enc pk => dec sk c = Some s.

declare axiom kg_ll : is_lossless kg.

declare axiom enc_ll (pk : mpk) (sk : msk) :
  (pk, sk) \in kg => is_lossless (enc pk).

declare axiom mpk_ok_kg (pk : mpk) (sk : msk) : (pk, sk) \in kg => mpk_ok pk.

(* The Diffie-Hellman half is correct on honest keys: key generation always
   returns, an honest public key parses, and the two parties of an exchange
   compute the same value. *)
declare axiom dkg_ll : is_lossless dkg.

declare axiom dpk_ok_dkg (pk : dpk) (sk : dsk) : (pk, sk) \in dkg => dpk_ok pk.

declare axiom dh_comm (p1 p2 : dpk) (s1 s2 : dsk) :
  (p1, s1) \in dkg => (p2, s2) \in dkg => dh s1 p2 = dh s2 p1.

(* So an honest hybrid key parses, and the hybrid is correct on it. *)
lemma pk_ok_honest (k : pkey * skey) : honest k => pk_ok k.`1.
proof.
case: k => -[mp dp] [ms ds] [/= hm hd].
by rewrite /pk_ok /= (mpk_ok_kg _ _ hm) (dpk_ok_dkg _ _ hd).
qed.

lemma hdec_honest (k : pkey * skey) (sc : word * mct) (e : dpk * dsk) :
  honest k => sc \in enc k.`1.`1 => e \in dkg =>
  hdec k.`2 (sc.`2, e.`1) = Some (sc.`1, dh e.`2 k.`1.`2).
proof.
case: k => -[mp dp] [ms ds]; case: sc => s c; case: e => ep es /= [hm hd] hs he.
rewrite /hdec /= (dec_correct mp ms s c hm hs) /= (dpk_ok_dkg ep es he) /=.
by rewrite (dh_comm dp ep ds es hd he).
qed.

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
(* Act one, as the game makes it. *)
seq 30 0 : (
  HS.ist{1} = 0 /\ HS.rst{1} = 0 /\ HS.key{1} = None /\
  honest (HS.pkI{1}, HS.skI{1}) /\ honest (HS.pkR{1}, HS.skR{1}) /\
  honest (m1{1}.`2, HS.esk{1}) /\
  HS.ick{1} = ck1 HS.pkR{1} m1{1}.`1 /\
  m1{1}.`3 = seal0 (tk1 HS.pkR{1} m1{1}.`1) 0 (h1 HS.pkR{1} m1{1}.`1 m1{1}.`2) /\
  HS.ih{1} = mixtag (h1 HS.pkR{1} m1{1}.`1 m1{1}.`2) m1{1}.`3).
+ inline HK.keygen.
  wp; rnd{1}; wp; rnd{1}; rnd{1}; wp; rnd{1}; rnd{1}; wp; rnd{1}; rnd{1}.
  auto => />.
  by rewrite kg_ll dkg_ll /= => *; rewrite -!pairS.
(* Act two, from the responder. *)
seq 1 0 : (
  HS.ist{1} = 0 /\ HS.rst{1} = 1 /\ HS.key{1} = None /\
  honest (HS.pkI{1}, HS.skI{1}) /\ honest (HS.pkR{1}, HS.skR{1}) /\
  o2{1} <> None /\ hdec HS.esk{1} (oget o2{1}).`1 <> None /\
  HS.rck{1} = (hkdf HS.ick{1} (hdec HS.esk{1} (oget o2{1}).`1)).`1 /\
  HS.rtk{1} = (hkdf HS.ick{1} (hdec HS.esk{1} (oget o2{1}).`1)).`2 /\
  (oget o2{1}).`2 = sealpk HS.rtk{1} 0 (mixct HS.ih{1} (oget o2{1}).`1) HS.pkR{1} /\
  (oget o2{1}).`3 =
    seal0 HS.rtk{1} 1 (mixcpk (mixct HS.ih{1} (oget o2{1}).`1) (oget o2{1}).`2) /\
  HS.rh{1} =
    mixtag (mixcpk (mixct HS.ih{1} (oget o2{1}).`1) (oget o2{1}).`2) (oget o2{1}).`3).
+ inline *; sp.
  rcondt{1} 1; first by auto.
  sp; rcondt{1} 1; first by auto => />; smt(open0_seal0).
  sp; rcondt{1} 1; first by auto => />; smt(mpk_ok_kg dpk_ok_dkg).
  wp; rnd{1}; rnd{1}; auto => />.
  move=> &1 ckL tkL h3 hn hI1 hI2 hR1 hR2 hE1 hE2 hc1.
  rewrite (enc_ll _ _ hE1) dkg_ll /= => e he d hd.
  have := hdec_honest (m1{1}.`2, HS.esk{1}) e d _ he hd.
  - by rewrite /honest /= hE1 hE2.
  move=> /= ->; rewrite /ck1 /h1; smt().
(* Act three, from the initiator. *)
seq 1 0 : (
  HS.ist{1} = 1 /\ HS.rst{1} = 1 /\ HS.key{1} = None /\
  honest (HS.pkI{1}, HS.skI{1}) /\
  o3{1} <> None /\
  openct HS.rtk{1} 2 HS.rh{1} (oget o3{1}).`1 <> None /\
  hdec HS.skR{1} (oget (openct HS.rtk{1} 2 HS.rh{1} (oget o3{1}).`1)) <> None /\
  HS.ick{1} =
    (hkdf HS.rck{1}
       (hdec HS.skR{1} (oget (openct HS.rtk{1} 2 HS.rh{1} (oget o3{1}).`1)))).`1 /\
  HS.itk{1} =
    (hkdf HS.rck{1}
       (hdec HS.skR{1} (oget (openct HS.rtk{1} 2 HS.rh{1} (oget o3{1}).`1)))).`2 /\
  (oget o3{1}).`2 = sealpk HS.itk{1} 0 (mixcct HS.rh{1} (oget o3{1}).`1) HS.pkI{1} /\
  (oget o3{1}).`3 =
    seal0 HS.itk{1} 1 (mixcpk (mixcct HS.rh{1} (oget o3{1}).`1) (oget o3{1}).`2) /\
  HS.ih{1} =
    mixtag (mixcpk (mixcct HS.rh{1} (oget o3{1}).`1) (oget o3{1}).`2) (oget o3{1}).`3).
+ inline *; sp.
  rcondt{1} 1; first by auto.
  sp; rcondt{1} 1; first by auto.
  sp; rcondt{1} 1; first by auto => />; smt(openpk_sealpk).
  sp; rcondt{1} 1; first by auto => />; smt(open0_seal0 openpk_sealpk).
  sp; rcondt{1} 1; first by auto => />; smt(openpk_sealpk mpk_ok_kg dpk_ok_dkg).
  wp; rnd{1}; rnd{1}; auto => />.
  move=> &1 hck hoss hm hI1 hI2 hR1 hR2 ho2 hd2 hc2 ht2.
  have htk : tk0{1} = (hkdf HS.ick{1} (hdec HS.esk{1} (oget o2{1}).`1)).`2 by smt().
  rewrite htk hc2 openpk_sealpk /= (enc_ll _ _ hR1) dkg_ll /= => e he d hd.
  rewrite !openct_sealct /=.
  have := hdec_honest (HS.pkR{1}, HS.skR{1}) e d _ he hd.
  - by rewrite /honest /= hR1 hR2.
  move=> /= ->; smt().
(* Act four, from the responder. *)
seq 1 0 : (
  HS.ist{1} = 1 /\ HS.key{1} = None /\ o4{1} <> None /\
  openct HS.itk{1} 2 HS.ih{1} (oget o4{1}).`1 <> None /\
  hdec HS.skI{1} (oget (openct HS.itk{1} 2 HS.ih{1} (oget o4{1}).`1)) <> None /\
  (oget o4{1}).`2 =
    seal0 (hkdf HS.ick{1}
             (hdec HS.skI{1}
                (oget (openct HS.itk{1} 2 HS.ih{1} (oget o4{1}).`1)))).`2 0
      (mixcct HS.ih{1} (oget o4{1}).`1)).
+ inline *; sp.
  rcondt{1} 1; first by auto.
  sp; rcondt{1} 1; first by auto.
  sp; rcondt{1} 1; first by auto.
  sp; rcondt{1} 1; first by auto => />; smt(openpk_sealpk).
  sp; rcondt{1} 1; first by auto => />; smt(open0_seal0 openpk_sealpk).
  sp; rcondt{1} 1; first by auto => />; smt(openpk_sealpk mpk_ok_kg dpk_ok_dkg).
  wp; rnd{1}; rnd{1}; auto => />.
  move=> &1 hck hoc hm hI1 hI2 ho3 hoc3 hd3 hp3 ht3.
  have htk : tk0{1} = (hkdf HS.rck{1}
    (hdec HS.skR{1} (oget (openct HS.rtk{1} 2 HS.rh{1} (oget o3{1}).`1)))).`2.
  + by smt().
  rewrite htk hp3 openpk_sealpk /= (enc_ll _ _ hI1) dkg_ll /= => e he d hd.
  rewrite !openct_sealct /=.
  have := hdec_honest (HS.pkI{1}, HS.skI{1}) e d _ he hd.
  - by rewrite /honest /= hI1 hI2.
  move=> /= ->; smt().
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
