(* The initiator's transport keys are indistinguishable from uniform if the
   ML-KEM half of the responder's static key is not compromised, whatever
   becomes of the Diffie-Hellman half.

   The proof is a chain of exact game equalities around three kinds of
   assumption step, written once for either Mode:

     KX(M)                              = IND_CCA_P(K, B(M)).main(false)   (hop_kem)
     IND_CCA_P(K, B(M)).main(true)      = KSG(Init0, KSa, DP(M))           (hop_sched)
     KSG(Init0, KSa, DP(M)) to KSG(Init4, KS4, DP(M))                      (ks_bound)
     KSG(Init4, KS4, DP(RealKey))       = KSG(Init4, KS4, DP(RandKey))     (hop_final)

   The IND-CCA advantage of the ML-KEM half pays for replacing the act one
   ML-KEM secret by a uniform value. ks_bound, from Schedule.ec, pays for
   replacing every key derived from it, under any Diffie-Hellman value, by
   an independent uniform value. After that the transport keys are a fresh
   pair whichever Mode is used. *)

require import AllCore Distr FMap List.
require import Handshake Schedule.

(* ---------------------------------------------------------------------- *)
(* The two sessions again, written for the reductions. They differ from HS
   in two ways.

   No chaining key that descends from the honest act one ML-KEM secret is
   held here. Such a key is named by the Diffie-Hellman value mixed in with
   that secret (iz for the initiator, rz for the responder) and by the later
   secrets mixed into it (ix2 and rx2), and every use goes through the key
   schedule S.

   The responder decapsulates the ML-KEM half through the oracle DO, and
   only when act one carries an ML-KEM ciphertext other than the
   initiator's. When it carries the initiator's own, whatever Diffie-Hellman
   half comes with it, the responder is on a chain of the honest ML-KEM
   secret (rhon) and uses S at its own Diffie-Hellman value. That value is
   the initiator's when the Diffie-Hellman half is the initiator's too, and
   may be any other value otherwise. *)
module SO (M : Mode) (S : KS) (DO : KEM.Oracles_CCA) : HSOracles = {
  var skI, esk : skey
  var dskR : dsk
  var pkI : pkey
  var ct1 : mct
  var hR : hstate

  var iz : dh_t
  var ix2 : ss
  var ih : hstate
  var itk : word
  var ist : int
  var key : (word * word) option

  var rhon : bool
  var rz : dh_t
  var rx2 : ss
  var rck : word
  var rh : hstate
  var rtk : word
  var rst : int

  proc r1(m : act1) : act2 option = {
    var r : act2 option;
    var h : hstate;
    var oms : word option;
    var z : dh_t;
    var ck, tk : word;
    var es : ss * ctxt;
    var c2 : tag_t;

    r <- None;
    if (rst = 0) {
      rst <- 3;
      h <- mixpk hR m.`1;
      if (m.`2.`1 = ct1) {
        if (dpk_ok m.`2.`2) {
          z <- dh dskR m.`2.`2;
          tk <@ S.tk1(z);
          h <- mixct h m.`2;
          if (open0 tk 0 h m.`3) {
            h <- mixtag h m.`3;
            if (pk_ok m.`1) {
              es <@ HK.encaps(m.`1);
              h <- mixct h es.`2;
              tk <@ S.tk2(z, es.`1);
              c2 <- seal0 tk 0 h;
              h <- mixtag h c2;
              rhon <- true;
              rz <- z;
              rx2 <- es.`1;
              rtk <- tk;
              rh <- h;
              rst <- 1;
              r <- Some (es.`2, c2);
            }
          }
        }
      } else {
        oms <@ DO.decaps(m.`2.`1);
        if (dpk_ok m.`2.`2 /\ oms <> None) {
          (ck, tk) <- hkdf ck0 (Some (oget oms, dh dskR m.`2.`2));
          h <- mixct h m.`2;
          if (open0 tk 0 h m.`3) {
            h <- mixtag h m.`3;
            if (pk_ok m.`1) {
              es <@ HK.encaps(m.`1);
              h <- mixct h es.`2;
              (ck, tk) <- hkdf ck (Some es.`1);
              c2 <- seal0 tk 0 h;
              h <- mixtag h c2;
              rhon <- false;
              rck <- ck;
              rtk <- tk;
              rh <- h;
              rst <- 1;
              r <- Some (es.`2, c2);
            }
          }
        }
      }
    }
    return r;
  }

  proc r3(m : act3) : act4 option = {
    var r : act4 option;
    var h : hstate;
    var opk : pkey option;
    var tk : word;
    var es : ss * ctxt;
    var c4 : cct_t;
    var t4 : tag_t;

    r <- None;
    if (rst = 1) {
      rst <- 3;
      opk <- openpk rtk 1 rh m.`1;
      if (opk <> None) {
        h <- mixcpk rh m.`1;
        if (open0 rtk 2 h m.`2) {
          h <- mixtag h m.`2;
          if (pk_ok (oget opk)) {
            es <@ HK.encaps(oget opk);
            c4 <- sealct rtk 3 h es.`2;
            h <- mixcct h c4;
            if (rhon) {
              tk <@ S.tk3(rz, rx2, es.`1);
            } else {
              tk <- (hkdf rck (Some es.`1)).`2;
            }
            t4 <- seal0 tk 0 h;
            rst <- 2;
            r <- Some (c4, t4);
          }
        }
      }
    }
    return r;
  }

  proc i2(m : act2) : act3 option = {
    var r : act3 option;
    var h : hstate;
    var oss : ss option;
    var tk : word;
    var c3 : cpk_t;
    var t3 : tag_t;

    r <- None;
    if (ist = 0) {
      ist <- 3;
      h <- mixct ih m.`1;
      oss <- hdec esk m.`1;
      if (oss <> None) {
        tk <@ S.tk2(iz, oget oss);
        if (open0 tk 0 h m.`2) {
          h <- mixtag h m.`2;
          c3 <- sealpk tk 1 h pkI;
          h <- mixcpk h c3;
          t3 <- seal0 tk 2 h;
          h <- mixtag h t3;
          ix2 <- oget oss;
          itk <- tk;
          ih <- h;
          ist <- 1;
          r <- Some (c3, t3);
        }
      }
    }
    return r;
  }

  proc i4(m : act4) : bool = {
    var r : bool;
    var h : hstate;
    var oct : ctxt option;
    var oss : ss option;
    var tk : word;
    var ks : word * word;

    r <- false;
    if (ist = 1) {
      ist <- 3;
      oct <- openct itk 3 ih m.`1;
      if (oct <> None) {
        h <- mixcct ih m.`1;
        oss <- hdec skI (oget oct);
        if (oss <> None) {
          tk <@ S.tk3(iz, ix2, oget oss);
          if (open0 tk 0 h m.`2) {
            ks <@ S.fin(iz, ix2, oget oss);
            ks <@ M.pick(ks);
            key <- Some ks;
            ist <- 2;
            r <- true;
          }
        }
      }
    }
    return r;
  }

  proc test() : (word * word) option = {
    return key;
  }
}.

(* Everything after the responder's ML-KEM key pair and the act one ML-KEM
   encapsulation: the responder's Diffie-Hellman key pair, the other key
   pairs, the Diffie-Hellman half of act one, the rest of act one, and the
   adversary. *)
module Body (M : Mode) (A : Adv) (S : KS) (DO : KEM.Oracles_CCA) = {
  proc run(pk : mpk, c : mct) : bool = {
    var dR, d1 : dpk * dsk;
    var kI, kE : pkey * skey;
    var pkR : pkey;
    var h : hstate;
    var tk : word;
    var c1 : tag_t;
    var b' : bool;

    dR <$ dkg;
    d1 <$ dkg;
    kI <@ HK.keygen();
    kE <@ HK.keygen();
    pkR <- (pk, dR.`1);
    SO.dskR <- dR.`2;
    SO.pkI <- kI.`1;
    SO.skI <- kI.`2;
    SO.esk <- kE.`2;
    SO.ct1 <- c;
    SO.iz <- dh d1.`2 dR.`1;
    SO.hR <- h0 pkR;
    h <- mixpk SO.hR kE.`1;
    tk <@ S.tk1(SO.iz);
    h <- mixct h (c, d1.`1);
    c1 <- seal0 tk 0 h;
    SO.ih <- mixtag h c1;
    SO.ist <- 0;
    SO.key <- None;
    SO.rst <- 0;
    SO.rhon <- false;
    SO.ix2 <- witness;
    SO.rz <- witness;
    SO.rx2 <- witness;
    SO.rck <- witness;
    SO.rtk <- witness;
    SO.itk <- witness;
    SO.rh <- witness;
    b' <@ A(SO(M, S, DO)).run(pkR, kI.`1, kI.`2, (kE.`1, (c, d1.`1), c1), kE.`2, dR.`2);
    return b';
  }
}.

(* The reduction to the IND-CCA game of the ML-KEM half. The challenge
   public key is the ML-KEM half of the responder's static key, the
   challenge ciphertext is the ML-KEM half of the one in act one, and the
   challenge key takes the place of the act one ML-KEM secret. The reduction
   makes every Diffie-Hellman key itself. The responder asks the
   decapsulation oracle about any other ML-KEM ciphertext, at most once,
   since there is one responder session. BV.ks records the challenge key, so
   that the lemmas without perfect correctness can name the event that it
   is not what the challenge ciphertext decapsulates to. *)
module BV = {
  var ks : word
}.

module B (M : Mode) (A : Adv) (O : KEM.Oracles_CCA) = {
  proc distinguish(pk : mpk, k : word, c : mct) : bool = {
    var b';

    BV.ks <- k;
    KV.k <- k;
    KV.fdone <- false;
    b' <@ Body(M, A, KSa, O).run(pk, c);
    return b';
  }
}.

(* The same handshake as a program over the key schedule alone. It makes
   the responder's ML-KEM key pair itself and decapsulates with it. *)
module DP (M : Mode) (A : Adv) (S : KS) = {
  proc run() : bool = {
    var pk, sk, k, c, b';

    (pk, sk) <@ K.keygen();
    (k, c) <@ K.encaps(pk);
    KEM.O_CCA2_Default(K).init(sk, c);
    b' <@ Body(M, A, S, KEM.O_CCA2_Default(K)).run(pk, c);
    return b';
  }
}.

(* ---------------------------------------------------------------------- *)
(* The steps that need no hypothesis. *)
section.

declare module A <: Adv {
  -HS, -SO, -KV, -BV, -IkmReal, -IkmIdeal, -MuReal, -MuIdeal, -KEM.O_CCA2_Default
}.

section Generic.

declare module M <: Mode {
  -A, -HS, -SO, -KV, -BV, -IkmReal, -IkmIdeal, -MuReal, -MuIdeal, -KEM.O_CCA2_Default
}.

(* With a uniform key in place of the act one ML-KEM secret, B is the handshake
   over the real key schedule. *)
lemma hop_sched &m :
  Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(true) @ &m : res]
  = Pr[KSG(Init0, KSa, DP(M, A)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
swap{1} 6 -5.
wp; call (_: ={glob SO, KV.k, KV.fdone, glob KEM.O_CCA2_Default, glob M});
  first 5 by sim.
by auto.
qed.

end section Generic.

(* In the ideal schedule the transport keys are a fresh uniform pair, so
   handing the adversary another fresh pair instead changes nothing. *)
lemma hop_final &m :
  Pr[KSG(Init4, KS4, DP(RealKey, A)).main() @ &m : res]
  = Pr[KSG(Init4, KS4, DP(RandKey, A)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: ={glob SO, KV.t1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default}).
+ by sim.
+ by sim.
+ by sim.
+ proc.
  seq 1 1 : (={m, r, glob SO, KV.t1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default}); first by auto.
  if => //.
  seq 2 2 : (={m, r, oct, glob SO, KV.t1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default}); first by auto.
  if => //.
  seq 2 2 : (={m, r, oct, h, oss, glob SO, KV.t1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default});
    first by auto.
  if => //.
  seq 1 1 : (={m, r, oct, h, oss, tk, glob SO, KV.t1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default});
    first by sim.
  if => //.
  inline RealKey.pick RandKey.pick KS4.fin.
  seq 4 4 : (={glob SO, KV.t1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default}); first by sim.
  by wp; rnd; rnd; wp; rnd{2}; rnd{2}; auto => />; smt(dword_ll).
+ by sim.
by sim : (={glob A, glob SO, KV.t1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default} /\ ={pkR, kI, kE, c0, d1, c1, dR}).
qed.

end section.

(* ---------------------------------------------------------------------- *)
(* The target lemma under perfect correctness of the KEM. *)
section.

declare module A <: Adv {
  -HS, -SO, -KV, -BV, -IkmReal, -IkmIdeal, -MuReal, -MuIdeal, -KEM.O_CCA2_Default
}.

(* The ML-KEM half is perfectly correct: an honestly made ciphertext
   always decapsulates to its secret under an honestly made key. README.md
   says which KEMs meet this. Nothing is asked of the Diffie-Hellman half. *)
declare axiom dec_correct (pk : mpk) (sk : msk) (s : word) (c : mct) :
  (pk, sk) \in kg => (s, c) \in enc pk => dec sk c = Some s.

section Generic.

declare module M <: Mode {
  -A, -HS, -SO, -KV, -BV, -IkmReal, -IkmIdeal, -MuReal, -MuIdeal, -KEM.O_CCA2_Default
}.

(* The relation between the game and the reduction, with ok the fact that
   the challenge ML-KEM ciphertext decapsulates to the stored key. *)
op rel (ok : bool)
  (skR : skey) (skI esk : skey) (pkI : pkey) (hR ih : hstate) (itk : word)
  (ist : int) (key : (word * word) option) (rh : hstate) (rtk : word)
  (rst : int) (ick rck : word)
  (sk : msk) (c' : mct) (k : word) (fdone : bool)
  (dskR : dsk) (ct1 : mct) (skI' esk' : skey) (pkI' : pkey) (hR' ih' : hstate)
  (itk' : word) (ist' : int) (key' : (word * word) option) (rh' : hstate)
  (rtk' : word) (rst' : int) (iz : dh_t) (ix2 : ss) (rhon : bool) (rz : dh_t)
  (rx2 : ss) (rck' : word) : bool =
  skR = (sk, dskR) /\ c' = ct1 /\ (ok => dec sk ct1 = Some k) /\
  skI = skI' /\ esk = esk' /\ pkI = pkI' /\ hR = hR' /\ ih = ih' /\
  itk = itk' /\ ist = ist' /\ key = key' /\ rh = rh' /\ rtk = rtk' /\
  rst = rst' /\
  (ist' = 0 => ick = (hkdf ck0 (Some (k, iz))).`1) /\
  (ist' = 1 => ick = (hkdf (hkdf ck0 (Some (k, iz))).`1 (Some ix2)).`1) /\
  (rst' = 1 =>
     rck = if rhon then (hkdf (hkdf ck0 (Some (k, rz))).`1 (Some rx2)).`1
           else rck') /\
  ((ist' = 0 \/ ist' = 1) => !fdone).

(* With the real key, B is the handshake game exactly. B's responder uses
   the challenge key where the game's responder decapsulates the
   initiator's ML-KEM ciphertext, which is the same value by dec_correct.
   The chaining keys the game holds are the ones the schedule computes from
   the stored secrets. *)
lemma hop_kem &m :
  Pr[KX(M, A).main() @ &m : res]
  = Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res].
proof.
byequiv => //; proc; inline *.
wp.
call (_:
  ={glob M} /\
  rel true HS.skR{1} HS.skI{1} HS.esk{1} HS.pkI{1} HS.hR{1} HS.ih{1} HS.itk{1}
    HS.ist{1} HS.key{1} HS.rh{1} HS.rtk{1} HS.rst{1} HS.ick{1} HS.rck{1}
    KEM.O_CCA2_Default.sk{2} KEM.O_CCA2_Default.c'{2} KV.k{2} KV.fdone{2}
    SO.dskR{2} SO.ct1{2} SO.skI{2} SO.esk{2} SO.pkI{2} SO.hR{2} SO.ih{2}
    SO.itk{2} SO.ist{2} SO.key{2} SO.rh{2} SO.rtk{2} SO.rst{2} SO.iz{2}
    SO.ix2{2} SO.rhon{2} SO.rz{2} SO.rx2{2} SO.rck{2}).
(* r1 *)
+ proc; sp.
  if; first by move=> />.
  - sp.
    case (m{2}.`2.`1 = SO.ct1{2}).
    + rcondt{2} 1; first by auto.
      inline *; sp.
      if; first by move=> /> /#.
      * sp; if; first by move=> /> /#.
        + sp; if; first by move=> />.
          - by wp; rnd; rnd; auto => /> /#.
          by auto => /> /#.
        by auto => /> /#.
      by auto => /> /#.
    rcondf{2} 1; first by auto.
    inline *; sp 0 1.
    rcondt{2} 1; first by auto => /> /#.
    sp.
    if; first by move=> /> /#.
    + sp; if; first by move=> /> /#.
      * sp; if; first by move=> />.
        + by wp; rnd; rnd; auto => /> /#.
        by auto => /> /#.
      by auto => /> /#.
    by auto => /> /#.
  by auto => /> /#.
(* r3 *)
+ proc; sp.
  if; first by move=> />.
  - sp; if; first by move=> />.
    + sp; if; first by move=> />.
      * sp; if; first by move=> />.
        + by inline *; auto => /> /#.
        by auto => /> /#.
      by auto => /> /#.
    by auto => /> /#.
  by auto => /> /#.
(* i2 *)
+ by proc; inline *; auto => /> /#.
(* i4 *)
+ proc; sp.
  if; first by move=> />.
  - sp; if; first by move=> />.
    + sp; if; first by move=> />.
      * inline KSa.tk3; sp; if; first by move=> /> /#.
        + inline KSa.fin; sp.
          rcondt{2} 1; first by auto => /> /#.
          by wp; call (_: true); auto => /> /#.
        by auto => /> /#.
      by auto => /> /#.
    by auto => /> /#.
  by auto => /> /#.
(* test *)
+ by proc; auto => /> /#.
swap{2} 20 -16.
wp; rnd; rnd; wp; rnd; rnd; wp; rnd; wp; rnd{2}; wp; rnd; wp; rnd; wp; rnd; auto => />.
move=> [pk sk] hkg _ _ [s c] henc *.
exact (dec_correct pk sk s c hkg henc).
qed.

end section Generic.

(* The target lemma. The game is KX: one initiator session, one responder
   session, an adversary that controls the network and is given every
   secret key except the ML-KEM half of the responder's static one. The
   advantage in telling the initiator's transport keys from a fresh uniform
   pair is at most the IND-CCA advantage of the ML-KEM half against B, plus
   the first key derivation assumption against CA, plus the multi-key PRF
   advantage of HKDF against CB, CC and CD, each once per Mode. *)
lemma initiator_key_secrecy &m :
  `|Pr[KX(RealKey, A).main() @ &m : res] - Pr[KX(RandKey, A).main() @ &m : res]|
  <=
  `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(true) @ &m : res]|
  + `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(true) @ &m : res]|
  + `|Pr[IkmGame(IkmReal, CA(DP(RealKey, A))).main() @ &m : res]
    - Pr[IkmGame(IkmIdeal, CA(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[IkmGame(IkmReal, CA(DP(RandKey, A))).main() @ &m : res]
    - Pr[IkmGame(IkmIdeal, CA(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CB(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CB(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CC(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CC(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CD(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CD(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CD(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CD(DP(RandKey, A))).main() @ &m : res]|.
proof.
rewrite (hop_kem RealKey &m) (hop_kem RandKey &m).
have := hop_sched A RealKey &m.
have := hop_sched A RandKey &m.
have := ks_bound (DP(RealKey, A)) &m.
have := ks_bound (DP(RandKey, A)) &m.
have := hop_final A &m.
smt().
qed.

end section.

print initiator_key_secrecy.

(* ---------------------------------------------------------------------- *)
(* The library's correctness game for the ML-KEM half, followed by the key
   generations the reduction makes before it runs the adversary: two
   Diffie-Hellman key pairs and two hybrid key pairs. Its failure
   probability is at most the correctness game's (corrX_le): if a key
   generation can fail to produce a result, runs are only lost. *)
module CorrX = {
  proc main() : bool = {
    var b, dR, d1, kI, kE;

    b <@ KEM.Correctness(K).main();
    dR <$ dkg;
    d1 <$ dkg;
    kI <@ HK.keygen();
    kE <@ HK.keygen();
    return b;
  }
}.

lemma corr_ph &m :
  phoare[KEM.Correctness(K).main : true ==> !res]
  <= Pr[KEM.Correctness(K).main() @ &m : !res].
proof.
bypr => &m'; split; first by rewrite Pr[mu_ge0].
move=> _; byequiv (_: true ==> ={res}) => //.
by proc; inline *; auto.
qed.

lemma corrX_le &m :
  Pr[CorrX.main() @ &m : !res] <= Pr[KEM.Correctness(K).main() @ &m : !res].
proof.
byphoare (_: true ==> !res) => //.
proc.
seq 1 : (!b) (Pr[KEM.Correctness(K).main() @ &m : !res]) 1%r _ 0%r => //.
+ by call (corr_ph &m).
by hoare; inline *; auto.
qed.

(* ---------------------------------------------------------------------- *)
(* The target lemma with a decapsulation failure rate in place of perfect
   correctness, for an ML-KEM half that is not perfectly correct. The price
   is three hypotheses: the adversary terminates whenever its oracles do,
   ML-KEM encapsulation to a key that parses always returns, and
   Diffie-Hellman key generation always returns. The last two make the
   responder's hybrid encapsulations, which run inside the oracles,
   terminate. *)
section.

declare module A <: Adv {
  -HS, -SO, -KV, -BV, -IkmReal, -IkmIdeal, -MuReal, -MuIdeal, -KEM.O_CCA2_Default
}.

declare axiom A_ll (O <: HSOracles {-A}) :
  islossless O.r1 => islossless O.r3 => islossless O.i2 =>
  islossless O.i4 => islossless O.test => islossless A(O).run.

declare axiom enc_ok_ll (pk : mpk) : mpk_ok pk => is_lossless (enc pk).

declare axiom dkg_ll : is_lossless dkg.

section Generic.

declare module M <: Mode {
  -A, -HS, -SO, -KV, -BV, -IkmReal, -IkmIdeal, -MuReal, -MuIdeal, -KEM.O_CCA2_Default
}.

declare axiom M_ll : islossless M.pick.

(* The game's oracles terminate. *)
lemma hs_r1_ll : islossless HS(M).r1.
proof.
proc; sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
by inline *; auto => />; smt(enc_ok_ll dkg_ll).
qed.

lemma hs_r3_ll : islossless HS(M).r3.
proof.
proc; sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
by inline *; auto => />; smt(enc_ok_ll dkg_ll).
qed.

lemma hs_i2_ll : islossless HS(M).i2.
proof. by proc; auto. qed.

lemma hs_i4_ll : islossless HS(M).i4.
proof.
proc; sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
by wp; call M_ll; auto.
qed.

lemma hs_test_ll : islossless HS(M).test.
proof. by proc. qed.

(* The Mode terminates and cannot touch the three values the failure
   event reads. *)
lemma pick_pres (P : msk -> mct -> word -> bool) :
  phoare[M.pick :
    P KEM.O_CCA2_Default.sk SO.ct1 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct1 BV.ks] = 1%r.
proof.
conseq M_ll (_: P KEM.O_CCA2_Default.sk SO.ct1 BV.ks
              ==> P KEM.O_CCA2_Default.sk SO.ct1 BV.ks) => //.
by proc (P KEM.O_CCA2_Default.sk SO.ct1 BV.ks).
qed.

(* The reduction's oracles terminate, and they leave those values alone. *)
lemma so_r1_pres (P : msk -> mct -> word -> bool) :
  phoare[SO(M, KSa, KEM.O_CCA2_Default(K)).r1 :
    P KEM.O_CCA2_Default.sk SO.ct1 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct1 BV.ks] = 1%r.
proof.
proc; inline *; sp; if; last by auto.
sp; if.
+ sp; if; last by auto.
  sp; if; last by auto.
  sp; if; last by auto.
  by inline *; auto => />; smt(enc_ok_ll dkg_ll).
seq 4 : (P KEM.O_CCA2_Default.sk SO.ct1 BV.ks) => //;
  [by auto | | by hoare; auto => /> /#].
sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
by inline *; auto => />; smt(enc_ok_ll dkg_ll).
qed.

lemma so_r3_pres (P : msk -> mct -> word -> bool) :
  phoare[SO(M, KSa, KEM.O_CCA2_Default(K)).r3 :
    P KEM.O_CCA2_Default.sk SO.ct1 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct1 BV.ks] = 1%r.
proof.
proc; inline *; sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
by inline *; auto => />; smt(enc_ok_ll dkg_ll).
qed.

lemma so_i2_pres (P : msk -> mct -> word -> bool) :
  phoare[SO(M, KSa, KEM.O_CCA2_Default(K)).i2 :
    P KEM.O_CCA2_Default.sk SO.ct1 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct1 BV.ks] = 1%r.
proof. by proc; inline *; auto. qed.

lemma so_i4_pres (P : msk -> mct -> word -> bool) :
  phoare[SO(M, KSa, KEM.O_CCA2_Default(K)).i4 :
    P KEM.O_CCA2_Default.sk SO.ct1 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct1 BV.ks] = 1%r.
proof.
proc; sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
inline KSa.tk3; sp; if; last by auto.
inline KSa.fin; wp.
call (pick_pres P); wp; sp.
by if; auto => />; smt(dword_ll).
qed.

lemma so_test_pres (P : msk -> mct -> word -> bool) :
  phoare[SO(M, KSa, KEM.O_CCA2_Default(K)).test :
    P KEM.O_CCA2_Default.sk SO.ct1 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct1 BV.ks] = 1%r.
proof. by proc. qed.

(* So the adversary, run by the reduction, terminates and leaves them
   alone too. *)
lemma A_pres (P : msk -> mct -> word -> bool) :
  phoare[A(SO(M, KSa, KEM.O_CCA2_Default(K))).run :
    P KEM.O_CCA2_Default.sk SO.ct1 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct1 BV.ks] = 1%r.
proof.
proc (P KEM.O_CCA2_Default.sk SO.ct1 BV.ks) => //.
+ exact A_ll.
+ exact (so_r1_pres P).
+ exact (so_r3_pres P).
+ exact (so_i2_pres P).
+ exact (so_i4_pres P).
exact (so_test_pres P).
qed.

(* As hop_kem, except that the two games agree only when the challenge
   ciphertext decapsulates to the challenge key. That event is fixed before
   the adversary runs and no oracle changes it. *)
equiv kem_upto :
  KX(M, A).main ~ IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main :
  ={glob A, glob M} /\ !b{2}
  ==> dec KEM.O_CCA2_Default.sk{2} SO.ct1{2} = Some BV.ks{2} => ={res}.
proof.
proc; inline *.
wp.
call (_: dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks,
  ={glob M} /\ KV.k{2} = BV.ks{2} /\
  rel false HS.skR{1} HS.skI{1} HS.esk{1} HS.pkI{1} HS.hR{1} HS.ih{1} HS.itk{1}
    HS.ist{1} HS.key{1} HS.rh{1} HS.rtk{1} HS.rst{1} HS.ick{1} HS.rck{1}
    KEM.O_CCA2_Default.sk{2} KEM.O_CCA2_Default.c'{2} KV.k{2} KV.fdone{2}
    SO.dskR{2} SO.ct1{2} SO.skI{2} SO.esk{2} SO.pkI{2} SO.hR{2} SO.ih{2}
    SO.itk{2} SO.ist{2} SO.key{2} SO.rh{2} SO.rtk{2} SO.rst{2} SO.iz{2}
    SO.ix2{2} SO.rhon{2} SO.rz{2} SO.rx2{2} SO.rck{2}).
+ exact A_ll.
(* r1 *)
+ proc; sp.
  if; first by move=> />.
  - sp.
    case (m{2}.`2.`1 = SO.ct1{2}).
    + rcondt{2} 1; first by auto.
      inline *; sp.
      if; first by move=> /> /#.
      * sp; if; first by move=> /> /#.
        + sp; if; first by move=> />.
          - by wp; rnd; rnd; auto => /> /#.
          by auto => /> /#.
        by auto => /> /#.
      by auto => /> /#.
    rcondf{2} 1; first by auto.
    inline *; sp 0 1.
    rcondt{2} 1; first by auto => /> /#.
    sp.
    if; first by move=> /> /#.
    + sp; if; first by move=> /> /#.
      * sp; if; first by move=> />.
        + by wp; rnd; rnd; auto => /> /#.
        by auto => /> /#.
      by auto => /> /#.
    by auto => /> /#.
  by auto => /> /#.
+ by move=> &2 _; exact hs_r1_ll.
+ by move=> &1; exact (so_r1_pres (fun sk c k => dec sk c <> Some k)).
(* r3 *)
+ proc; sp.
  if; first by move=> />.
  - sp; if; first by move=> />.
    + sp; if; first by move=> />.
      * sp; if; first by move=> />.
        + by inline *; auto => /> /#.
        by auto => /> /#.
      by auto => /> /#.
    by auto => /> /#.
  by auto => /> /#.
+ by move=> &2 _; exact hs_r3_ll.
+ by move=> &1; exact (so_r3_pres (fun sk c k => dec sk c <> Some k)).
(* i2 *)
+ by proc; inline *; auto => /> /#.
+ by move=> &2 _; exact hs_i2_ll.
+ by move=> &1; exact (so_i2_pres (fun sk c k => dec sk c <> Some k)).
(* i4 *)
+ proc; sp.
  if; first by move=> />.
  - sp; if; first by move=> />.
    + sp; if; first by move=> />.
      * inline KSa.tk3; sp; if; first by move=> /> /#.
        + inline KSa.fin; sp.
          rcondt{2} 1; first by auto => /> /#.
          by wp; call (_: true); auto => /> /#.
        by auto => /> /#.
      by auto => /> /#.
    by auto => /> /#.
  by auto => /> /#.
+ by move=> &2 _; exact hs_i4_ll.
+ by move=> &1; exact (so_i4_pres (fun sk c k => dec sk c <> Some k)).
(* test *)
+ by proc; auto => /> /#.
+ by move=> &2 _; exact hs_test_ll.
+ by move=> &1; exact (so_test_pres (fun sk c k => dec sk c <> Some k)).
swap{2} 20 -16.
wp; rnd; rnd; wp; rnd; rnd; wp; rnd; wp; rnd{2}; wp; rnd; wp; rnd; wp; rnd; auto => />.
smt().
qed.

(* The failure event of the reduction's game is at most as likely as the
   library's correctness game failing. *)
lemma bad_corr &m :
  Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks]
  <= Pr[KEM.Correctness(K).main() @ &m : !res].
proof.
apply (StdOrder.RealOrder.ler_trans Pr[CorrX.main() @ &m : !res]); last first.
+ exact (corrX_le &m).
byequiv => //; proc; inline *.
seq 52 17 : (dec KEM.O_CCA2_Default.sk{1} SO.ct1{1} <> Some BV.ks{1} => !b{2}).
+ by wp; rnd; rnd; wp; rnd; rnd; rnd; rnd; wp; rnd{1}; wp; rnd; wp; rnd; auto => />.
exists* KEM.O_CCA2_Default.sk{1}, SO.ct1{1}, BV.ks{1}; elim* => v1 v2 v3.
wp; call{1} (A_pres (fun sk c k => sk = v1 /\ c = v2 /\ k = v3)).
by auto.
qed.

(* So the handshake game and the reduction's game differ by at most the
   KEM's decapsulation failure probability. *)
lemma kem_close &m :
  `|Pr[KX(M, A).main() @ &m : res] - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res]|
  <= Pr[KEM.Correctness(K).main() @ &m : !res].
proof.
have h0 := bad_corr &m.
have h1 : Pr[KX(M, A).main() @ &m : res] <= Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res \/ dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks].
+ by byequiv kem_upto => /#.
have h2 : Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res /\ !(dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks)] <= Pr[KX(M, A).main() @ &m : res].
+ byequiv (_: ={glob A, glob M} /\ !b{1} ==>
     (res /\ !(dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks)){1} => res{2}) => //.
  by symmetry; conseq kem_upto => /#.
have h3 : Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res \/ dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks] <= Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res] + Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks].
+ rewrite Pr[mu_or].
  have : 0%r <= Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res /\ dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks] by rewrite Pr[mu_ge0].
  smt().
have h4 : Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res] = Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res /\ dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks] + Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res /\ !(dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks)].
+ by rewrite Pr[mu_split (dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks)].
have h5 : Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res /\ dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks] <= Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : dec KEM.O_CCA2_Default.sk SO.ct1 <> Some BV.ks].
+ by rewrite Pr[mu_sub].
smt().
qed.

end section Generic.

(* The target lemma with a failure rate. *)
lemma initiator_key_secrecy_delta &m :
  `|Pr[KX(RealKey, A).main() @ &m : res] - Pr[KX(RandKey, A).main() @ &m : res]|
  <=
  `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(true) @ &m : res]|
  + `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(true) @ &m : res]|
  + `|Pr[IkmGame(IkmReal, CA(DP(RealKey, A))).main() @ &m : res]
    - Pr[IkmGame(IkmIdeal, CA(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[IkmGame(IkmReal, CA(DP(RandKey, A))).main() @ &m : res]
    - Pr[IkmGame(IkmIdeal, CA(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CB(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CB(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CC(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CC(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CD(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CD(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CD(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CD(DP(RandKey, A))).main() @ &m : res]|
  + 2%r * Pr[KEM.Correctness(K).main() @ &m : !res].
proof.
have real_ll : islossless RealKey.pick by proc.
have rand_ll : islossless RandKey.pick by proc; auto; rewrite dword_ll.
have := kem_close RealKey real_ll &m.
have := kem_close RandKey rand_ll &m.
have := hop_sched A RealKey &m.
have := hop_sched A RandKey &m.
have := ks_bound (DP(RealKey, A)) &m.
have := ks_bound (DP(RandKey, A)) &m.
have := hop_final A &m.
smt().
qed.

end section.

print initiator_key_secrecy_delta.
