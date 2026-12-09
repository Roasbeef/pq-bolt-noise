(* The initiator's transport keys are indistinguishable from uniform if the
   responder's static KEM key is not compromised.

   The proof is a chain of exact game equalities around three kinds of
   assumption step, written once for either Mode:

     KX(M)                              = IND_CCA_P(K, B(M)).main(false)   (hop_kem)
     IND_CCA_P(K, B(M)).main(true)      = KSG(Init0, KSa, DP(M))           (hop_sched)
     KSG(Init0, KSa, DP(M)) to KSG(Init4, KS4, DP(M))                      (ks_bound)
     KSG(Init4, KS4, DP(RealKey))       = KSG(Init4, KS4, DP(RandKey))     (hop_final)

   The KEM's IND-CCA advantage pays for replacing the act one secret by a
   uniform value. ks_bound, from Schedule.ec, pays for replacing every key
   derived from it by an independent uniform value. After that the transport
   keys are a fresh pair whichever Mode is used. *)

require import AllCore Distr FMap List.
require import Handshake Schedule.

(* ---------------------------------------------------------------------- *)
(* The two sessions again, written for the reductions. They differ from HS
   in two ways.

   No chaining key that descends from the honest act one secret is held
   here. Such a key is named by the later secrets mixed into it (ix2 for the
   initiator, rx2 for the responder), and every use goes through the key
   schedule S.

   The responder decapsulates through the oracle DO, and only when act one
   carries a ciphertext other than the initiator's. When it carries the
   initiator's own ciphertext, the responder is on the honest chain (rhon)
   and uses S as the initiator does. *)
module SO (M : Mode) (S : KS) (DO : KEM.Oracles_CCA) : HSOracles = {
  var skI, esk : skey
  var pkI : pkey
  var ct1 : ctxt
  var hR : hstate

  var ix2 : word
  var ih : hstate
  var itk : word
  var ist : int
  var key : (word * word) option

  var rhon : bool
  var rx2 : word
  var rck : word
  var rh : hstate
  var rtk : word
  var rst : int

  proc r1(m : act1) : act2 option = {
    var r : act2 option;
    var h : hstate;
    var oss : word option;
    var ck, tk : word;
    var es : word * ctxt;
    var c2 : tag_t;

    r <- None;
    if (rst = 0) {
      rst <- 3;
      h <- mixct hR m.`1;
      if (m.`1 = ct1) {
        tk <@ S.tk1();
        h <- mixpk h m.`2;
        if (open0 tk 0 h m.`3) {
          h <- mixtag h m.`3;
          if (pk_ok m.`2) {
            es <$ enc m.`2;
            h <- mixct h es.`2;
            tk <@ S.tk2(es.`1);
            c2 <- seal0 tk 0 h;
            h <- mixtag h c2;
            rhon <- true;
            rx2 <- es.`1;
            rtk <- tk;
            rh <- h;
            rst <- 1;
            r <- Some (es.`2, c2);
          }
        }
      } else {
        oss <@ DO.decaps(m.`1);
        if (oss <> None) {
          (ck, tk) <- hkdf ck0 (Some (oget oss));
          h <- mixpk h m.`2;
          if (open0 tk 0 h m.`3) {
            h <- mixtag h m.`3;
            if (pk_ok m.`2) {
              es <$ enc m.`2;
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
    var es : word * ctxt;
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
            es <$ enc (oget opk);
            c4 <- sealct rtk 3 h es.`2;
            h <- mixcct h c4;
            if (rhon) {
              tk <@ S.tk3(rx2, es.`1);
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
    var oss : word option;
    var tk : word;
    var c3 : cpk_t;
    var t3 : tag_t;

    r <- None;
    if (ist = 0) {
      ist <- 3;
      h <- mixct ih m.`1;
      oss <- dec esk m.`1;
      if (oss <> None) {
        tk <@ S.tk2(oget oss);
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
    var oss : word option;
    var tk : word;
    var ks : word * word;

    r <- false;
    if (ist = 1) {
      ist <- 3;
      oct <- openct itk 3 ih m.`1;
      if (oct <> None) {
        h <- mixcct ih m.`1;
        oss <- dec skI (oget oct);
        if (oss <> None) {
          tk <@ S.tk3(ix2, oget oss);
          if (open0 tk 0 h m.`2) {
            ks <@ S.fin(ix2, oget oss);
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

(* Everything after the responder's key pair and the act one encapsulation:
   the other key pairs, the rest of act one, and the adversary. *)
module Body (M : Mode) (A : Adv) (S : KS) (DO : KEM.Oracles_CCA) = {
  proc run(pk : pkey, c : ctxt) : bool = {
    var kI, kE : pkey * skey;
    var h : hstate;
    var tk : word;
    var c1 : tag_t;
    var b' : bool;

    kI <$ kg;
    kE <$ kg;
    SO.pkI <- kI.`1;
    SO.skI <- kI.`2;
    SO.esk <- kE.`2;
    SO.ct1 <- c;
    SO.hR <- h0 pk;
    h <- mixct SO.hR c;
    tk <@ S.tk1();
    h <- mixpk h kE.`1;
    c1 <- seal0 tk 0 h;
    SO.ih <- mixtag h c1;
    SO.ist <- 0;
    SO.key <- None;
    SO.rst <- 0;
    SO.rhon <- false;
    SO.ix2 <- witness;
    SO.rx2 <- witness;
    SO.rck <- witness;
    SO.rtk <- witness;
    SO.itk <- witness;
    SO.rh <- witness;
    b' <@ A(SO(M, S, DO)).run(pk, kI.`1, kI.`2, (c, kE.`1, c1), kE.`2);
    return b';
  }
}.

(* The reduction to the KEM's IND-CCA game. The challenge public key is the
   responder's static key, the challenge ciphertext is the one in act one,
   and the challenge key takes the place of the act one secret. The
   responder asks the decapsulation oracle about any other ciphertext, at
   most once, since there is one responder session. *)
module B (M : Mode) (A : Adv) (O : KEM.Oracles_CCA) = {
  proc distinguish(pk : pkey, k : word, c : ctxt) : bool = {
    var b';

    (KV.ck1, KV.tk1) <- hkdf ck0 (Some k);
    KV.fdone <- false;
    b' <@ Body(M, A, KSa, O).run(pk, c);
    return b';
  }
}.

(* The same handshake as a program over the key schedule alone. It makes
   the responder's key pair itself and decapsulates with it. *)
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
  -HS, -SO, -KV, -MuReal, -MuIdeal, -KEM.O_CCA2_Default
}.

section Generic.

declare module M <: Mode {
  -A, -HS, -SO, -KV, -MuReal, -MuIdeal, -KEM.O_CCA2_Default
}.

(* With a uniform key in place of the act one secret, B is the handshake
   over the real key schedule. *)
lemma hop_sched &m :
  Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(true) @ &m : res]
  = Pr[KSG(Init0, KSa, DP(M, A)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
swap{1} 6 -5.
wp; call (_: ={glob SO, KV.ck1, KV.tk1, KV.fdone, glob KEM.O_CCA2_Default, glob M});
  first 5 by sim.
by wp; rnd; rnd; wp; rnd; wp; rnd; wp; rnd; auto.
qed.

end section Generic.

(* In the ideal schedule the transport keys are a fresh uniform pair, so
   handing the adversary another fresh pair instead changes nothing. *)
lemma hop_final &m :
  Pr[KSG(Init4, KS4, DP(RealKey, A)).main() @ &m : res]
  = Pr[KSG(Init4, KS4, DP(RandKey, A)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: ={glob SO, KV.tk1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default}).
+ by sim.
+ by sim.
+ by sim.
+ proc.
  seq 1 1 : (={m, r, glob SO, KV.tk1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default}); first by auto.
  if => //.
  seq 2 2 : (={m, r, oct, glob SO, KV.tk1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default}); first by auto.
  if => //.
  seq 2 2 : (={m, r, oct, h, oss, glob SO, KV.tk1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default});
    first by auto.
  if => //.
  seq 1 1 : (={m, r, oct, h, oss, tk, glob SO, KV.tk1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default});
    first by sim.
  if => //.
  inline RealKey.pick RandKey.pick KS4.fin.
  seq 3 3 : (={glob SO, KV.tk1, KV.fdone, KV.t2, KV.t3, glob KEM.O_CCA2_Default}); first by sim.
  by wp; rnd; rnd; wp; rnd{2}; rnd{2}; auto => />; smt(dword_ll).
+ by sim.
by auto.
qed.

end section.

(* ---------------------------------------------------------------------- *)
(* The target lemma under perfect correctness of the KEM. *)
section.

declare module A <: Adv {
  -HS, -SO, -KV, -MuReal, -MuIdeal, -KEM.O_CCA2_Default
}.

(* The KEM is perfectly correct: an honestly made ciphertext always
   decapsulates to its secret under an honestly made key. README.md says
   which KEMs meet this. *)
declare axiom dec_correct (pk : pkey) (sk : skey) (s : word) (c : ctxt) :
  (pk, sk) \in kg => (s, c) \in enc pk => dec sk c = Some s.

section Generic.

declare module M <: Mode {
  -A, -HS, -SO, -KV, -MuReal, -MuIdeal, -KEM.O_CCA2_Default
}.

(* With the real key, B is the handshake game exactly. B's responder uses
   the challenge key where the game's responder decapsulates the
   initiator's ciphertext, which is the same value by dec_correct. The
   chaining keys the game holds are the ones the schedule computes from the
   stored secrets. *)
lemma hop_kem &m :
  Pr[KX(M, A).main() @ &m : res]
  = Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res].
proof.
byequiv => //; proc; inline *.
wp.
call (_:
  ={glob M} /\
  HS.skR{1} = KEM.O_CCA2_Default.sk{2} /\
  KEM.O_CCA2_Default.c'{2} = SO.ct1{2} /\
  dec KEM.O_CCA2_Default.sk{2} SO.ct1{2} <> None /\
  hkdf ck0 (dec KEM.O_CCA2_Default.sk{2} SO.ct1{2}) = (KV.ck1{2}, KV.tk1{2}) /\
  HS.skI{1} = SO.skI{2} /\ HS.esk{1} = SO.esk{2} /\ HS.pkI{1} = SO.pkI{2} /\
  HS.hR{1} = SO.hR{2} /\ HS.ih{1} = SO.ih{2} /\ HS.itk{1} = SO.itk{2} /\
  HS.ist{1} = SO.ist{2} /\ HS.key{1} = SO.key{2} /\ HS.rh{1} = SO.rh{2} /\
  HS.rtk{1} = SO.rtk{2} /\ HS.rst{1} = SO.rst{2} /\
  (SO.ist{2} = 0 => HS.ick{1} = KV.ck1{2}) /\
  (SO.ist{2} = 1 => HS.ick{1} = (hkdf KV.ck1{2} (Some SO.ix2{2})).`1) /\
  (SO.rst{2} = 1 =>
     HS.rck{1} = if SO.rhon{2} then (hkdf KV.ck1{2} (Some SO.rx2{2})).`1
                 else SO.rck{2}) /\
  ((SO.ist{2} = 0 \/ SO.ist{2} = 1) => !KV.fdone{2})).
(* r1 *)
+ proc; sp.
  if; first by move=> />.
  - sp.
    case (m{2}.`1 = SO.ct1{2}).
    + rcondt{2} 1; first by auto.
      rcondt{1} 1; first by auto => /> /#.
      inline *; sp.
      if; first by move=> /> /#.
      * sp; if; first by move=> />.
        + by auto => /> /#.
        by auto => /> /#.
      by auto => /> /#.
    rcondf{2} 1; first by auto.
    inline *; sp 0 1.
    rcondt{2} 1; first by auto => /> /#.
    sp.
    if; first by move=> /> /#.
    + sp; if; first by move=> /> /#.
      * sp; if; first by move=> />.
        + by auto => /> /#.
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
+ by proc; auto.
wp; rnd; rnd; wp; rnd{2}; wp; rnd; wp; rnd; auto => />.
move=> [pk sk] hkg [s c] henc /= k' _ kI _ kE _.
have -> /= : dec sk c = Some s by exact (dec_correct pk sk s c).
by case: (hkdf ck0 (Some s)) => a1 a2 /=.
qed.

end section Generic.

(* The target lemma. The game is KX: one initiator session, one responder
   session, an adversary that controls the network and is given every
   secret key except the responder's static one. The advantage in telling
   the initiator's transport keys from a fresh uniform pair is at most the
   KEM's IND-CCA advantage against B, plus the first key derivation
   assumption against CA, plus the multi-key PRF advantage of HKDF against
   CB, CC and CD, each once per Mode. *)
lemma initiator_key_secrecy &m :
  `|Pr[KX(RealKey, A).main() @ &m : res] - Pr[KX(RandKey, A).main() @ &m : res]|
  <=
  `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(true) @ &m : res]|
  + `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(true) @ &m : res]|
  + `|Pr[ExtReal(CA(DP(RealKey, A))).main() @ &m : res]
    - Pr[ExtIdeal(CA(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[ExtReal(CA(DP(RandKey, A))).main() @ &m : res]
    - Pr[ExtIdeal(CA(DP(RandKey, A))).main() @ &m : res]|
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
