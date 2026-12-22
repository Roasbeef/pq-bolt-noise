(* The initiator's transport keys are indistinguishable from uniform if the
   ML-KEM half of the responder's static key is not compromised, whatever
   becomes of the Diffie-Hellman half.

   The secret the proof rests on is the ML-KEM secret of act three, which
   the initiator encapsulates to the static key it received in act two once
   that key matches the transport id. Everything mixed into the chaining key
   before it is public to the adversary: the transport id, the nonce, and
   act two's secret, since the adversary holds the initiator's ephemeral
   private key. The proof is a chain of game steps, written once for either
   Mode:

     KX(M)    to KX1(Lazy, M)        a second preimage of the transport id  (id_close)
     KX1(Lazy, M)  = KX1(Eager, M)   the act three encapsulation drawn early (lazy_eager)
     KX1(Eager, M) to IND_CCA_P(K, B(M)).main(false)  decapsulation failure (kem_close)
     IND_CCA_P(K, B(M)).main(true) = KSG(Init0, KSa, DP(M))                 (hop_sched)
     KSG(Init0, KSa, DP(M)) to KSG(Init3, KS3, DP(M))                       (ks_bound)
     KSG(Init3, KS3, DP(RealKey)) = KSG(Init3, KS3, DP(RandKey))            (hop_final)

   The first step makes the initiator compare the static key itself with
   the responder's, instead of its transport id, so that act three is
   always encapsulated to the responder's key. The second moves that
   encapsulation's ML-KEM half to the start of the game, where the IND-CCA
   game puts its challenge. The IND-CCA advantage of the ML-KEM half then
   pays for replacing the act three ML-KEM secret by a uniform value, and
   ks_bound, from Schedule.ec, for replacing every key derived from it, under
   any salt and Diffie-Hellman value, by an independent uniform value. After
   that the transport keys are a fresh pair whichever Mode is used. *)

require import AllCore Distr FMap List.
require import Handshake Schedule.

(* ---------------------------------------------------------------------- *)
(* The ML-KEM half of the initiator's act three encapsulation to the
   responder's static key, held apart so that it can be drawn either when
   act three is built (Lazy) or when the game starts (Eager). used records
   that act three has taken it. resample draws it if it has not been taken
   and the responder's ML-KEM key parses; it is the statement that the
   eager step moves. Eager's get draws afresh if the value was already
   taken, which never happens in a run, since act two is read once, but
   keeps the two versions equal without an invariant. *)
module Ev = {
  var e3 : word * mct
  var used : bool

  proc resample() : unit = {
    if (!used /\ mpk_ok HS.pkR.`1) {
      e3 <$ enc HS.pkR.`1;
    }
  }
}.

module type E3 = {
  proc init() : unit
  proc get() : unit
}.

module Lazy : E3 = {
  proc init() : unit = {
  }

  proc get() : unit = {
    Ev.used <- true;
    if (mpk_ok HS.pkR.`1) {
      Ev.e3 <$ enc HS.pkR.`1;
    }
  }
}.

module Eager : E3 = {
  proc init() : unit = {
    Ev.resample();
  }

  proc get() : unit = {
    if (Ev.used /\ mpk_ok HS.pkR.`1) {
      Ev.e3 <$ enc HS.pkR.`1;
    }
    Ev.used <- true;
  }
}.

(* The game KX with one change in the initiator's act two: it goes on only
   if the static key it received is the responder's, not merely one with
   the same transport id. A key that differs and has the same id is a
   second preimage, and bw records it. The act is also written with one
   test of everything act two must pass, in place of the nested tests of
   HS, and encapsulates through E. The other oracles are HS's. *)
module HS1 (E : E3) (M : Mode) : HSOracles = {
  var bw : pkey

  proc r1 = HS(M).r1
  proc r3 = HS(M).r3
  proc i4 = HS(M).i4
  proc test = HS(M).test

  proc i2(m : act2) : act3 option = {
    var r : act3 option;
    var h : hstate;
    var oss : ss option;
    var ops : pkey option;
    var ok : bool;
    var ck, tk : word;
    var d : dpk * dsk;
    var es : ss * ctxt;
    var c3 : cct_t;
    var p3 : cpk_t;
    var t3 : tag_t;

    r <- None;
    if (HS.ist = 0) {
      HS.ist <- 3;
      h <- mixct HS.ih m.`1;
      oss <- hdec HS.esk m.`1;
      (ck, tk) <- hkdf HS.ick oss;
      ops <- openpk tk 0 h m.`2;
      h <- mixcpk h m.`2;
      ok <- oss <> None /\ ops <> None /\ open0 tk 1 h m.`3;
      if (ok /\ tid (oget ops) = tid HS.pkR /\ oget ops <> HS.pkR) {
        bw <- oget ops;
      }
      if (ok /\ oget ops = HS.pkR /\ pk_ok HS.pkR) {
        h <- mixtag h m.`3;
        E.get();
        d <$ dkg;
        es <- ((Ev.e3.`1, dh d.`2 HS.pkR.`2), (Ev.e3.`2, d.`1));
        c3 <- sealct tk 2 h es.`2;
        h <- mixcct h c3;
        (ck, tk) <- hkdf ck (Some es.`1);
        p3 <- sealpk tk 0 h HS.pkI;
        h <- mixcpk h p3;
        t3 <- seal0 tk 1 h;
        h <- mixtag h t3;
        HS.ick <- ck;
        HS.itk <- tk;
        HS.ih <- h;
        HS.ist <- 1;
        r <- Some (c3, p3, t3);
      }
    }
    return r;
  }
}.

module KX1 (E : E3) (M : Mode) (A : Adv) = {
  proc main() : bool = {
    var kR, kI, kE : pkey * skey;
    var n : nonce;
    var h : hstate;
    var ck, th, tk : word;
    var c1 : tag_t;
    var b' : bool;

    kR <@ HK.keygen();
    kI <@ HK.keygen();
    kE <@ HK.keygen();
    n <$ dnonce;
    HS.skR <- kR.`2;
    HS.pkR <- kR.`1;
    HS.pkI <- kI.`1;
    HS.skI <- kI.`2;
    HS.esk <- kE.`2;
    (ck, th, tk) <- hkdf3 ck0 (tid kR.`1);
    h <- mixw h0 th;
    h <- mixn h n;
    (ck, tk) <- hkdfn ck n;
    h <- mixpk h kE.`1;
    c1 <- seal0 tk 0 h;
    HS.ick <- ck;
    HS.ih <- mixtag h c1;
    HS.ist <- 0;
    HS.key <- None;
    HS.rst <- 0;
    HS.rck <- witness;
    HS.rtk <- witness;
    HS.itk <- witness;
    HS.rh <- witness;
    HS1.bw <- kR.`1;
    Ev.used <- false;
    Ev.e3 <- witness;
    E.init();
    b' <@ A(HS1(E, M)).run(kR.`1, kI.`1, kI.`2, (n, kE.`1, c1), kE.`2, kR.`2.`2);
    return b';
  }
}.

(* The reduction to the second preimage game. It is handed the responder's
   key pair, runs the rest of KX1 with the lazy encapsulation, and returns
   what bw holds: a second preimage of the transport id whenever the
   initiator was sent one. *)
module R (M : Mode) (A : Adv) : SprAdv = {
  proc find(pk : pkey, sk : skey) : pkey = {
    var kI, kE : pkey * skey;
    var n : nonce;
    var h : hstate;
    var ck, th, tk : word;
    var c1 : tag_t;
    var b' : bool;

    kI <@ HK.keygen();
    kE <@ HK.keygen();
    n <$ dnonce;
    HS.skR <- sk;
    HS.pkR <- pk;
    HS.pkI <- kI.`1;
    HS.skI <- kI.`2;
    HS.esk <- kE.`2;
    (ck, th, tk) <- hkdf3 ck0 (tid pk);
    h <- mixw h0 th;
    h <- mixn h n;
    (ck, tk) <- hkdfn ck n;
    h <- mixpk h kE.`1;
    c1 <- seal0 tk 0 h;
    HS.ick <- ck;
    HS.ih <- mixtag h c1;
    HS.ist <- 0;
    HS.key <- None;
    HS.rst <- 0;
    HS.rck <- witness;
    HS.rtk <- witness;
    HS.itk <- witness;
    HS.rh <- witness;
    HS1.bw <- pk;
    Ev.used <- false;
    Ev.e3 <- witness;
    Lazy.init();
    b' <@ A(HS1(Lazy, M)).run(pk, kI.`1, kI.`2, (n, kE.`1, c1), kE.`2, sk.`2);
    return HS1.bw;
  }
}.

(* ---------------------------------------------------------------------- *)
(* The two sessions again, written for the reduction to IND-CCA. They
   differ from HS1 in two ways.

   No chaining key that descends from the act three ML-KEM secret is held
   here. Such a key is named by the salt and the Diffie-Hellman value mixed
   in with that secret (isalt and iz for the initiator, rck and z for the
   responder), and every use goes through the key schedule S. The
   initiator's act three carries the challenge ciphertext ct3.

   The responder decapsulates the ML-KEM half through the oracle DO, and
   only when act three carries an ML-KEM ciphertext other than ct3. When it
   carries ct3, whatever Diffie-Hellman half comes with it and under
   whatever salt, the responder uses S at its own salt and Diffie-Hellman
   value. *)
module SO (M : Mode) (S : KS) (DO : KEM.Oracles_CCA) : HSOracles = {
  var skI, esk : skey
  var dskR : dsk
  var pkR, pkI : pkey
  var ct3 : mct

  var ick : word
  var ih : hstate
  var itk : word
  var ist : int
  var key : (word * word) option
  var isalt : word
  var iz : dh_t

  var rck : word
  var rh : hstate
  var rtk : word
  var rst : int

  proc r1(m : act1) : act2 option = {
    var r : act2 option;
    var h : hstate;
    var ck, th, tk : word;
    var es : ss * ctxt;
    var c2 : cpk_t;
    var t2 : tag_t;

    r <- None;
    if (rst = 0) {
      rst <- 3;
      (ck, th, tk) <- hkdf3 ck0 (tid pkR);
      h <- mixw h0 th;
      h <- mixn h m.`1;
      (ck, tk) <- hkdfn ck m.`1;
      h <- mixpk h m.`2;
      if (open0 tk 0 h m.`3) {
        h <- mixtag h m.`3;
        if (pk_ok m.`2) {
          es <@ HK.encaps(m.`2);
          h <- mixct h es.`2;
          (ck, tk) <- hkdf ck (Some es.`1);
          c2 <- sealpk tk 0 h pkR;
          h <- mixcpk h c2;
          t2 <- seal0 tk 1 h;
          h <- mixtag h t2;
          rck <- ck;
          rtk <- tk;
          rh <- h;
          rst <- 1;
          r <- Some (es.`2, c2, t2);
        }
      }
    }
    return r;
  }

  proc r3(m : act3) : act4 option = {
    var r : act4 option;
    var h : hstate;
    var oc : ctxt option;
    var c : ctxt;
    var om : word option;
    var z : dh_t;
    var opk : pkey option;
    var ck, tk : word;
    var es : ss * ctxt;
    var c4 : cct_t;
    var t4 : tag_t;

    r <- None;
    if (rst = 1) {
      rst <- 3;
      oc <- openct rtk 2 rh m.`1;
      if (oc <> None) {
        h <- mixcct rh m.`1;
        c <- oget oc;
        if (c.`1 = ct3) {
          if (dpk_ok c.`2) {
            z <- dh dskR c.`2;
            tk <@ S.tk3(rck, z);
            opk <- openpk tk 0 h m.`2;
            if (opk <> None) {
              h <- mixcpk h m.`2;
              if (open0 tk 1 h m.`3) {
                h <- mixtag h m.`3;
                if (pk_ok (oget opk)) {
                  es <@ HK.encaps(oget opk);
                  c4 <- sealct tk 2 h es.`2;
                  h <- mixcct h c4;
                  tk <@ S.tk4(rck, z, es.`1);
                  t4 <- seal0 tk 0 h;
                  rst <- 2;
                  r <- Some (c4, t4);
                }
              }
            }
          }
        } else {
          om <@ DO.decaps(c.`1);
          if (dpk_ok c.`2 /\ om <> None) {
            (ck, tk) <- hkdf rck (Some (oget om, dh dskR c.`2));
            opk <- openpk tk 0 h m.`2;
            if (opk <> None) {
              h <- mixcpk h m.`2;
              if (open0 tk 1 h m.`3) {
                h <- mixtag h m.`3;
                if (pk_ok (oget opk)) {
                  es <@ HK.encaps(oget opk);
                  c4 <- sealct tk 2 h es.`2;
                  h <- mixcct h c4;
                  tk <- (hkdf ck (Some es.`1)).`2;
                  t4 <- seal0 tk 0 h;
                  rst <- 2;
                  r <- Some (c4, t4);
                }
              }
            }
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
    var ops : pkey option;
    var ok : bool;
    var ck, tk : word;
    var d : dpk * dsk;
    var z : dh_t;
    var c3 : cct_t;
    var p3 : cpk_t;
    var t3 : tag_t;

    r <- None;
    if (ist = 0) {
      ist <- 3;
      h <- mixct ih m.`1;
      oss <- hdec esk m.`1;
      (ck, tk) <- hkdf ick oss;
      ops <- openpk tk 0 h m.`2;
      h <- mixcpk h m.`2;
      ok <- oss <> None /\ ops <> None /\ open0 tk 1 h m.`3;
      if (ok /\ oget ops = pkR /\ pk_ok pkR) {
        h <- mixtag h m.`3;
        d <$ dkg;
        z <- dh d.`2 pkR.`2;
        c3 <- sealct tk 2 h (ct3, d.`1);
        h <- mixcct h c3;
        tk <@ S.tk3(ck, z);
        p3 <- sealpk tk 0 h pkI;
        h <- mixcpk h p3;
        t3 <- seal0 tk 1 h;
        h <- mixtag h t3;
        isalt <- ck;
        iz <- z;
        itk <- tk;
        ih <- h;
        ist <- 1;
        r <- Some (c3, p3, t3);
      }
    }
    return r;
  }

  proc i4(m : act4) : bool = {
    var r : bool;
    var h : hstate;
    var oc : ctxt option;
    var oss : ss option;
    var tk : word;
    var ks : word * word;

    r <- false;
    if (ist = 1) {
      ist <- 3;
      oc <- openct itk 2 ih m.`1;
      if (oc <> None) {
        h <- mixcct ih m.`1;
        oss <- hdec skI (oget oc);
        if (oss <> None) {
          tk <@ S.tk4(isalt, iz, oget oss);
          if (open0 tk 0 h m.`2) {
            ks <@ S.fin(isalt, iz, oget oss);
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

(* Everything after the responder's ML-KEM key pair and the act three
   ML-KEM encapsulation: the responder's Diffie-Hellman key pair, the other
   key pairs, the nonce, act one, and the adversary. *)
module Body (M : Mode) (A : Adv) (S : KS) (DO : KEM.Oracles_CCA) = {
  proc run(pk : mpk, c : mct) : bool = {
    var dR : dpk * dsk;
    var kI, kE : pkey * skey;
    var pkR : pkey;
    var n : nonce;
    var h : hstate;
    var ck, th, tk : word;
    var c1 : tag_t;
    var b' : bool;

    dR <$ dkg;
    kI <@ HK.keygen();
    kE <@ HK.keygen();
    n <$ dnonce;
    pkR <- (pk, dR.`1);
    SO.dskR <- dR.`2;
    SO.pkR <- pkR;
    SO.pkI <- kI.`1;
    SO.skI <- kI.`2;
    SO.esk <- kE.`2;
    SO.ct3 <- c;
    (ck, th, tk) <- hkdf3 ck0 (tid pkR);
    h <- mixw h0 th;
    h <- mixn h n;
    (ck, tk) <- hkdfn ck n;
    h <- mixpk h kE.`1;
    c1 <- seal0 tk 0 h;
    SO.ick <- ck;
    SO.ih <- mixtag h c1;
    SO.ist <- 0;
    SO.key <- None;
    SO.rst <- 0;
    SO.isalt <- witness;
    SO.iz <- witness;
    SO.rck <- witness;
    SO.rtk <- witness;
    SO.itk <- witness;
    SO.rh <- witness;
    b' <@ A(SO(M, S, DO)).run(pkR, kI.`1, kI.`2, (n, kE.`1, c1), kE.`2, dR.`2);
    return b';
  }
}.

(* The reduction to the IND-CCA game of the ML-KEM half. The challenge
   public key is the ML-KEM half of the responder's static key, the
   challenge ciphertext is the ML-KEM half of the initiator's act three
   ciphertext, and the challenge key takes the place of the act three
   ML-KEM secret. The reduction makes every Diffie-Hellman key itself. The
   responder asks the decapsulation oracle about any other ML-KEM
   ciphertext, at most once, since there is one responder session. BV.ks
   records the challenge key, so that the failure event can name it. *)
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
  -HS, -HS1, -Ev, -SO, -KV, -BV, -DualReal, -DualIdeal, -MuReal, -MuIdeal,
  -KEM.O_CCA2_Default
}.

section Generic.

declare module M <: Mode {
  -A, -HS, -HS1, -Ev, -SO, -KV, -BV, -DualReal, -DualIdeal, -MuReal, -MuIdeal,
  -KEM.O_CCA2_Default
}.

(* With a uniform key in place of the act three ML-KEM secret, B is the
   handshake over the real key schedule. *)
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
  Pr[KSG(Init3, KS3, DP(RealKey, A)).main() @ &m : res]
  = Pr[KSG(Init3, KS3, DP(RandKey, A)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: ={glob SO, KV.t3, KV.fdone, KV.t4, glob KEM.O_CCA2_Default}).
+ by sim.
+ by sim.
+ by sim.
+ proc.
  seq 1 1 : (={m, r, glob SO, KV.t3, KV.fdone, KV.t4, glob KEM.O_CCA2_Default}); first by auto.
  if => //.
  seq 2 2 : (={m, r, oc, glob SO, KV.t3, KV.fdone, KV.t4, glob KEM.O_CCA2_Default}); first by auto.
  if => //.
  seq 2 2 : (={m, r, oc, h, oss, glob SO, KV.t3, KV.fdone, KV.t4, glob KEM.O_CCA2_Default});
    first by auto.
  if => //.
  seq 1 1 : (={m, r, oc, h, oss, tk, glob SO, KV.t3, KV.fdone, KV.t4, glob KEM.O_CCA2_Default});
    first by sim.
  if => //.
  inline RealKey.pick RandKey.pick KS3.fin.
  seq 4 4 : (={glob SO, KV.t3, KV.fdone, KV.t4, glob KEM.O_CCA2_Default}); first by sim.
  by wp; rnd; rnd; wp; rnd{2}; rnd{2}; auto => />; smt(dword_ll).
+ by sim.
by sim : (={glob A, glob SO, KV.t3, KV.fdone, KV.t4, glob KEM.O_CCA2_Default} /\ ={pkR, kI, kE, n, c1, dR}).
qed.

end section.

(* ---------------------------------------------------------------------- *)
(* The target lemma. Its hypotheses: the adversary terminates whenever its
   oracles do, ML-KEM encapsulation to a key that parses always returns,
   ML-KEM encapsulation to an honestly generated key always returns, and
   Diffie-Hellman key generation always returns. The first, second and
   fourth make the oracles terminate, which the up-to-bad steps need. The
   third lets the act three encapsulation move to the start of the game. *)
section.

declare module A <: Adv {
  -HS, -HS1, -Ev, -SO, -KV, -BV, -DualReal, -DualIdeal, -MuReal, -MuIdeal,
  -KEM.O_CCA2_Default
}.

declare axiom A_ll (O <: HSOracles {-A}) :
  islossless O.r1 => islossless O.r3 => islossless O.i2 =>
  islossless O.i4 => islossless O.test => islossless A(O).run.

declare axiom enc_ok_ll (pk : mpk) : mpk_ok pk => is_lossless (enc pk).

declare axiom enc_ll (pk : mpk) (sk : msk) :
  (pk, sk) \in kg => is_lossless (enc pk).

declare axiom dkg_ll : is_lossless dkg.

(* KX1 with the lazy encapsulation, followed by the draw the eager version
   makes at the start. The draw is never used, since it comes last. *)
module KX1e (M : Mode) (A : Adv) = {
  proc main() : bool = {
    var b';

    b' <@ KX1(Lazy, M, A).main();
    Ev.resample();
    return b';
  }
}.

(* The library's correctness game for the ML-KEM half, followed by the
   samplings the reduction makes before it runs the adversary: the
   responder's Diffie-Hellman key pair, the initiator's two key pairs and
   the nonce. Its failure probability is at most the correctness game's
   (corrX_le). *)
module CorrX = {
  proc main() : bool = {
    var b, dR, kI, kE, n;

    b <@ KEM.Correctness(K).main();
    dR <$ dkg;
    kI <@ HK.keygen();
    kE <@ HK.keygen();
    n <$ dnonce;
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

(* Whether the initiator's act two, given m in state ih, esk, ick, goes on
   to act three: the test HS1 makes, written over the state it starts in. *)
op i2go (ih : hstate) (esk : skey) (ick : word) (pkR : pkey) (m : act2) : bool =
  let oss = hdec esk m.`1 in
  let tk = (hkdf ick oss).`2 in
  let h = mixct ih m.`1 in
  let ops = openpk tk 0 h m.`2 in
  oss <> None /\ ops <> None /\ open0 tk 1 (mixcpk h m.`2) m.`3 /\
  oget ops = pkR /\ pk_ok pkR.

(* A second preimage of the responder's transport id. *)
op badw (bw pkR : pkey) : bool = bw <> pkR /\ tid bw = tid pkR.

lemma dkg_const (b : bool) : b => mu dkg (fun (_ : dpk * dsk) => b) = 1%r.
proof. by move=> ->; apply dkg_ll. qed.

section Generic.

declare module M <: Mode {
  -A, -HS, -HS1, -Ev, -SO, -KV, -BV, -DualReal, -DualIdeal, -MuReal, -MuIdeal,
  -KEM.O_CCA2_Default
}.

declare axiom M_ll : islossless M.pick.

(* The game's oracles terminate. *)
lemma hs_r1_ll : islossless HS(M).r1.
proof.
proc; sp; if; last by auto.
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
sp; if; last by auto.
sp; if; last by auto.
by inline *; auto => />; smt(enc_ok_ll dkg_ll).
qed.

lemma hs_i2_ll : islossless HS(M).i2.
proof.
proc; sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
by inline *; auto => />; smt(enc_ok_ll dkg_ll).
qed.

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

lemma hs1_i2_lazy_ll : islossless HS1(Lazy, M).i2.
proof.
proc; sp; if; last by auto.
sp; if; last by auto.
inline *; wp; rnd; wp; sp.
if; last by auto => />; smt(dkg_ll).
auto => /> &hr *; split; first by apply enc_ok_ll.
by move=> *; apply dkg_ll.
qed.

lemma hs1_i2_eager_ll : islossless HS1(Eager, M).i2.
proof.
proc; sp; if; last by auto.
sp; if; last by auto.
inline *; wp; rnd; wp; sp.
if; last by auto => />; smt(dkg_ll).
auto => /> &hr *; split; first by apply enc_ok_ll.
by move=> *; apply dkg_ll.
qed.

(* Only act two writes bw, and only with a second preimage, and nothing
   writes HS.pkR. So a property of the two that every second preimage
   keeps is kept: in particular, once the event has happened it stays. *)
op spr_closed (P : pkey -> pkey -> bool) : bool =
  forall b p x, P b p => x <> p => tid x = tid p => P x p.

lemma hs1_i2_pres (P : pkey -> pkey -> bool) : spr_closed P =>
  phoare[HS1(Lazy, M).i2 : P HS1.bw HS.pkR ==> P HS1.bw HS.pkR] = 1%r.
proof.
move=> hP; proc; sp; if; last by auto.
sp; if; last by auto => /> /#.
inline *; wp; rnd; wp; sp.
if; last by auto => /> *; apply dkg_const => /#.
auto => /> &hr *; split; first by apply enc_ok_ll.
by move=> *; apply dkg_const => /#.
qed.

lemma hs1_r1_pres (P : pkey -> pkey -> bool) :
  phoare[HS1(Lazy, M).r1 : P HS1.bw HS.pkR ==> P HS1.bw HS.pkR] = 1%r.
proof.
conseq hs_r1_ll (_: P HS1.bw HS.pkR ==> P HS1.bw HS.pkR) => //.
proc; sp; if => //.
sp; if => //.
sp; if => //.
by inline *; auto.
qed.

lemma hs1_r3_pres (P : pkey -> pkey -> bool) :
  phoare[HS1(Lazy, M).r3 : P HS1.bw HS.pkR ==> P HS1.bw HS.pkR] = 1%r.
proof.
conseq hs_r3_ll (_: P HS1.bw HS.pkR ==> P HS1.bw HS.pkR) => //.
proc; sp; if => //.
sp; if => //.
sp; if => //.
sp; if => //.
sp; if => //.
sp; if => //.
by inline *; auto.
qed.

lemma hs1_i4_pres (P : pkey -> pkey -> bool) :
  phoare[HS1(Lazy, M).i4 : P HS1.bw HS.pkR ==> P HS1.bw HS.pkR] = 1%r.
proof.
conseq hs_i4_ll (_: P HS1.bw HS.pkR ==> P HS1.bw HS.pkR) => //.
proc; sp; if => //.
sp; if => //.
sp; if => //.
sp; if => //.
by wp; call (_: true); auto.
qed.

lemma hs1_test_pres (P : pkey -> pkey -> bool) :
  phoare[HS1(Lazy, M).test : P HS1.bw HS.pkR ==> P HS1.bw HS.pkR] = 1%r.
proof. by proc. qed.

lemma badw_closed : spr_closed badw.
proof. by rewrite /spr_closed /badw /#. qed.

(* The first step. KX and KX1 differ only when the initiator is sent a
   static key with the responder's transport id that is not the
   responder's key. *)
equiv id_upto :
  KX(M, A).main ~ KX1(Lazy, M, A).main :
  ={glob A, glob M} ==> !badw HS1.bw{2} HS.pkR{2} => ={res}.
proof.
proc; inline Lazy.init.
wp.
call (_: badw HS1.bw HS.pkR, ={glob HS, glob M}).
+ exact A_ll.
(* r1 *)
+ by conseq (_: ={m, glob HS, glob M} ==> ={res, glob HS, glob M}) => //; sim.
+ by move=> &2 _; exact hs_r1_ll.
+ by move=> &1; exact (hs1_r1_pres badw).
(* r3 *)
+ by conseq (_: ={m, glob HS, glob M} ==> ={res, glob HS, glob M}) => //; sim.
+ by move=> &2 _; exact hs_r3_ll.
+ by move=> &1; exact (hs1_r3_pres badw).
(* i2 *)
+ proc; inline Lazy.get.
  sp; if => //.
  sp; if{1}.
  - sp; if{1}.
    + sp; if{1}.
      * sp; if{2}.
        - rcondt{1} 1; first by auto => /> /#.
          rcondt{2} 3; first by auto => /> /#.
          by inline *; wp; rnd; rnd; wp; auto => /> /#.
        if{1}.
        - by inline *; wp; rnd{1}; rnd{1}; auto => />; smt(enc_ok_ll dkg_ll).
        by auto => /> /#.
      rcondf{2} 1; first by auto => /> /#.
      by auto => /> /#.
    rcondf{2} 1; first by auto => /> /#.
    by auto => /> /#.
  rcondf{2} 1; first by auto => /> /#.
  by auto => /> /#.
+ by move=> &2 _; exact hs_i2_ll.
+ by move=> &1; exact (hs1_i2_pres badw badw_closed).
(* i4 *)
+ by conseq (_: ={m, glob HS, glob M} ==> ={res, glob HS, glob M}) => //; sim.
+ by move=> &2 _; exact hs_i4_ll.
+ by move=> &1; exact (hs1_i4_pres badw).
(* test *)
+ by proc; auto.
+ by move=> &2 _; exact hs_test_ll.
+ by move=> &1; exact (hs1_test_pres badw).
inline *; auto => /> /#.
qed.

(* So the two games differ by at most the probability of the event. *)
lemma id_close &m :
  `|Pr[KX(M, A).main() @ &m : res] - Pr[KX1(Lazy, M, A).main() @ &m : res]|
  <= Pr[KX1(Lazy, M, A).main() @ &m : badw HS1.bw HS.pkR].
proof.
have h1 : Pr[KX(M, A).main() @ &m : res] <= Pr[KX1(Lazy, M, A).main() @ &m : res \/ badw HS1.bw HS.pkR].
+ by byequiv id_upto => /#.
have h2 : Pr[KX1(Lazy, M, A).main() @ &m : res /\ !badw HS1.bw HS.pkR] <= Pr[KX(M, A).main() @ &m : res].
+ byequiv (_: ={glob A, glob M} ==> (res /\ !badw HS1.bw HS.pkR){1} => res{2}) => //.
  by symmetry; conseq id_upto => /#.
have h3 : Pr[KX1(Lazy, M, A).main() @ &m : res \/ badw HS1.bw HS.pkR] <= Pr[KX1(Lazy, M, A).main() @ &m : res] + Pr[KX1(Lazy, M, A).main() @ &m : badw HS1.bw HS.pkR].
+ rewrite Pr[mu_or].
  have : 0%r <= Pr[KX1(Lazy, M, A).main() @ &m : res /\ badw HS1.bw HS.pkR] by rewrite Pr[mu_ge0].
  smt().
have h4 : Pr[KX1(Lazy, M, A).main() @ &m : res] = Pr[KX1(Lazy, M, A).main() @ &m : res /\ badw HS1.bw HS.pkR] + Pr[KX1(Lazy, M, A).main() @ &m : res /\ !badw HS1.bw HS.pkR].
+ by rewrite Pr[mu_split (badw HS1.bw HS.pkR)].
have h5 : Pr[KX1(Lazy, M, A).main() @ &m : res /\ badw HS1.bw HS.pkR] <= Pr[KX1(Lazy, M, A).main() @ &m : badw HS1.bw HS.pkR].
+ by rewrite Pr[mu_sub].
smt().
qed.

(* The event is a second preimage of the transport id of an honestly
   generated key, which R hands to the second preimage game. *)
lemma bad_spr &m :
  Pr[KX1(Lazy, M, A).main() @ &m : badw HS1.bw HS.pkR]
  = Pr[SPR(R(M, A)).main() @ &m : res].
proof.
byequiv => //; proc; inline R(M, A).find Lazy.init.
seq 27 29 : (={glob A, glob M, glob HS, HS1.bw, glob Ev, kI, kE, n, c1} /\
  kR{1} = k{2} /\ pk{2} = k{2}.`1 /\ sk{2} = k{2}.`2 /\ HS.pkR{2} = k{2}.`1).
+ by inline *; auto.
exists* HS.pkR{2}; elim* => pkv.
wp.
call (_: ={glob HS, HS1.bw, glob Ev, glob M} /\ HS.pkR{2} = pkv).
+ conseq (_: ={m, glob HS, HS1.bw, glob Ev, glob M} ==> ={res, glob HS, HS1.bw, glob Ev, glob M})
    (_: true ==> true) (_: HS.pkR = pkv ==> HS.pkR = pkv) => //; last by sim.
  by conseq (hs1_r1_pres (fun _ p => p = pkv)).
+ conseq (_: ={m, glob HS, HS1.bw, glob Ev, glob M} ==> ={res, glob HS, HS1.bw, glob Ev, glob M})
    (_: true ==> true) (_: HS.pkR = pkv ==> HS.pkR = pkv) => //; last by sim.
  by conseq (hs1_r3_pres (fun _ p => p = pkv)).
+ conseq (_: ={m, glob HS, HS1.bw, glob Ev, glob M} ==> ={res, glob HS, HS1.bw, glob Ev, glob M})
    (_: true ==> true) (_: HS.pkR = pkv ==> HS.pkR = pkv) => //; last by sim.
  by conseq (hs1_i2_pres (fun _ p => p = pkv) _); rewrite /spr_closed.
+ conseq (_: ={m, glob HS, HS1.bw, glob Ev, glob M} ==> ={res, glob HS, HS1.bw, glob Ev, glob M})
    (_: true ==> true) (_: HS.pkR = pkv ==> HS.pkR = pkv) => //; last by sim.
  by conseq (hs1_i4_pres (fun _ p => p = pkv)).
+ by proc; auto.
by auto => /> /#.
qed.

(* ---------------------------------------------------------------------- *)
(* The second step: drawing the act three encapsulation when the game
   starts gives the same distribution as drawing it in act three. The
   oracles other than act two never touch it, so the draw moves past them;
   act two takes the value already drawn instead of drawing one. *)
lemma eager_r1 :
  eager [Ev.resample();, HS1(Eager, M).r1 ~ HS1(Lazy, M).r1, Ev.resample(); :
    ={m, glob HS, HS1.bw, glob Ev, glob M} ==>
    ={res, glob HS, HS1.bw, glob Ev, glob M}].
proof.
eager proc; inline Ev.resample.
swap{2} 4 -3; sim.
qed.

lemma eager_r3 :
  eager [Ev.resample();, HS1(Eager, M).r3 ~ HS1(Lazy, M).r3, Ev.resample(); :
    ={m, glob HS, HS1.bw, glob Ev, glob M} ==>
    ={res, glob HS, HS1.bw, glob Ev, glob M}].
proof.
eager proc; inline Ev.resample.
swap{2} 4 -3; sim.
qed.

lemma eager_i4 :
  eager [Ev.resample();, HS1(Eager, M).i4 ~ HS1(Lazy, M).i4, Ev.resample(); :
    ={m, glob HS, HS1.bw, glob Ev, glob M} ==>
    ={res, glob HS, HS1.bw, glob Ev, glob M}].
proof.
eager proc; inline Ev.resample.
swap{2} 4 -3; sim.
qed.

lemma eager_i2 :
  eager [Ev.resample();, HS1(Eager, M).i2 ~ HS1(Lazy, M).i2, Ev.resample(); :
    ={m, glob HS, HS1.bw, glob Ev, glob M} ==>
    ={res, glob HS, HS1.bw, glob Ev, glob M}].
proof.
eager proc; inline Ev.resample Eager.get Lazy.get.
case (HS.ist{1} = 0); last first.
+ rcondf{1} 3; first by move=> &m; wp; if; auto.
  rcondf{2} 2; first by auto.
  by swap{1} 1 2; sim.
rcondt{1} 3; first by move=> &m; wp; if; auto.
rcondt{2} 2; first by auto.
case (i2go HS.ih{1} HS.esk{1} HS.ick{1} HS.pkR{1} m{1}); last first.
+ rcondf{1} 11; first by move=> &m; wp; if; auto => />; smt().
  rcondf{2} 10; first by auto => />; smt().
  by swap{1} 1 10; sim.
rcondt{1} 11; first by move=> &m; wp; if; auto => />; smt().
rcondt{2} 10; first by auto => />; smt().
rcondf{2} 28; first by move=> &m; sp; if; auto.
case (Ev.used{1}).
+ rcondf{1} 1; first by move=> &m; skip => />.
  case (mpk_ok HS.pkR{1}.`1).
  + rcondt{1} 11; first by move=> &m; auto.
    rcondt{2} 12; first by move=> &m; auto.
    by swap{1} 11 1; sim.
  rcondf{1} 11; first by move=> &m; auto => /> /#.
  rcondf{2} 12; first by move=> &m; auto => /> /#.
  by sim.
rcondf{1} 12; first by move=> &m; if; auto => /> /#.
case (mpk_ok HS.pkR{1}.`1).
+ rcondt{1} 1; first by move=> &m; skip => />.
  rcondt{2} 12; first by move=> &m; auto.
  by swap{1} 1 11; sim.
rcondf{1} 1; first by move=> &m; skip => /> /#.
rcondf{2} 12; first by move=> &m; auto => /> /#.
by sim.
qed.

lemma eager_test :
  eager [Ev.resample();, HS1(Eager, M).test ~ HS1(Lazy, M).test, Ev.resample(); :
    ={glob HS, HS1.bw, glob Ev, glob M} ==>
    ={res, glob HS, HS1.bw, glob Ev, glob M}].
proof.
eager proc; inline Ev.resample.
sim.
qed.

lemma eager_run :
  eager [Ev.resample();, A(HS1(Eager, M)).run ~ A(HS1(Lazy, M)).run, Ev.resample(); :
    ={arg, glob A, glob HS, HS1.bw, glob Ev, glob M} ==>
    ={res, glob A, glob HS, HS1.bw, glob Ev, glob M}].
proof.
eager proc (={glob HS, HS1.bw, glob Ev, glob M}) => //; try by sim.
+ by apply eager_r1.
+ by apply eager_r3.
+ by apply eager_i2.
+ by apply eager_i4.
by apply eager_test.
qed.

(* KX1 with the lazy encapsulation, followed by a draw that is never used,
   is KX1 with the lazy encapsulation. *)
equiv lazy_tail :
  KX1e(M, A).main ~ KX1(Lazy, M, A).main : ={glob A, glob M} ==> ={res}.
proof.
proc*; inline KX1e(M, A).main; inline{1} Ev.resample.
seq 1 1 : (b'{1} = r{2}).
+ by call (_: ={glob A, glob M} ==> ={res}); first by sim.
by wp; if{1}; auto => />; smt(enc_ok_ll).
qed.

equiv lazy_eager :
  KX1(Eager, M, A).main ~ KX1(Lazy, M, A).main : ={glob A, glob M} ==> ={res}.
proof.
transitivity KX1e(M, A).main
  (={glob A, glob M} ==> ={res}) (={glob A, glob M} ==> ={res}) => //;
  last by apply lazy_tail.
+ by move=> &1 &2 h; exists (glob A){1} (glob M){1}.
proc; inline KX1(Lazy, M, A).main Eager.init Lazy.init.
swap{2} 29 1; wp.
seq 27 27 : (={glob A, glob M, glob HS, HS1.bw, glob Ev, kR, kI, kE, n, c1}).
+ by sim.
by eager call eager_run; auto.
qed.

(* ---------------------------------------------------------------------- *)
(* The third step. *)

(* The Mode terminates and cannot touch the three values the failure
   event reads. *)
lemma pick_pres (P : msk -> mct -> word -> bool) :
  phoare[M.pick :
    P KEM.O_CCA2_Default.sk SO.ct3 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct3 BV.ks] = 1%r.
proof.
conseq M_ll (_: P KEM.O_CCA2_Default.sk SO.ct3 BV.ks
              ==> P KEM.O_CCA2_Default.sk SO.ct3 BV.ks) => //.
by proc (P KEM.O_CCA2_Default.sk SO.ct3 BV.ks).
qed.

(* The reduction's oracles terminate, and they leave those values alone. *)
lemma so_r1_pres (P : msk -> mct -> word -> bool) :
  phoare[SO(M, KSa, KEM.O_CCA2_Default(K)).r1 :
    P KEM.O_CCA2_Default.sk SO.ct3 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct3 BV.ks] = 1%r.
proof.
proc; sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
by inline *; auto => />; smt(enc_ok_ll dkg_ll).
qed.

lemma so_r3_pres (P : msk -> mct -> word -> bool) :
  phoare[SO(M, KSa, KEM.O_CCA2_Default(K)).r3 :
    P KEM.O_CCA2_Default.sk SO.ct3 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct3 BV.ks] = 1%r.
proof.
proc; inline *; sp; if; last by auto.
sp; if; last by auto.
sp; if.
+ sp; if; last by auto.
  sp; if; last by auto.
  sp; if; last by auto.
  sp; if; last by auto.
  by auto => />; smt(enc_ok_ll dkg_ll).
sp; if; last by auto => /#.
sp; if; last by auto => /#.
sp; if; last by auto => /#.
sp; if; last by auto => /#.
by auto => />; smt(enc_ok_ll dkg_ll).
qed.

lemma so_i2_pres (P : msk -> mct -> word -> bool) :
  phoare[SO(M, KSa, KEM.O_CCA2_Default(K)).i2 :
    P KEM.O_CCA2_Default.sk SO.ct3 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct3 BV.ks] = 1%r.
proof.
proc; inline *; sp; if; last by auto.
sp; if; last by auto.
by auto => />; smt(dkg_ll).
qed.

lemma so_i4_pres (P : msk -> mct -> word -> bool) :
  phoare[SO(M, KSa, KEM.O_CCA2_Default(K)).i4 :
    P KEM.O_CCA2_Default.sk SO.ct3 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct3 BV.ks] = 1%r.
proof.
proc; sp; if; last by auto.
sp; if; last by auto.
sp; if; last by auto.
inline KSa.tk4; sp; if; last by auto.
inline KSa.fin; wp.
call (pick_pres P); wp; sp.
by if; auto => />; smt(dword_ll).
qed.

lemma so_test_pres (P : msk -> mct -> word -> bool) :
  phoare[SO(M, KSa, KEM.O_CCA2_Default(K)).test :
    P KEM.O_CCA2_Default.sk SO.ct3 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct3 BV.ks] = 1%r.
proof. by proc. qed.

(* So the adversary, run by the reduction, terminates and leaves them
   alone too. *)
lemma A_pres (P : msk -> mct -> word -> bool) :
  phoare[A(SO(M, KSa, KEM.O_CCA2_Default(K))).run :
    P KEM.O_CCA2_Default.sk SO.ct3 BV.ks
    ==> P KEM.O_CCA2_Default.sk SO.ct3 BV.ks] = 1%r.
proof.
proc (P KEM.O_CCA2_Default.sk SO.ct3 BV.ks) => //.
+ exact A_ll.
+ exact (so_r1_pres P).
+ exact (so_r3_pres P).
+ exact (so_i2_pres P).
+ exact (so_i4_pres P).
exact (so_test_pres P).
qed.

(* The relation between KX1 with the eager encapsulation and the
   reduction, while the challenge ciphertext decapsulates to the challenge
   key. The chaining key the initiator holds after act three is the one
   the schedule computes from its salt and Diffie-Hellman value. *)
op rel (skR skI esk : skey) (pkR pkI : pkey) (ick : word) (ih : hstate)
  (itk : word) (ist : int) (key : (word * word) option) (rck : word)
  (rh : hstate) (rtk : word) (rst : int) (e3 : word * mct) (used : bool)
  (sk : msk) (c' : mct) (k : word) (fdone : bool)
  (dskR : dsk) (ct3 : mct) (skI' esk' : skey) (pkR' pkI' : pkey)
  (ick' : word) (ih' : hstate) (itk' : word) (ist' : int)
  (key' : (word * word) option) (isalt : word) (iz : dh_t) (rck' : word)
  (rh' : hstate) (rtk' : word) (rst' : int) : bool =
  skR = (sk, dskR) /\ c' = ct3 /\ pkR = pkR' /\
  skI = skI' /\ esk = esk' /\ pkI = pkI' /\
  (pk_ok pkR => e3 = (k, ct3)) /\ (ist = 0 => !used) /\
  ih = ih' /\ itk = itk' /\ ist = ist' /\ key = key' /\
  rck = rck' /\ rh = rh' /\ rtk = rtk' /\ rst = rst' /\
  (ist = 0 => ick = ick') /\
  (ist = 1 => ick = (hkdf isalt (Some (k, iz))).`1) /\
  ((ist = 0 \/ ist = 1) => !fdone).

equiv kem_upto :
  KX1(Eager, M, A).main ~ IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main :
  ={glob A, glob M} /\ !b{2}
  ==> dec KEM.O_CCA2_Default.sk{2} SO.ct3{2} = Some BV.ks{2} => ={res}.
proof.
proc; inline *.
wp.
call (_: dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks,
  ={glob M} /\ KV.k{2} = BV.ks{2} /\
  rel HS.skR{1} HS.skI{1} HS.esk{1} HS.pkR{1} HS.pkI{1} HS.ick{1} HS.ih{1}
    HS.itk{1} HS.ist{1} HS.key{1} HS.rck{1} HS.rh{1} HS.rtk{1} HS.rst{1}
    Ev.e3{1} Ev.used{1}
    KEM.O_CCA2_Default.sk{2} KEM.O_CCA2_Default.c'{2} KV.k{2} KV.fdone{2}
    SO.dskR{2} SO.ct3{2} SO.skI{2} SO.esk{2} SO.pkR{2} SO.pkI{2}
    SO.ick{2} SO.ih{2} SO.itk{2} SO.ist{2} SO.key{2} SO.isalt{2} SO.iz{2}
    SO.rck{2} SO.rh{2} SO.rtk{2} SO.rst{2}).
+ exact A_ll.
(* r1 *)
+ proc; sp.
  if; first by move=> /> /#.
  - sp; if; first by move=> /> /#.
    + sp; if; first by move=> /> /#.
      * by inline *; wp; rnd; rnd; auto => /> /#.
      by auto => /> /#.
    by auto => /> /#.
  by auto => /> /#.
+ by move=> &2 _; exact hs_r1_ll.
+ by move=> &1; exact (so_r1_pres (fun sk c k => dec sk c <> Some k)).
(* r3 *)
+ proc; sp.
  if; first by move=> /> /#.
  - sp; if; first by move=> /> /#.
    + sp; case (c{2}.`1 = SO.ct3{2}).
      * rcondt{2} 1; first by auto.
        inline *; sp.
        if; first by move=> /> /#.
        - sp; if; first by move=> /> /#.
          + sp; if; first by move=> /> /#.
            * sp; if; first by move=> /> /#.
              - by wp; rnd; rnd; auto => /> /#.
              by auto => /> /#.
            by auto => /> /#.
          by auto => /> /#.
        by auto => /> /#.
      rcondf{2} 1; first by auto.
      inline *; sp 0 1.
      rcondt{2} 1; first by auto => /> /#.
      sp; if; first by move=> /> /#.
      - sp; if; first by move=> /> /#.
        + sp; if; first by move=> /> /#.
          * sp; if; first by move=> /> /#.
            - by wp; rnd; rnd; auto => /> /#.
            by auto => /> /#.
          by auto => /> /#.
        by auto => /> /#.
      by auto => /> /#.
    by auto => /> /#.
  by auto => /> /#.
+ by move=> &2 _; exact hs_r3_ll.
+ by move=> &1; exact (so_r3_pres (fun sk c k => dec sk c <> Some k)).
(* i2 *)
+ proc; inline Eager.get KSa.tk3; sp.
  if; first by move=> /> /#.
  - sp; if; first by move=> /> /#.
    + rcondf{1} 2; first by auto => /> /#.
      by wp; rnd; auto => /> /#.
    by auto => /> /#.
  by auto => /> /#.
+ by move=> &2 _; exact hs1_i2_eager_ll.
+ by move=> &1; exact (so_i2_pres (fun sk c k => dec sk c <> Some k)).
(* i4 *)
+ proc; sp.
  if; first by move=> /> /#.
  - sp; if; first by move=> /> /#.
    + sp; if; first by move=> /> /#.
      * inline KSa.tk4; sp; if; first by move=> /> /#.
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
swap{2} [20..27] -18.
seq 10 9 : (={glob A, glob M} /\ !b{2} /\ m{1} = r{2} /\ d{1} = dR{2} /\
  kI{1} = kI{2} /\ kE{1} = kE{2} /\ ={n} /\ kR{1} = ((r.`1, dR.`1), (r.`2, dR.`2)){2} /\
  r{2} \in kg).
+ by auto.
case (mpk_ok m{1}.`1).
+ rcondt{1} 24; first by auto.
  wp; rnd{2}; wp; rnd; auto => /> &2 *.
  by split; [smt(dword_ll) | rewrite /rel /= /#].
rcondf{1} 24; first by auto.
wp; rnd{2}; wp; rnd{2}; auto => /> &2 _ hkg hok.
split; first by apply (enc_ll _ r{2}.`2); rewrite -pairS.
move=> _ e3 _ k' _.
by move=> _ *; smt().
qed.

(* The failure event of the reduction's game is at most as likely as the
   library's correctness game failing. *)
lemma bad_corr &m :
  Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m :
     dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks]
  <= Pr[KEM.Correctness(K).main() @ &m : !res].
proof.
apply (StdOrder.RealOrder.ler_trans Pr[CorrX.main() @ &m : !res]); last first.
+ exact (corrX_le &m).
byequiv => //; proc; inline *.
seq 51 17 : (dec KEM.O_CCA2_Default.sk{1} SO.ct3{1} <> Some BV.ks{1} => !b{2}).
+ wp; rnd; wp; rnd; rnd; wp; rnd; rnd; rnd; wp; rnd{1}; wp; rnd; wp; rnd.
  by auto => />; smt(dword_ll).
exists* KEM.O_CCA2_Default.sk{1}, SO.ct3{1}, BV.ks{1}; elim* => v1 v2 v3.
wp; call{1} (A_pres (fun sk c k => sk = v1 /\ c = v2 /\ k = v3)).
by auto.
qed.

(* So KX1 with the eager encapsulation and the reduction's game differ by
   at most the KEM's decapsulation failure probability. *)
lemma kem_close &m :
  `|Pr[KX1(Eager, M, A).main() @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res]|
  <= Pr[KEM.Correctness(K).main() @ &m : !res].
proof.
have h0 := bad_corr &m.
have h1 : Pr[KX1(Eager, M, A).main() @ &m : res] <= Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res \/ dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks].
+ by byequiv kem_upto => /#.
have h2 : Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res /\ !(dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks)] <= Pr[KX1(Eager, M, A).main() @ &m : res].
+ byequiv (_: ={glob A, glob M} /\ !b{1} ==>
     (res /\ !(dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks)){1} => res{2}) => //.
  by symmetry; conseq kem_upto => /#.
have h3 : Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res \/ dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks] <= Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res] + Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks].
+ rewrite Pr[mu_or].
  have : 0%r <= Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res /\ dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks] by rewrite Pr[mu_ge0].
  smt().
have h4 : Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res] = Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res /\ dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks] + Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res /\ !(dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks)].
+ by rewrite Pr[mu_split (dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks)].
have h5 : Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res /\ dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks] <= Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : dec KEM.O_CCA2_Default.sk SO.ct3 <> Some BV.ks].
+ by rewrite Pr[mu_sub].
smt().
qed.

(* The first three steps together: KX against the reduction's game. *)
lemma kx_ind &m :
  `|Pr[KX(M, A).main() @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(M, A)).main(false) @ &m : res]|
  <= Pr[SPR(R(M, A)).main() @ &m : res]
     + Pr[KEM.Correctness(K).main() @ &m : !res].
proof.
have := id_close &m.
have := bad_spr &m.
have := kem_close &m.
have -> : Pr[KX1(Lazy, M, A).main() @ &m : res] = Pr[KX1(Eager, M, A).main() @ &m : res].
+ by byequiv => //; symmetry; conseq lazy_eager => /#.
smt().
qed.

end section Generic.

(* The target lemma. The game is KX: one initiator session, one responder
   session, an adversary that controls the network and is given every
   secret key except the ML-KEM half of the responder's static one. The
   advantage in telling the initiator's transport keys from a fresh uniform
   pair is at most, once per Mode: the probability that R finds a second
   preimage of an honest key's transport id, the IND-CCA advantage of the
   ML-KEM half against B, the dual-PRF advantage of HKDF against CA, the
   multi-key PRF advantage of HKDF against CB and CC, and the probability
   that an honest ML-KEM ciphertext fails to decapsulate. *)
lemma initiator_key_secrecy_delta &m :
  `|Pr[KX(RealKey, A).main() @ &m : res] - Pr[KX(RandKey, A).main() @ &m : res]|
  <=
  Pr[SPR(R(RealKey, A)).main() @ &m : res]
  + Pr[SPR(R(RandKey, A)).main() @ &m : res]
  + `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(true) @ &m : res]|
  + `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(true) @ &m : res]|
  + `|Pr[DualGame(DualReal, CA(DP(RealKey, A))).main() @ &m : res]
    - Pr[DualGame(DualIdeal, CA(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[DualGame(DualReal, CA(DP(RandKey, A))).main() @ &m : res]
    - Pr[DualGame(DualIdeal, CA(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CB(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CB(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CC(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CC(DP(RandKey, A))).main() @ &m : res]|
  + 2%r * Pr[KEM.Correctness(K).main() @ &m : !res].
proof.
have real_ll : islossless RealKey.pick by proc.
have rand_ll : islossless RandKey.pick by proc; auto; rewrite dword_ll.
have := kx_ind RealKey real_ll &m.
have := kx_ind RandKey rand_ll &m.
have := hop_sched A RealKey &m.
have := hop_sched A RandKey &m.
have := ks_bound (DP(RealKey, A)) &m.
have := ks_bound (DP(RandKey, A)) &m.
have := hop_final A &m.
smt().
qed.

end section.

(* The same bound for a perfectly correct ML-KEM half: an honestly made
   ciphertext always decapsulates to its secret under an honestly made key.
   README.md says which KEMs meet this. The correctness term is then zero
   and drops out; every other term and hypothesis stays. *)
section.

declare module A <: Adv {
  -HS, -HS1, -Ev, -SO, -KV, -BV, -DualReal, -DualIdeal, -MuReal, -MuIdeal,
  -KEM.O_CCA2_Default
}.

declare axiom A_ll (O <: HSOracles {-A}) :
  islossless O.r1 => islossless O.r3 => islossless O.i2 =>
  islossless O.i4 => islossless O.test => islossless A(O).run.

declare axiom enc_ok_ll (pk : mpk) : mpk_ok pk => is_lossless (enc pk).

declare axiom enc_ll (pk : mpk) (sk : msk) :
  (pk, sk) \in kg => is_lossless (enc pk).

declare axiom dkg_ll : is_lossless dkg.

declare axiom dec_correct (pk : mpk) (sk : msk) (s : word) (c : mct) :
  (pk, sk) \in kg => (s, c) \in enc pk => dec sk c = Some s.

lemma corr0 &m : Pr[KEM.Correctness(K).main() @ &m : !res] = 0%r.
proof.
byphoare => //; hoare; proc; inline *; auto => /> [pk sk] hkg [s c] henc.
exact (dec_correct pk sk s c hkg henc).
qed.

lemma initiator_key_secrecy &m :
  `|Pr[KX(RealKey, A).main() @ &m : res] - Pr[KX(RandKey, A).main() @ &m : res]|
  <=
  Pr[SPR(R(RealKey, A)).main() @ &m : res]
  + Pr[SPR(R(RandKey, A)).main() @ &m : res]
  + `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(true) @ &m : res]|
  + `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(true) @ &m : res]|
  + `|Pr[DualGame(DualReal, CA(DP(RealKey, A))).main() @ &m : res]
    - Pr[DualGame(DualIdeal, CA(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[DualGame(DualReal, CA(DP(RandKey, A))).main() @ &m : res]
    - Pr[DualGame(DualIdeal, CA(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CB(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CB(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CC(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CC(DP(RandKey, A))).main() @ &m : res]|.
proof.
have := initiator_key_secrecy_delta A A_ll enc_ok_ll enc_ll dkg_ll &m.
by rewrite (corr0 &m).
qed.

end section.

print initiator_key_secrecy_delta.
print initiator_key_secrecy.
