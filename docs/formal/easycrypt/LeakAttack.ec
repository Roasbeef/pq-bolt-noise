(* The negative control: with the responder's static private key, the
   adversary tells the initiator's transport keys from a fresh pair almost
   always.

   KXL is the game KX of Handshake.ec with one change: the adversary is
   also handed the responder's static private key. Everything else,
   including the oracles, is the same code. The adversary Att decapsulates
   act one, plays the responder's part itself, and compares the keys it
   computes with the keys the game returns.

   This shows two things. The hypothesis the target lemma rests on, that the
   responder's static key is not compromised, cannot be dropped. And the
   game is not vacuous: its initiator does accept, and the keys it returns
   do depend on the Mode. *)

require import AllCore Distr FMap List.
require import Handshake.

module type AdvL (O : HSOracles) = {
  proc run(pkR : pkey, pkI : pkey, skI : skey, m1 : act1, esk : skey,
           skR : skey) : bool
}.

module KXL (M : Mode) (A : AdvL) = {
  proc main() : bool = {
    var kR, kI, kE : pkey * skey;
    var e1 : word * ctxt;
    var h : hstate;
    var tk : word;
    var c1 : tag_t;
    var b' : bool;

    kR <$ kg;
    e1 <$ enc kR.`1;
    kI <$ kg;
    kE <$ kg;
    HS.skR <- kR.`2;
    HS.pkI <- kI.`1;
    HS.skI <- kI.`2;
    HS.esk <- kE.`2;
    HS.ct1 <- e1.`2;
    HS.hR <- h0 kR.`1;
    h <- mixct HS.hR e1.`2;
    (HS.ick, tk) <- hkdf ck0 (Some e1.`1);
    h <- mixpk h kE.`1;
    c1 <- seal0 tk 0 h;
    HS.ih <- mixtag h c1;
    HS.ist <- 0;
    HS.key <- None;
    HS.rst <- 0;
    HS.rck <- witness;
    HS.rtk <- witness;
    HS.itk <- witness;
    HS.rh <- witness;
    b' <@ A(HS(M)).run(kR.`1, kI.`1, kI.`2, (e1.`2, kE.`1, c1), kE.`2, kR.`2);
    return b';
  }
}.

(* The adversary. It never calls the responder oracles: it recovers the
   act one secret with the leaked key and writes acts two and four itself.
   kk is its own computation of the transport keys. *)
module Att (O : HSOracles) = {
  proc run(pkR : pkey, pkI : pkey, skI : skey, m1 : act1, esk : skey,
           skR : skey) : bool = {
    var ck, tk : word;
    var h : hstate;
    var e2, e3 : word * ctxt;
    var c2, t4 : tag_t;
    var o3 : act3 option;
    var c4 : cct_t;
    var kk : word * word;
    var ok : (word * word) option;
    var acc : bool;

    (ck, tk) <- hkdf ck0 (Some (oget (dec skR m1.`1)));
    h <- mixtag (mixpk (mixct (h0 pkR) m1.`1) m1.`2) m1.`3;
    e2 <$ enc m1.`2;
    h <- mixct h e2.`2;
    (ck, tk) <- hkdf ck (Some e2.`1);
    c2 <- seal0 tk 0 h;
    o3 <@ O.i2((e2.`2, c2));
    h <- mixtag h c2;
    h <- mixcpk h (oget o3).`1;
    h <- mixtag h (oget o3).`2;
    e3 <$ enc pkI;
    c4 <- sealct tk 3 h e3.`2;
    h <- mixcct h c4;
    (ck, tk) <- hkdf ck (Some e3.`1);
    t4 <- seal0 tk 0 h;
    kk <- hkdf ck None;
    acc <@ O.i4((c4, t4));
    ok <@ O.test();
    return ok = Some kk;
  }
}.

module Triv = {
  proc main() : unit = {
  }
}.

section.

(* The KEM is perfectly correct and its distributions are lossless on
   honest keys. *)
declare axiom dec_correct (pk : pkey) (sk : skey) (s : word) (c : ctxt) :
  (pk, sk) \in kg => (s, c) \in enc pk => dec sk c = Some s.

declare axiom kg_ll : is_lossless kg.

declare axiom enc_ll (pk : pkey) (sk : skey) :
  (pk, sk) \in kg => is_lossless (enc pk).

(* The AEAD is correct: what is sealed opens. *)
declare axiom open0_seal0 (k : word) (n : int) (h : hstate) :
  open0 k n h (seal0 k n h).

declare axiom openct_sealct (k : word) (n : int) (h : hstate) (c : ctxt) :
  openct k n h (sealct k n h c) = Some c.

(* What the initiator does with an honest act two. *)
lemma i2_spec (ma : act2) (s c0 : word) (hh : hstate) (sk0 : skey) :
  phoare[HS(RealKey).i2 :
    m = ma /\ HS.ist = 0 /\ HS.key = None /\ HS.ick = c0 /\ HS.ih = hh /\
    HS.skI = sk0 /\ dec HS.esk ma.`1 = Some s /\
    ma.`2 = seal0 (hkdf c0 (Some s)).`2 0 (mixct hh ma.`1)
    ==>
    HS.ist = 1 /\ HS.key = None /\ HS.skI = sk0 /\
    HS.ick = (hkdf c0 (Some s)).`1 /\ HS.itk = (hkdf c0 (Some s)).`2 /\
    HS.ih = mixtag (mixcpk (mixtag (mixct hh ma.`1) ma.`2) (oget res).`1)
              (oget res).`2] = 1%r.
proof. by proc; auto => />; smt(open0_seal0). qed.

(* What the initiator does with an honest act four. *)
lemma i4_spec (ma : act4) (c : ctxt) (s c0 : word) :
  phoare[HS(RealKey).i4 :
    m = ma /\ HS.ist = 1 /\ HS.ick = c0 /\
    openct HS.itk 3 HS.ih ma.`1 = Some c /\ dec HS.skI c = Some s /\
    ma.`2 = seal0 (hkdf c0 (Some s)).`2 0 (mixcct HS.ih ma.`1)
    ==>
    HS.key = Some (hkdf (hkdf c0 (Some s)).`1 None)] = 1%r.
proof. by proc; inline *; auto => />; smt(open0_seal0). qed.

(* Run beside a program that does nothing, the game with the real keys
   always ends with the adversary answering true. *)
lemma real_true :
  equiv[KXL(RealKey, Att).main ~ Triv.main : true ==> res{1}].
proof.
proc; inline Att(HS(RealKey)).run.
wp; call{1} (_: true ==> res = HS.key); first by proc.
ecall{1} (i4_spec (c4, t4){1} e3{1}.`2 e3{1}.`1 HS.ick{1}).
wp; rnd{1}; wp.
ecall{1} (i2_spec (e2.`2, c2){1} e2{1}.`1 HS.ick{1} HS.ih{1} HS.skI{1}).
wp; rnd{1}; wp; rnd{1}; rnd{1}; rnd{1}; rnd{1}; auto => />.
rewrite kg_ll /= => -[pkR skR] hR /=.
rewrite (enc_ll pkR skR hR) /= => -[s1 c1] h1 /= [pkI skI] hI /= [pkE skE] hE /=.
rewrite (enc_ll pkE skE hE) /= => -[s2 c2] h2 /=.
rewrite (dec_correct pkR skR s1 c1 hR h1) (dec_correct pkE skE s2 c2 hE h2) /=.
move=> res3; rewrite (enc_ll pkI skI hI) /= => -[s3 c3] h3 /=.
by rewrite openct_sealct (dec_correct pkI skI s3 c3 hI h3).
qed.

(* Against the real keys the adversary always answers true. *)
lemma leak_real &m :
  Pr[KXL(RealKey, Att).main() @ &m : res] = 1%r.
proof.
have <- : Pr[Triv.main() @ &m : true] = 1%r.
+ by byphoare => //; proc.
by byequiv real_true.
qed.

end section.

(* Every word has the same probability under the uniform distribution. *)
lemma dword1 (x : word) : mu1 dword x = mu1 dword witness.
proof. exact W.DWord.dunifin_funi. qed.

(* That probability is one in 2^256. *)
lemma dword_w : mu1 dword witness = 1%r / (2 ^ 256)%r.
proof. by rewrite W.DWord.dunifin1E W.word_card. qed.

(* With a fresh pair stored at acceptance, the stored pair equals any fixed
   pair with probability at most that of one uniform word. *)
lemma i4_rand (v : word * word) :
  phoare[HS(RandKey).i4 : HS.key = None ==> HS.key = Some v] <= (mu1 dword witness).
proof.
proc; sp.
if; last by hoare; auto.
sp; if; last by hoare; auto.
sp; if; last by hoare; auto.
sp; if; last by hoare; auto.
inline *.
seq 3 : (a1 = v.`1) (mu1 dword witness) 1%r _ 0%r => //.
+ rnd (pred1 v.`1); auto => /> *.
  by have -> := dword1 v.`1.
+ exact ge0_mu.
by hoare; auto => /> /#.
qed.

(* Against a fresh pair the adversary answers true with probability at
   most that of guessing one uniform 256-bit word. No hypothesis is
   needed. *)
lemma leak_rand &m :
  Pr[KXL(RandKey, Att).main() @ &m : res] <= mu1 dword witness.
proof.
byphoare (_: true ==> res) => //.
proc; inline Att(HS(RandKey)).run.
seq 44 : (HS.key = None) 1%r (mu1 dword witness) 0%r _ => //.
+ exists* kk; elim* => v.
  inline HS(RandKey).test; wp.
  by call (i4_rand v); auto.
by hoare; inline *; auto.
qed.

print leak_real.
print leak_rand.
print dword_w.
