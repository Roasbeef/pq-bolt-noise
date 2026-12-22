(* The negative control: with the ML-KEM half of the responder's static
   private key, the adversary tells the initiator's transport keys from a
   fresh pair almost always.

   KXL is the game KX of Handshake.ec with one change: the adversary is
   also handed the ML-KEM half of the responder's static private key. It
   already holds the Diffie-Hellman half in KX. Everything else, including
   the oracles, is the same code. The adversary Att plays the responder's
   part itself: it answers act one, decapsulates act three with the leaked
   key, writes act four, and compares the keys it computes with the keys
   the game returns.

   This shows two things. The hypothesis the target lemma rests on, that the
   ML-KEM half of the responder's static key is not compromised, cannot be
   dropped. And the game is not vacuous: its initiator does accept, and the
   keys it returns do depend on the Mode. *)

require import AllCore Distr FMap List.
require import Handshake.

module type AdvL (O : HSOracles) = {
  proc run(pkR : pkey, pkI : pkey, skI : skey, m1 : act1, esk : skey,
           dskR : dsk, mskR : msk) : bool
}.

module KXL (M : Mode) (A : AdvL) = {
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
    b' <@ A(HS(M)).run(kR.`1, kI.`1, kI.`2, (n, kE.`1, c1), kE.`2, kR.`2.`2,
                       kR.`2.`1);
    return b';
  }
}.

(* The adversary. It never calls the responder oracles: it writes acts two
   and four itself and reads act three with the leaked key. kk is its own
   computation of the transport keys. *)
module Att (O : HSOracles) = {
  proc run(pkR : pkey, pkI : pkey, skI : skey, m1 : act1, esk : skey,
           dskR : dsk, mskR : msk) : bool = {
    var ack, ath, atk : word;
    var ah : hstate;
    var e2, e4 : ss * ctxt;
    var c2 : cpk_t;
    var t2, t4 : tag_t;
    var o3 : act3 option;
    var s3 : ss option;
    var c4 : cct_t;
    var kk : word * word;
    var ok : (word * word) option;
    var acc : bool;

    (ack, ath, atk) <- hkdf3 ck0 (tid pkR);
    ah <- mixtag (mixpk (mixn (mixw h0 ath) m1.`1) m1.`2) m1.`3;
    (ack, atk) <- hkdfn ack m1.`1;
    e2 <@ HK.encaps(m1.`2);
    ah <- mixct ah e2.`2;
    (ack, atk) <- hkdf ack (Some e2.`1);
    c2 <- sealpk atk 0 ah pkR;
    ah <- mixcpk ah c2;
    t2 <- seal0 atk 1 ah;
    ah <- mixtag ah t2;
    o3 <@ O.i2((e2.`2, c2, t2));
    s3 <- hdec (mskR, dskR) (oget (openct atk 2 ah (oget o3).`1));
    ah <- mixcct ah (oget o3).`1;
    (ack, atk) <- hkdf ack s3;
    ah <- mixtag (mixcpk ah (oget o3).`2) (oget o3).`3;
    e4 <@ HK.encaps(pkI);
    c4 <- sealct atk 2 ah e4.`2;
    ah <- mixcct ah c4;
    (ack, atk) <- hkdf ack (Some e4.`1);
    t4 <- seal0 atk 0 ah;
    kk <- hkdf ack None;
    acc <@ O.i4((c4, t4));
    ok <@ O.test();
    return ok = Some kk;
  }
}.

module Triv = {
  proc main() : unit = {
  }
}.

(* A hybrid key pair as HK.keygen makes one. *)
op honest (k : pkey * skey) : bool =
  (k.`1.`1, k.`2.`1) \in kg /\ (k.`1.`2, k.`2.`2) \in dkg.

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

(* So the hybrid is correct on honest keys. *)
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

(* Run beside a program that does nothing, the game with the real keys
   always ends with the adversary answering true. *)
lemma real_true :
  equiv[KXL(RealKey, Att).main ~ Triv.main : true ==> res{1}].
proof.
proc; inline Att(HS(RealKey)).run.
(* Up to act two, which Att writes itself. *)
seq 41 0 : (
  HS.ist{1} = 0 /\ HS.key{1} = None /\
  honest (HS.pkI{1}, HS.skI{1}) /\ honest (HS.pkR{1}, HS.skR{1}) /\
  HS.skR{1} = (mskR{1}, dskR{1}) /\ pkR{1} = HS.pkR{1} /\ pkI{1} = HS.pkI{1} /\
  hdec HS.esk{1} e2{1}.`2 = Some e2{1}.`1 /\
  (ack{1}, atk{1}) = hkdf HS.ick{1} (Some e2{1}.`1) /\
  c2{1} = sealpk atk{1} 0 (mixct HS.ih{1} e2{1}.`2) HS.pkR{1} /\
  t2{1} = seal0 atk{1} 1 (mixcpk (mixct HS.ih{1} e2{1}.`2) c2{1}) /\
  ah{1} = mixtag (mixcpk (mixct HS.ih{1} e2{1}.`2) c2{1}) t2{1}).
+ inline HK.keygen HK.encaps.
  wp; rnd{1}; rnd{1}; wp; rnd{1}; wp; rnd{1}; rnd{1}; wp; rnd{1}; rnd{1}; wp; rnd{1}; rnd{1}.
  auto => />.
  rewrite kg_ll dkg_ll /= => m hm d hd m0 hm0 d0 hd0 m2 hm2 d1 hd1 n _.
  split; first by apply (enc_ll _ m2.`2); rewrite -pairS.
  move=> _ e he d2 hd2; rewrite -!pairS hm hd hm0 hd0 /=.
  have := hdec_honest ((m2.`1, d1.`1), (m2.`2, d1.`2)) e d2 _ he hd2.
  - by rewrite /honest /= -!pairS hm2 hd1.
  by move=> /= ->.
(* Act three, from the initiator, read by Att with the leaked key. *)
seq 5 0 : (
  HS.ist{1} = 1 /\ HS.key{1} = None /\
  honest (HS.pkI{1}, HS.skI{1}) /\ pkI{1} = HS.pkI{1} /\
  ack{1} = HS.ick{1} /\ atk{1} = HS.itk{1} /\ ah{1} = HS.ih{1}).
+ inline HS(RealKey).i2 HK.encaps; sp.
  rcondt{1} 1; first by auto.
  sp; rcondt{1} 1; first by auto => /#.
  sp; rcondt{1} 1; first by auto => />; smt(openpk_sealpk).
  sp; rcondt{1} 1; first by auto => />; smt(open0_seal0 openpk_sealpk).
  sp; rcondt{1} 1; first by auto => />; smt(openpk_sealpk mpk_ok_kg dpk_ok_dkg).
  wp; rnd{1}; rnd{1}; auto => />.
  move=> &1 hck hoss hm hI1 hI2 hR1 hR2 hd2 hack hc2 ht2.
  have [hc ht] : ck0{1} = ack{1} /\ tk0{1} = atk{1} by smt().
  rewrite ht openpk_sealpk /= (enc_ll _ _ hR1) dkg_ll /= => e he d hd.
  rewrite openct_sealct /=.
  have := hdec_honest (HS.pkR{1}, (mskR{1}, dskR{1})) e d _ he hd.
  - by rewrite /honest /= hR1 hR2.
  move=> /= ->; smt().
(* Act four, which Att writes, and the test. *)
inline *; sp.
seq 2 0 : (#pre /\ e{1} \in enc pk{1}.`1 /\ d{1} \in dkg).
+ by auto => /> &1 hI1 hI2; rewrite (enc_ll _ _ hI1) dkg_ll.
auto => /> &1 hI1 hI2 he hd.
have := hdec_honest (HS.pkI{1}, HS.skI{1}) e{1} d{1} _ he hd.
+ by rewrite /honest /= hI1 hI2.
by move=> /= h; rewrite openct_sealct /= h /= open0_seal0.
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
seq 52 : (HS.key = None) 1%r (mu1 dword witness) 0%r _ => //.
+ exists* kk; elim* => v.
  inline HS(RandKey).test; wp.
  by call (i4_rand v); auto.
hoare.
seq 41 : (HS.key = None); first by inline *; auto.
seq 1 : (HS.key = None).
+ call (_: HS.key = None ==> HS.key = None) => //.
  proc; inline *; sp; if => //; sp; if => //; sp; if => //.
  by sp; if => //; sp; if => //; auto.
by inline *; auto.
qed.

print leak_real.
print leak_rand.
print dword_w.
