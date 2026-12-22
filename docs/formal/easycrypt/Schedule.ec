(* The key schedule from act three on, and the steps that replace it by
   independent random values.

   Every chaining key the game cares about descends from the ML-KEM secret
   of act three, mixed with some salt and some Diffie-Hellman value. The
   salt is the chaining key after act two, which the adversary can compute:
   everything mixed in before act three is public to it. The initiator
   mixes in its own salt and Diffie-Hellman value, and the responder, given
   act three with the same ML-KEM ciphertext, mixes in its own salt and
   whatever its own Diffie-Hellman computation gives. This file isolates
   those keys behind an interface: the handshake asks for a handshake key or
   for the final transport keys, and names the chaining key it means by the
   salt s and the Diffie-Hellman value z of act three and by the shared
   secret of act four. The handshake never holds one of these chaining keys
   itself, nor the ML-KEM secret.

   For any program D that uses the interface:

     KSG(Init0, KSa, D)   the real schedule, from a uniform ML-KEM secret
       = DualGame(DualReal, CA(D))                        (hopA)
     DualGame(DualIdeal, CA(D)) = MuGame(MuReal, CB(D))   (hopB)
     MuGame(MuIdeal, CB(D)) = MuGame(MuReal, CC(D))       (hopC)
     MuGame(MuIdeal, CC(D)) = KSG(Init3, KS3, D)          (hopD)

   In KS3 every handshake key is an independent uniform value and the
   transport keys are a fresh uniform pair. ks_bound adds the three gaps up.

   The steps go down the chain one level at a time. A level can be replaced
   only when its keys are already uniform, which the level above provides. *)

require import AllCore Distr FMap List.
require import Handshake.

(* What the handshake asks of the key schedule. s is the salt and z the
   Diffie-Hellman value of act three, and x the shared secret of act four.

     tk3 s z       the key after act three's MixKey
     tk4 s z x     the key after act four's MixKey
     fin s z x     the transport keys, HKDF(ck, zero)

   fin gives the transport keys on its first call only. The handshake calls
   it at most once; a later call returns a fresh uniform pair in every
   implementation below. *)
module type KS = {
  proc tk3(s : word, z : dh_t) : word
  proc tk4(s : word, z : dh_t, x : ss) : word
  proc fin(s : word, z : dh_t, x : ss) : word * word
}.

module type KSInit = {
  proc init() : unit
}.

module type KSDist (S : KS) = {
  proc run() : bool
}.

module KSG (I : KSInit) (S : KS) (D : KSDist) = {
  proc main() : bool = {
    var b;

    I.init();
    b <@ D(S).run();
    return b;
  }
}.

(* The state every implementation draws on. k is the ML-KEM secret of act
   three. t3 and t4 hold handshake keys that have become independent
   uniform values. *)
module KV = {
  var k : word
  var fdone : bool
  var t3 : (word * dh_t, word) fmap
  var t4 : (word * dh_t * ss, word) fmap
}.

(* The schedule as the spec computes it, from the ML-KEM secret. *)
module KSa : KS = {
  proc tk3(s : word, z : dh_t) : word = {
    return (hkdf s (Some (KV.k, z))).`2;
  }

  proc tk4(s : word, z : dh_t, x : ss) : word = {
    return (hkdf (hkdf s (Some (KV.k, z))).`1 (Some x)).`2;
  }

  proc fin(s : word, z : dh_t, x : ss) : word * word = {
    var r, a1, a2;

    if (!KV.fdone) {
      KV.fdone <- true;
      r <- hkdf (hkdf (hkdf s (Some (KV.k, z))).`1 (Some x)).`1 None;
    } else {
      a1 <$ dword;
      a2 <$ dword;
      r <- (a1, a2);
    }
    return r;
  }
}.

(* The ML-KEM secret is uniform. *)
module Init0 : KSInit = {
  proc init() : unit = {
    KV.k <$ dword;
    KV.fdone <- false;
  }
}.

(* ---------------------------------------------------------------------- *)
(* Level zero: the key derivation of act three is asked of the oracle of
   the first assumption, at the salt and the Diffie-Hellman value. *)
module KSx (O : DualOracle) : KS = {
  proc tk3(s : word, z : dh_t) : word = {
    var v;

    v <@ O.f(s, z);
    return v.`2;
  }

  proc tk4(s : word, z : dh_t, x : ss) : word = {
    var v;

    v <@ O.f(s, z);
    return (hkdf v.`1 (Some x)).`2;
  }

  proc fin(s : word, z : dh_t, x : ss) : word * word = {
    var r, a1, a2, v;

    if (!KV.fdone) {
      KV.fdone <- true;
      v <@ O.f(s, z);
      r <- hkdf (hkdf v.`1 (Some x)).`1 None;
    } else {
      a1 <$ dword;
      a2 <$ dword;
      r <- (a1, a2);
    }
    return r;
  }
}.

(* The reduction to the first key derivation assumption. *)
module CA (D : KSDist) (O : DualOracle) = {
  proc distinguish() : bool = {
    var b;

    KV.fdone <- false;
    b <@ D(KSx(O)).run();
    return b;
  }
}.

(* ---------------------------------------------------------------------- *)
(* Level one: the act three key is a stored uniform value, and HKDF under
   the chaining key after act three is asked of the multi-key oracle under
   the index ((s, z), []). When a new (s, z) appears, get3 makes the oracle
   sample that key with a throwaway query at the zero-length input. The
   schedule never puts the zero-length input under this key, so the answer
   is thrown away. *)
module KSb (O : MuOracle) = {
  proc get3(s : word, z : dh_t) : unit = {
    var t;

    if ((s, z) \notin KV.t3) {
      O.f(((s, z), []), None);
      t <$ dword;
      KV.t3.[(s, z)] <- t;
    }
  }

  proc tk3(s : word, z : dh_t) : word = {
    get3(s, z);
    return oget KV.t3.[(s, z)];
  }

  proc tk4(s : word, z : dh_t, x : ss) : word = {
    var v;

    get3(s, z);
    v <@ O.f(((s, z), []), Some x);
    return v.`2;
  }

  proc fin(s : word, z : dh_t, x : ss) : word * word = {
    var r, a1, a2, v;

    if (!KV.fdone) {
      KV.fdone <- true;
      get3(s, z);
      v <@ O.f(((s, z), []), Some x);
      r <- hkdf v.`1 None;
    } else {
      a1 <$ dword;
      a2 <$ dword;
      r <- (a1, a2);
    }
    return r;
  }
}.

module CB (D : KSDist) (O : MuOracle) = {
  proc distinguish() : bool = {
    var b;

    KV.fdone <- false;
    KV.t3 <- empty;
    b <@ D(KSb(O)).run();
    return b;
  }
}.

(* Level two: the act four key is a stored uniform value as well, and the
   final split is asked of the oracle under the index ((s, z), [x]). The
   split is the one use of the zero-length input, so here the throwaway
   query is at a fixed input instead. *)
module KSc (O : MuOracle) = {
  proc get3(s : word, z : dh_t) : unit = {
    var t;

    if ((s, z) \notin KV.t3) {
      t <$ dword;
      KV.t3.[(s, z)] <- t;
    }
  }

  proc get4(s : word, z : dh_t, x : ss) : unit = {
    var t;

    if ((s, z, x) \notin KV.t4) {
      O.f(((s, z), [x]), Some witness);
      t <$ dword;
      KV.t4.[(s, z, x)] <- t;
    }
  }

  proc tk3(s : word, z : dh_t) : word = {
    get3(s, z);
    return oget KV.t3.[(s, z)];
  }

  proc tk4(s : word, z : dh_t, x : ss) : word = {
    get3(s, z);
    get4(s, z, x);
    return oget KV.t4.[(s, z, x)];
  }

  proc fin(s : word, z : dh_t, x : ss) : word * word = {
    var r, a1, a2;

    if (!KV.fdone) {
      KV.fdone <- true;
      get3(s, z);
      get4(s, z, x);
      r <@ O.f(((s, z), [x]), None);
    } else {
      a1 <$ dword;
      a2 <$ dword;
      r <- (a1, a2);
    }
    return r;
  }
}.

module CC (D : KSDist) (O : MuOracle) = {
  proc distinguish() : bool = {
    var b;

    KV.fdone <- false;
    KV.t3 <- empty;
    KV.t4 <- empty;
    b <@ D(KSc(O)).run();
    return b;
  }
}.

(* The ideal schedule. Every handshake key is an independent uniform value,
   fixed the first time it is asked for, and the transport keys are a fresh
   uniform pair. *)
module KS3 = {
  proc get3(s : word, z : dh_t) : unit = {
    var t;

    if ((s, z) \notin KV.t3) {
      t <$ dword;
      KV.t3.[(s, z)] <- t;
    }
  }

  proc get4(s : word, z : dh_t, x : ss) : unit = {
    var t;

    if ((s, z, x) \notin KV.t4) {
      t <$ dword;
      KV.t4.[(s, z, x)] <- t;
    }
  }

  proc tk3(s : word, z : dh_t) : word = {
    get3(s, z);
    return oget KV.t3.[(s, z)];
  }

  proc tk4(s : word, z : dh_t, x : ss) : word = {
    get3(s, z);
    get4(s, z, x);
    return oget KV.t4.[(s, z, x)];
  }

  proc fin(s : word, z : dh_t, x : ss) : word * word = {
    var r, a1, a2;

    if (!KV.fdone) {
      KV.fdone <- true;
      get3(s, z);
      get4(s, z, x);
    }
    a1 <$ dword;
    a2 <$ dword;
    r <- (a1, a2);
    return r;
  }
}.

module Init3 : KSInit = {
  proc init() : unit = {
    KV.fdone <- false;
    KV.t3 <- empty;
    KV.t4 <- empty;
  }
}.

(* ---------------------------------------------------------------------- *)
section.

declare module D <: KSDist {-KV, -DualReal, -DualIdeal, -MuReal, -MuIdeal}.

(* The real schedule from a uniform ML-KEM secret is the reduction CA
   against the real oracle: the oracle's key is that secret. *)
lemma hopA &m :
  Pr[KSG(Init0, KSa, D).main() @ &m : res] = Pr[DualGame(DualReal, CA(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: KV.k{1} = DualReal.k{2} /\ ={KV.fdone}).
+ by proc; inline *; auto.
+ by proc; inline *; auto.
+ by proc; inline *; if => //; auto.
by auto.
qed.

(* ---------------------------------------------------------------------- *)
(* Level zero ideal against level one real. What the random function holds
   at (s, z) on the left is, on the right, the key the oracle sampled for
   ((s, z), []) paired with the stored act three key. *)
op invB (m : (word * dh_t, word * word) fmap) (keys : (idx, word) fmap)
        (t3 : (word * dh_t, word) fmap) : bool =
  (forall sz, (sz \in m) = (sz \in t3)) /\
  (forall sz, ((sz, []) \in keys) = (sz \in t3)) /\
  (forall sz, sz \in t3 =>
     m.[sz] = Some (oget keys.[(sz, [])], oget t3.[sz])).

lemma get3_B (ys : word) (yz : dh_t) :
  equiv[DualIdeal.f ~ KSb(MuReal).get3 :
    s{1} = ys /\ x{1} = yz /\ s{2} = ys /\ z{2} = yz /\
    invB DualIdeal.m{1} MuReal.keys{2} KV.t3{2}
    ==>
    invB DualIdeal.m{1} MuReal.keys{2} KV.t3{2} /\ (ys, yz) \in KV.t3{2} /\
    res{1} = (oget MuReal.keys{2}.[((ys, yz), [])], oget KV.t3{2}.[(ys, yz)])].
proof.
proc; inline *.
if; first by move=> &1 &2; smt().
+ rcondt{2} 3; first by auto => />; smt().
  by auto => />; smt(get_setE mem_set).
by auto => />; smt().
qed.

lemma hopB &m :
  Pr[DualGame(DualIdeal, CA(D)).main() @ &m : res] = Pr[MuGame(MuReal, CB(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline CA(D, DualIdeal).distinguish CB(D, MuReal).distinguish.
wp; call (_: ={KV.fdone} /\ invB DualIdeal.m{1} MuReal.keys{2} KV.t3{2}).
+ proc.
  exists* s{2}, z{2}; elim* => ys yz.
  by wp; call (get3_B ys yz); auto => /> /#.
+ proc.
  exists* s{2}, z{2}; elim* => ys yz.
  seq 1 1 : (={s, z, x} /\ s{2} = ys /\ z{2} = yz /\ ={KV.fdone} /\
             invB DualIdeal.m{1} MuReal.keys{2} KV.t3{2} /\ (ys, yz) \in KV.t3{2} /\
             v{1} = (oget MuReal.keys{2}.[((ys, yz), [])], oget KV.t3{2}.[(ys, yz)])).
  - by call (get3_B ys yz); auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
+ proc; if => //; last by auto.
  exists* s{2}, z{2}; elim* => ys yz.
  seq 2 2 : (={s, z, x} /\ s{2} = ys /\ z{2} = yz /\ ={KV.fdone} /\
             invB DualIdeal.m{1} MuReal.keys{2} KV.t3{2} /\ (ys, yz) \in KV.t3{2} /\
             v{1} = (oget MuReal.keys{2}.[((ys, yz), [])], oget KV.t3{2}.[(ys, yz)])).
  - by call (get3_B ys yz); auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
inline *.
by auto => />; smt(mem_empty).
qed.

(* ---------------------------------------------------------------------- *)
(* Level one ideal against level two real. The random function at
   (((s, z), []), Some x) on the left is the key for ((s, z), [x]) paired
   with the stored act four key on the right. *)
op invC (m : (idx * ss option, word * word) fmap) (keys : (idx, word) fmap)
        (t4 : (word * dh_t * ss, word) fmap) : bool =
  (forall s z x, ((((s, z), []), Some x) \in m) = ((s, z, x) \in t4)) /\
  (forall s z x, (((s, z), [x]) \in keys) = ((s, z, x) \in t4)) /\
  (forall s z x, (s, z, x) \in t4 =>
     m.[(((s, z), []), Some x)] = Some (oget keys.[((s, z), [x])], oget t4.[(s, z, x)])).

lemma get3_C :
  equiv[KSb(MuIdeal).get3 ~ KSc(MuReal).get3 :
    ={s, z, KV.t3} /\ invC MuIdeal.m{1} MuReal.keys{2} KV.t4{2}
    ==>
    ={KV.t3} /\ invC MuIdeal.m{1} MuReal.keys{2} KV.t4{2}].
proof.
proc; if => //.
inline *; sp.
seq 1 0 : (={s, z, KV.t3} /\ invC MuIdeal.m{1} MuReal.keys{2} KV.t4{2}).
+ if{1}; auto => /> &1 &2 h1 h2 h3 _ _ a1 _ a2 _.
  by split => [y1 y2 y3 | y1 y2 y3 hin]; rewrite ?mem_set ?get_setE /= ?h1 ?h3.
by auto.
qed.

lemma get4_C (ys : word) (yz : dh_t) (y : ss) :
  equiv[MuIdeal.f ~ KSc(MuReal).get4 :
    i{1} = ((ys, yz), []) /\ x{1} = Some y /\ s{2} = ys /\ z{2} = yz /\ x{2} = y /\
    invC MuIdeal.m{1} MuReal.keys{2} KV.t4{2}
    ==>
    invC MuIdeal.m{1} MuReal.keys{2} KV.t4{2} /\ (ys, yz, y) \in KV.t4{2} /\
    res{1} = (oget MuReal.keys{2}.[((ys, yz), [y])], oget KV.t4{2}.[(ys, yz, y)])].
proof.
proc; inline *.
if; first by move=> &1 &2; smt().
+ rcondt{2} 3; first by auto => />; smt().
  by auto => />; smt(get_setE mem_set).
by auto => />; smt().
qed.

lemma hopC &m :
  Pr[MuGame(MuIdeal, CB(D)).main() @ &m : res] = Pr[MuGame(MuReal, CC(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline CB(D, MuIdeal).distinguish CC(D, MuReal).distinguish.
wp; call (_: ={KV.fdone, KV.t3} /\ invC MuIdeal.m{1} MuReal.keys{2} KV.t4{2}).
+ by proc; wp; call get3_C.
+ proc.
  exists* s{2}, z{2}, x{2}; elim* => ys yz y.
  by wp; call (get4_C ys yz y); call get3_C; auto => /> /#.
+ proc; if => //; last by auto.
  exists* s{2}, z{2}, x{2}; elim* => ys yz y.
  seq 3 3 : (={s, z, x} /\ s{2} = ys /\ z{2} = yz /\ x{2} = y /\ ={KV.fdone, KV.t3} /\
             invC MuIdeal.m{1} MuReal.keys{2} KV.t4{2} /\ (ys, yz, y) \in KV.t4{2} /\
             v{1} = (oget MuReal.keys{2}.[((ys, yz), [y])], oget KV.t4{2}.[(ys, yz, y)])).
  - by call (get4_C ys yz y); call get3_C; auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
inline *.
by auto => />; smt(mem_empty).
qed.

(* ---------------------------------------------------------------------- *)
(* Level two ideal against the ideal schedule. The random function is read
   at the zero-length input only by the first call to fin, so that answer
   is a fresh pair. nz says that no such point has been written; it holds
   until fin has run. *)
op invE (nz : bool) (m : (idx * ss option, word * word) fmap) : bool =
  nz => forall i, (i, None) \notin m.

lemma get4_E (nz : bool) :
  equiv[KSc(MuIdeal).get4 ~ KS3.get4 :
    ={s, z, x, KV.t4} /\ invE nz MuIdeal.m{1}
    ==>
    ={KV.t4} /\ invE nz MuIdeal.m{1}].
proof.
proc; if => //.
inline *; sp.
seq 1 0 : (={s, z, x, KV.t4} /\ invE nz MuIdeal.m{1}).
+ if{1}; auto => />.
  by smt(dword_ll get_setE mem_set).
by auto.
qed.

lemma get3_E :
  equiv[KSc(MuIdeal).get3 ~ KS3.get3 : ={s, z, KV.t3} ==> ={KV.t3}].
proof. by sim. qed.

lemma hopD &m :
  Pr[MuGame(MuIdeal, CC(D)).main() @ &m : res] = Pr[KSG(Init3, KS3, D).main() @ &m : res].
proof.
byequiv => //; proc; inline CC(D, MuIdeal).distinguish.
wp; call (_: ={KV.fdone, KV.t3, KV.t4} /\ invE (!KV.fdone{1}) MuIdeal.m{1}).
+ by proc; wp; call get3_E.
+ proc.
  exists* KV.fdone{1}; elim* => fd.
  by wp; call (get4_E (!fd)); call get3_E; auto.
+ proc; if{1}; last first.
  - by rcondf{2} 1; auto.
  rcondt{2} 1; first by auto.
  seq 3 3 : (={s, z, x, KV.fdone, KV.t3, KV.t4} /\ KV.fdone{1} /\
             invE true MuIdeal.m{1}).
  - by call (get4_E true); call get3_E; auto => /> /#.
  inline *; sp.
  rcondt{1} 1; first by auto => />; smt().
  by auto => />; smt(get_set_sameE).
inline *.
by auto => />; smt(mem_empty).
qed.

(* The whole schedule: from a uniform ML-KEM secret to independent uniform
   keys, for the price of one use of the first assumption and two of the
   second. *)
lemma ks_bound &m :
  `|Pr[KSG(Init0, KSa, D).main() @ &m : res] - Pr[KSG(Init3, KS3, D).main() @ &m : res]|
  <=
  `|Pr[DualGame(DualReal, CA(D)).main() @ &m : res] - Pr[DualGame(DualIdeal, CA(D)).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(D)).main() @ &m : res] - Pr[MuGame(MuIdeal, CB(D)).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(D)).main() @ &m : res] - Pr[MuGame(MuIdeal, CC(D)).main() @ &m : res]|.
proof.
rewrite (hopA &m) (hopB &m) (hopC &m) -(hopD &m).
smt().
qed.

end section.

print ks_bound.
