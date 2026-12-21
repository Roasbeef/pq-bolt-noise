(* The key schedule from act one on, and the steps that replace it by
   independent random values.

   Every chaining key the game cares about descends from the ML-KEM secret
   of act one, mixed with some Diffie-Hellman value. The initiator mixes in
   its own, and the responder, given act one with the same ML-KEM
   ciphertext, mixes in whatever its own Diffie-Hellman computation gives.
   This file isolates those keys behind an interface: the handshake asks for
   a handshake key or for the final transport keys, and names the chaining
   key it means by the Diffie-Hellman value z of act one and the later
   shared secrets mixed into it. The handshake never holds one of these
   chaining keys itself, nor the ML-KEM secret.

   For any program D that uses the interface:

     KSG(Init0, KSa, D)   the real schedule, from a uniform ML-KEM secret
       = IkmGame(IkmReal, CA(D))                          (hopA)
     IkmGame(IkmIdeal, CA(D)) = MuGame(MuReal, CB(D))     (hopB)
     MuGame(MuIdeal, CB(D)) = MuGame(MuReal, CC(D))       (hopC)
     MuGame(MuIdeal, CC(D)) = MuGame(MuReal, CD(D))       (hopD)
     MuGame(MuIdeal, CD(D)) = KSG(Init4, KS4, D)          (hopE)

   In KS4 every handshake key is an independent uniform value and the
   transport keys are a fresh uniform pair. ks_bound adds the four gaps up.

   The steps go down the chain one level at a time. A level can be replaced
   only when its keys are already uniform, which the level above provides. *)

require import AllCore Distr FMap List.
require import Handshake.

(* What the handshake asks of the key schedule. z is the Diffie-Hellman
   value of act one, x2 the shared secret of act two and x3 the one of act
   four.

     tk1 z          temp_k1
     tk2 z x2       temp_k2
     tk3 z x2 x3    temp_k3
     fin z x2 x3    the transport keys, HKDF(ck, zero)

   fin gives the transport keys on its first call only. The handshake calls
   it at most once; a later call returns a fresh uniform pair in every
   implementation below. *)
module type KS = {
  proc tk1(z : dh_t) : word
  proc tk2(z : dh_t, x2 : ss) : word
  proc tk3(z : dh_t, x2 : ss, x3 : ss) : word
  proc fin(z : dh_t, x2 : ss, x3 : ss) : word * word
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
   one. t1, t2 and t3 hold handshake keys that have become independent
   uniform values. *)
module KV = {
  var k : word
  var fdone : bool
  var t1 : (dh_t, word) fmap
  var t2 : (dh_t * ss, word) fmap
  var t3 : (dh_t * ss * ss, word) fmap
}.

(* The schedule as the spec computes it, from the ML-KEM secret. *)
module KSa : KS = {
  proc tk1(z : dh_t) : word = {
    return (hkdf ck0 (Some (KV.k, z))).`2;
  }

  proc tk2(z : dh_t, x2 : ss) : word = {
    return (hkdf (hkdf ck0 (Some (KV.k, z))).`1 (Some x2)).`2;
  }

  proc tk3(z : dh_t, x2 : ss, x3 : ss) : word = {
    return (hkdf (hkdf (hkdf ck0 (Some (KV.k, z))).`1 (Some x2)).`1 (Some x3)).`2;
  }

  proc fin(z : dh_t, x2 : ss, x3 : ss) : word * word = {
    var r, a1, a2;

    if (!KV.fdone) {
      KV.fdone <- true;
      r <- hkdf (hkdf (hkdf (hkdf ck0 (Some (KV.k, z))).`1 (Some x2)).`1 (Some x3)).`1 None;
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
(* Level zero: the first key derivation is asked of the oracle of the first
   assumption, at the Diffie-Hellman value. *)
module KSx (O : IkmOracle) : KS = {
  proc tk1(z : dh_t) : word = {
    var v;

    v <@ O.f(z);
    return v.`2;
  }

  proc tk2(z : dh_t, x2 : ss) : word = {
    var v;

    v <@ O.f(z);
    return (hkdf v.`1 (Some x2)).`2;
  }

  proc tk3(z : dh_t, x2 : ss, x3 : ss) : word = {
    var v;

    v <@ O.f(z);
    return (hkdf (hkdf v.`1 (Some x2)).`1 (Some x3)).`2;
  }

  proc fin(z : dh_t, x2 : ss, x3 : ss) : word * word = {
    var r, a1, a2, v;

    if (!KV.fdone) {
      KV.fdone <- true;
      v <@ O.f(z);
      r <- hkdf (hkdf (hkdf v.`1 (Some x2)).`1 (Some x3)).`1 None;
    } else {
      a1 <$ dword;
      a2 <$ dword;
      r <- (a1, a2);
    }
    return r;
  }
}.

(* The reduction to the first key derivation assumption. *)
module CA (D : KSDist) (O : IkmOracle) = {
  proc distinguish() : bool = {
    var b;

    KV.fdone <- false;
    b <@ D(KSx(O)).run();
    return b;
  }
}.

(* ---------------------------------------------------------------------- *)
(* Level one: temp_k1 is a stored uniform value, and HKDF under the chaining
   key after act one is asked of the multi-key oracle under the index
   (z, []). When a new z appears, get1 makes the oracle sample that key with
   a throwaway query at the zero-length input. The schedule never puts the
   zero-length input under this key, so the answer is thrown away. *)
module KSb (O : MuOracle) = {
  proc get1(z : dh_t) : unit = {
    var t;

    if (z \notin KV.t1) {
      O.f((z, []), None);
      t <$ dword;
      KV.t1.[z] <- t;
    }
  }

  proc tk1(z : dh_t) : word = {
    get1(z);
    return oget KV.t1.[z];
  }

  proc tk2(z : dh_t, x2 : ss) : word = {
    var v;

    get1(z);
    v <@ O.f((z, []), Some x2);
    return v.`2;
  }

  proc tk3(z : dh_t, x2 : ss, x3 : ss) : word = {
    var v;

    get1(z);
    v <@ O.f((z, []), Some x2);
    return (hkdf v.`1 (Some x3)).`2;
  }

  proc fin(z : dh_t, x2 : ss, x3 : ss) : word * word = {
    var r, a1, a2, v;

    if (!KV.fdone) {
      KV.fdone <- true;
      get1(z);
      v <@ O.f((z, []), Some x2);
      r <- hkdf (hkdf v.`1 (Some x3)).`1 None;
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
    KV.t1 <- empty;
    b <@ D(KSb(O)).run();
    return b;
  }
}.

(* Level two: temp_k2 is a stored uniform value too, and HKDF under the
   chaining key after act two is asked of the oracle under the index
   (z, [x2]), again with a throwaway query at the zero-length input when a
   new key appears. *)
module KSc (O : MuOracle) = {
  proc get1(z : dh_t) : unit = {
    var t;

    if (z \notin KV.t1) {
      t <$ dword;
      KV.t1.[z] <- t;
    }
  }

  proc get2(z : dh_t, x2 : ss) : unit = {
    var t;

    if ((z, x2) \notin KV.t2) {
      O.f((z, [x2]), None);
      t <$ dword;
      KV.t2.[(z, x2)] <- t;
    }
  }

  proc tk1(z : dh_t) : word = {
    get1(z);
    return oget KV.t1.[z];
  }

  proc tk2(z : dh_t, x2 : ss) : word = {
    get1(z);
    get2(z, x2);
    return oget KV.t2.[(z, x2)];
  }

  proc tk3(z : dh_t, x2 : ss, x3 : ss) : word = {
    var v;

    get1(z);
    get2(z, x2);
    v <@ O.f((z, [x2]), Some x3);
    return v.`2;
  }

  proc fin(z : dh_t, x2 : ss, x3 : ss) : word * word = {
    var r, a1, a2, v;

    if (!KV.fdone) {
      KV.fdone <- true;
      get1(z);
      get2(z, x2);
      v <@ O.f((z, [x2]), Some x3);
      r <- hkdf v.`1 None;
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
    KV.t1 <- empty;
    KV.t2 <- empty;
    b <@ D(KSc(O)).run();
    return b;
  }
}.

(* Level three: temp_k3 is a stored uniform value as well, and the final
   split is asked of the oracle under the index (z, [x2; x3]). The split is
   the one use of the zero-length input, so here the throwaway query is at a
   fixed input instead. *)
module KSd (O : MuOracle) = {
  proc get1(z : dh_t) : unit = {
    var t;

    if (z \notin KV.t1) {
      t <$ dword;
      KV.t1.[z] <- t;
    }
  }

  proc get2(z : dh_t, x2 : ss) : unit = {
    var t;

    if ((z, x2) \notin KV.t2) {
      t <$ dword;
      KV.t2.[(z, x2)] <- t;
    }
  }

  proc get3(z : dh_t, x2 : ss, x3 : ss) : unit = {
    var t;

    if ((z, x2, x3) \notin KV.t3) {
      O.f((z, [x2; x3]), Some witness);
      t <$ dword;
      KV.t3.[(z, x2, x3)] <- t;
    }
  }

  proc tk1(z : dh_t) : word = {
    get1(z);
    return oget KV.t1.[z];
  }

  proc tk2(z : dh_t, x2 : ss) : word = {
    get1(z);
    get2(z, x2);
    return oget KV.t2.[(z, x2)];
  }

  proc tk3(z : dh_t, x2 : ss, x3 : ss) : word = {
    get1(z);
    get2(z, x2);
    get3(z, x2, x3);
    return oget KV.t3.[(z, x2, x3)];
  }

  proc fin(z : dh_t, x2 : ss, x3 : ss) : word * word = {
    var r, a1, a2;

    if (!KV.fdone) {
      KV.fdone <- true;
      get1(z);
      get2(z, x2);
      get3(z, x2, x3);
      r <@ O.f((z, [x2; x3]), None);
    } else {
      a1 <$ dword;
      a2 <$ dword;
      r <- (a1, a2);
    }
    return r;
  }
}.

module CD (D : KSDist) (O : MuOracle) = {
  proc distinguish() : bool = {
    var b;

    KV.fdone <- false;
    KV.t1 <- empty;
    KV.t2 <- empty;
    KV.t3 <- empty;
    b <@ D(KSd(O)).run();
    return b;
  }
}.

(* The ideal schedule. Every handshake key is an independent uniform value,
   fixed the first time it is asked for, and the transport keys are a fresh
   uniform pair. *)
module KS4 = {
  proc get1(z : dh_t) : unit = {
    var t;

    if (z \notin KV.t1) {
      t <$ dword;
      KV.t1.[z] <- t;
    }
  }

  proc get2(z : dh_t, x2 : ss) : unit = {
    var t;

    if ((z, x2) \notin KV.t2) {
      t <$ dword;
      KV.t2.[(z, x2)] <- t;
    }
  }

  proc get3(z : dh_t, x2 : ss, x3 : ss) : unit = {
    var t;

    if ((z, x2, x3) \notin KV.t3) {
      t <$ dword;
      KV.t3.[(z, x2, x3)] <- t;
    }
  }

  proc tk1(z : dh_t) : word = {
    get1(z);
    return oget KV.t1.[z];
  }

  proc tk2(z : dh_t, x2 : ss) : word = {
    get1(z);
    get2(z, x2);
    return oget KV.t2.[(z, x2)];
  }

  proc tk3(z : dh_t, x2 : ss, x3 : ss) : word = {
    get1(z);
    get2(z, x2);
    get3(z, x2, x3);
    return oget KV.t3.[(z, x2, x3)];
  }

  proc fin(z : dh_t, x2 : ss, x3 : ss) : word * word = {
    var r, a1, a2;

    if (!KV.fdone) {
      KV.fdone <- true;
      get1(z);
      get2(z, x2);
      get3(z, x2, x3);
    }
    a1 <$ dword;
    a2 <$ dword;
    r <- (a1, a2);
    return r;
  }
}.

module Init4 : KSInit = {
  proc init() : unit = {
    KV.fdone <- false;
    KV.t1 <- empty;
    KV.t2 <- empty;
    KV.t3 <- empty;
  }
}.

(* ---------------------------------------------------------------------- *)
section.

declare module D <: KSDist {-KV, -IkmReal, -IkmIdeal, -MuReal, -MuIdeal}.

(* The real schedule from a uniform ML-KEM secret is the reduction CA
   against the real oracle: the oracle's key is that secret. *)
lemma hopA &m :
  Pr[KSG(Init0, KSa, D).main() @ &m : res] = Pr[IkmGame(IkmReal, CA(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: KV.k{1} = IkmReal.k{2} /\ ={KV.fdone}).
+ by proc; inline *; auto.
+ by proc; inline *; auto.
+ by proc; inline *; auto.
+ by proc; inline *; if => //; auto.
by auto.
qed.

(* ---------------------------------------------------------------------- *)
(* Level zero ideal against level one real. What the random function holds
   at z on the left is, on the right, the key the oracle sampled for (z, [])
   paired with the stored temp_k1. *)
op invB (m : (dh_t, word * word) fmap) (keys : (idx, word) fmap)
        (t1 : (dh_t, word) fmap) : bool =
  (forall z, (z \in m) = (z \in t1)) /\
  (forall z, ((z, []) \in keys) = (z \in t1)) /\
  (forall z, z \in t1 =>
     m.[z] = Some (oget keys.[(z, [])], oget t1.[z])).

lemma get1_B (y : dh_t) :
  equiv[IkmIdeal.f ~ KSb(MuReal).get1 :
    x{1} = y /\ z{2} = y /\
    invB IkmIdeal.m{1} MuReal.keys{2} KV.t1{2}
    ==>
    invB IkmIdeal.m{1} MuReal.keys{2} KV.t1{2} /\ y \in KV.t1{2} /\
    res{1} = (oget MuReal.keys{2}.[(y, [])], oget KV.t1{2}.[y])].
proof.
proc; inline *.
if; first by move=> &1 &2; smt().
+ rcondt{2} 3; first by auto => />; smt().
  by auto => />; smt(get_setE mem_set).
by auto => />; smt().
qed.

lemma hopB &m :
  Pr[IkmGame(IkmIdeal, CA(D)).main() @ &m : res] = Pr[MuGame(MuReal, CB(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline CA(D, IkmIdeal).distinguish CB(D, MuReal).distinguish.
wp; call (_: ={KV.fdone} /\ invB IkmIdeal.m{1} MuReal.keys{2} KV.t1{2}).
+ proc.
  exists* z{2}; elim* => y.
  by wp; call (get1_B y); auto => /> /#.
+ proc.
  exists* z{2}; elim* => y.
  seq 1 1 : (={z, x2} /\ z{2} = y /\ ={KV.fdone} /\
             invB IkmIdeal.m{1} MuReal.keys{2} KV.t1{2} /\ y \in KV.t1{2} /\
             v{1} = (oget MuReal.keys{2}.[(y, [])], oget KV.t1{2}.[y])).
  - by call (get1_B y); auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
+ proc.
  exists* z{2}; elim* => y.
  seq 1 1 : (={z, x2, x3} /\ z{2} = y /\ ={KV.fdone} /\
             invB IkmIdeal.m{1} MuReal.keys{2} KV.t1{2} /\ y \in KV.t1{2} /\
             v{1} = (oget MuReal.keys{2}.[(y, [])], oget KV.t1{2}.[y])).
  - by call (get1_B y); auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
+ proc; if => //; last by auto.
  exists* z{2}; elim* => y.
  seq 2 2 : (={z, x2, x3} /\ z{2} = y /\ ={KV.fdone} /\
             invB IkmIdeal.m{1} MuReal.keys{2} KV.t1{2} /\ y \in KV.t1{2} /\
             v{1} = (oget MuReal.keys{2}.[(y, [])], oget KV.t1{2}.[y])).
  - by call (get1_B y); auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
inline *.
by auto => />; smt(mem_empty).
qed.

(* ---------------------------------------------------------------------- *)
(* Level one ideal against level two real. The random function at
   ((z, []), Some x2) on the left is the key for (z, [x2]) paired with the
   stored temp_k2 on the right. *)
op invC (m : (idx * ss option, word * word) fmap) (keys : (idx, word) fmap)
        (t2 : (dh_t * ss, word) fmap) : bool =
  (forall z x2, (((z, []), Some x2) \in m) = ((z, x2) \in t2)) /\
  (forall z x2, ((z, [x2]) \in keys) = ((z, x2) \in t2)) /\
  (forall z x2, (z, x2) \in t2 =>
     m.[((z, []), Some x2)] = Some (oget keys.[(z, [x2])], oget t2.[(z, x2)])).

lemma get1_C :
  equiv[KSb(MuIdeal).get1 ~ KSc(MuReal).get1 :
    ={z, KV.t1} /\ invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2}
    ==>
    ={KV.t1} /\ invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2}].
proof.
proc; if => //.
inline *; sp.
seq 1 0 : (={z, KV.t1} /\ invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2}).
+ if{1}; auto => /> &1 &2 h1 h2 h3 _ _ a1 _ a2 _.
  by split => [y2 y3 | y2 y3 hin]; rewrite ?mem_set ?get_setE /= ?h1 ?h3.
by auto.
qed.

lemma get2_C (yz : dh_t) (y : ss) :
  equiv[MuIdeal.f ~ KSc(MuReal).get2 :
    i{1} = (yz, []) /\ x{1} = Some y /\ z{2} = yz /\ x2{2} = y /\
    invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2}
    ==>
    invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2} /\ (yz, y) \in KV.t2{2} /\
    res{1} = (oget MuReal.keys{2}.[(yz, [y])], oget KV.t2{2}.[(yz, y)])].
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
wp; call (_: ={KV.fdone, KV.t1} /\ invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2}).
+ by proc; wp; call get1_C.
+ proc.
  exists* z{2}, x2{2}; elim* => yz y.
  by wp; call (get2_C yz y); call get1_C; auto => /> /#.
+ proc.
  exists* z{2}, x2{2}; elim* => yz y.
  seq 2 2 : (={z, x2, x3} /\ z{2} = yz /\ x2{2} = y /\ ={KV.fdone, KV.t1} /\
             invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2} /\ (yz, y) \in KV.t2{2} /\
             v{1} = (oget MuReal.keys{2}.[(yz, [y])], oget KV.t2{2}.[(yz, y)])).
  - by call (get2_C yz y); call get1_C; auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
+ proc; if => //; last by auto.
  exists* z{2}, x2{2}; elim* => yz y.
  seq 3 3 : (={z, x2, x3} /\ z{2} = yz /\ x2{2} = y /\ ={KV.fdone, KV.t1} /\
             invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2} /\ (yz, y) \in KV.t2{2} /\
             v{1} = (oget MuReal.keys{2}.[(yz, [y])], oget KV.t2{2}.[(yz, y)])).
  - by call (get2_C yz y); call get1_C; auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
inline *.
by auto => />; smt(mem_empty).
qed.

(* ---------------------------------------------------------------------- *)
(* Level two ideal against level three real. The same relation one level
   down: the random function at ((z, [x2]), Some x3) on the left is the key
   for (z, [x2; x3]) paired with the stored temp_k3 on the right. *)
op invD (m : (idx * ss option, word * word) fmap) (keys : (idx, word) fmap)
        (t3 : (dh_t * ss * ss, word) fmap) : bool =
  (forall z x2 x3, (((z, [x2]), Some x3) \in m) = ((z, x2, x3) \in t3)) /\
  (forall z x2 x3, ((z, [x2; x3]) \in keys) = ((z, x2, x3) \in t3)) /\
  (forall z x2 x3, (z, x2, x3) \in t3 =>
     m.[((z, [x2]), Some x3)] = Some (oget keys.[(z, [x2; x3])], oget t3.[(z, x2, x3)])).

lemma get1_D :
  equiv[KSc(MuIdeal).get1 ~ KSd(MuReal).get1 : ={z, KV.t1} ==> ={KV.t1}].
proof. by sim. qed.

lemma get2_D :
  equiv[KSc(MuIdeal).get2 ~ KSd(MuReal).get2 :
    ={z, x2, KV.t2} /\ invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2}
    ==>
    ={KV.t2} /\ invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2}].
proof.
proc; if => //.
inline *; sp.
seq 1 0 : (={z, x2, KV.t2} /\ invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2}).
+ if{1}; auto => /> &1 &2 h1 h2 h3 _ _ a1 _ a2 _.
  by split => [y1 y2 y3 | y1 y2 y3 hin]; rewrite ?mem_set ?get_setE /= ?h1 ?h3.
by auto.
qed.

lemma get3_D (y1 : dh_t) (y2 y3 : ss) :
  equiv[MuIdeal.f ~ KSd(MuReal).get3 :
    i{1} = (y1, [y2]) /\ x{1} = Some y3 /\ z{2} = y1 /\ x2{2} = y2 /\ x3{2} = y3 /\
    invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2}
    ==>
    invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2} /\ (y1, y2, y3) \in KV.t3{2} /\
    res{1} = (oget MuReal.keys{2}.[(y1, [y2; y3])], oget KV.t3{2}.[(y1, y2, y3)])].
proof.
proc; inline *.
if; first by move=> &1 &2; smt().
+ rcondt{2} 3; first by auto => />; smt().
  by auto => />; smt(get_setE mem_set).
by auto => />; smt().
qed.

lemma hopD &m :
  Pr[MuGame(MuIdeal, CC(D)).main() @ &m : res] = Pr[MuGame(MuReal, CD(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline CC(D, MuIdeal).distinguish CD(D, MuReal).distinguish.
wp; call (_: ={KV.fdone, KV.t1, KV.t2} /\ invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2}).
+ by proc; wp; call get1_D.
+ by proc; wp; call get2_D; call get1_D.
+ proc.
  exists* z{2}, x2{2}, x3{2}; elim* => y1 y2 y3.
  by wp; call (get3_D y1 y2 y3); call get2_D; call get1_D; auto => /> /#.
+ proc; if => //; last by auto.
  exists* z{2}, x2{2}, x3{2}; elim* => y1 y2 y3.
  seq 4 4 : (={z, x2, x3} /\ z{2} = y1 /\ x2{2} = y2 /\ x3{2} = y3 /\
             ={KV.fdone, KV.t1, KV.t2} /\
             invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2} /\ (y1, y2, y3) \in KV.t3{2} /\
             v{1} = (oget MuReal.keys{2}.[(y1, [y2; y3])], oget KV.t3{2}.[(y1, y2, y3)])).
  - by call (get3_D y1 y2 y3); call get2_D; call get1_D; auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
inline *.
by auto => />; smt(mem_empty).
qed.

(* ---------------------------------------------------------------------- *)
(* Level three ideal against the ideal schedule. The random function is
   read at the zero-length input only by the first call to fin, so that
   answer is a fresh pair. nz says that no such point has been written; it
   holds until fin has run. *)
op invE (nz : bool) (m : (idx * ss option, word * word) fmap) : bool =
  nz => forall i, (i, None) \notin m.

lemma get3_E (nz : bool) :
  equiv[KSd(MuIdeal).get3 ~ KS4.get3 :
    ={z, x2, x3, KV.t3} /\ invE nz MuIdeal.m{1}
    ==>
    ={KV.t3} /\ invE nz MuIdeal.m{1}].
proof.
proc; if => //.
inline *; sp.
seq 1 0 : (={z, x2, x3, KV.t3} /\ invE nz MuIdeal.m{1}).
+ if{1}; auto => />.
  by smt(dword_ll get_setE mem_set).
by auto.
qed.

lemma get1_E :
  equiv[KSd(MuIdeal).get1 ~ KS4.get1 : ={z, KV.t1} ==> ={KV.t1}].
proof. by sim. qed.

lemma get2_E :
  equiv[KSd(MuIdeal).get2 ~ KS4.get2 : ={z, x2, KV.t2} ==> ={KV.t2}].
proof. by sim. qed.

lemma hopE &m :
  Pr[MuGame(MuIdeal, CD(D)).main() @ &m : res] = Pr[KSG(Init4, KS4, D).main() @ &m : res].
proof.
byequiv => //; proc; inline CD(D, MuIdeal).distinguish.
wp; call (_: ={KV.fdone, KV.t1, KV.t2, KV.t3} /\ invE (!KV.fdone{1}) MuIdeal.m{1}).
+ by proc; wp; call get1_E.
+ by proc; wp; call get2_E; call get1_E.
+ proc.
  exists* KV.fdone{1}; elim* => fd.
  by wp; call (get3_E (!fd)); call get2_E; call get1_E; auto.
+ proc; if{1}; last first.
  - by rcondf{2} 1; auto.
  rcondt{2} 1; first by auto.
  seq 4 4 : (={z, x2, x3, KV.fdone, KV.t1, KV.t2, KV.t3} /\ KV.fdone{1} /\
             invE true MuIdeal.m{1}).
  - by call (get3_E true); call get2_E; call get1_E; auto => /> /#.
  inline *; sp.
  rcondt{1} 1; first by auto => />; smt().
  by auto => />; smt(get_set_sameE).
inline *.
by auto => />; smt(mem_empty).
qed.

(* The whole schedule: from a uniform ML-KEM secret to independent uniform
   keys, for the price of one use of the first assumption and three of the
   second. *)
lemma ks_bound &m :
  `|Pr[KSG(Init0, KSa, D).main() @ &m : res] - Pr[KSG(Init4, KS4, D).main() @ &m : res]|
  <=
  `|Pr[IkmGame(IkmReal, CA(D)).main() @ &m : res] - Pr[IkmGame(IkmIdeal, CA(D)).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(D)).main() @ &m : res] - Pr[MuGame(MuIdeal, CB(D)).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(D)).main() @ &m : res] - Pr[MuGame(MuIdeal, CC(D)).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CD(D)).main() @ &m : res] - Pr[MuGame(MuIdeal, CD(D)).main() @ &m : res]|.
proof.
rewrite (hopA &m) (hopB &m) (hopC &m) (hopD &m) -(hopE &m).
smt().
qed.

end section.

print ks_bound.
