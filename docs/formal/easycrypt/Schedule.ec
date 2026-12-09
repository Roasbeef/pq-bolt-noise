(* The key schedule after act one, and the steps that replace it by
   independent random values.

   Every chaining key the initiator derives descends from the shared secret
   of act one. This file isolates those keys behind an interface: the
   handshake asks for a handshake key or for the final transport keys, and
   names the chaining key it means by the later shared secrets mixed into
   it. The handshake never holds one of these chaining keys itself.

   For any program D that uses the interface:

     KSG(Init0, KSa, D)   the real schedule, from a uniform act one secret
       = ExtReal(CA(D))                                   (hopA_real)
     ExtIdeal(CA(D)) = KSG(Init1, KSa, D)                 (hopA_ideal)
       = MuGame(MuReal, CB(D))                            (hopB)
     MuGame(MuIdeal, CB(D)) = MuGame(MuReal, CC(D))       (hopC)
     MuGame(MuIdeal, CC(D)) = MuGame(MuReal, CD(D))       (hopD)
     MuGame(MuIdeal, CD(D)) = KSG(Init4, KS4, D)          (hopE)

   In KS4 every handshake key is an independent uniform value and the
   transport keys are a fresh uniform pair. ks_bound adds the four gaps up.

   The three multi-key steps go down the chain one level at a time. A level
   can be replaced only when its keys are already uniform, which the level
   above provides. *)

require import AllCore Distr FMap List.
require import Handshake.

(* What the handshake asks of the key schedule. x2 is the shared secret of
   act two and x3 the one of act four.

     tk1         temp_k1
     tk2 x2      temp_k2
     tk3 x2 x3   temp_k3
     fin x2 x3   the transport keys, HKDF(ck, zero)

   fin gives the transport keys on its first call only. The handshake calls
   it at most once; a later call returns a fresh uniform pair in every
   implementation below. *)
module type KS = {
  proc tk1() : word
  proc tk2(x2 : word) : word
  proc tk3(x2 : word, x3 : word) : word
  proc fin(x2 : word, x3 : word) : word * word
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

(* The state every implementation draws on. ck1 and tk1 are the two halves
   of HKDF(ck0, ss) for the act one secret ss. t2 and t3 hold handshake keys
   that have become independent uniform values. *)
module KV = {
  var ck1, tk1 : word
  var fdone : bool
  var t2 : (word, word) fmap
  var t3 : (word * word, word) fmap
}.

(* The schedule as the spec computes it, from the chaining key after act
   one. *)
module KSa : KS = {
  proc tk1() : word = {
    return KV.tk1;
  }

  proc tk2(x2 : word) : word = {
    return (hkdf KV.ck1 (Some x2)).`2;
  }

  proc tk3(x2 : word, x3 : word) : word = {
    return (hkdf (hkdf KV.ck1 (Some x2)).`1 (Some x3)).`2;
  }

  proc fin(x2 : word, x3 : word) : word * word = {
    var r, a1, a2;

    if (!KV.fdone) {
      KV.fdone <- true;
      r <- hkdf (hkdf (hkdf KV.ck1 (Some x2)).`1 (Some x3)).`1 None;
    } else {
      a1 <$ dword;
      a2 <$ dword;
      r <- (a1, a2);
    }
    return r;
  }
}.

(* The act one secret is uniform, and the chaining key comes from it. *)
module Init0 : KSInit = {
  proc init() : unit = {
    var ss;

    ss <$ dword;
    (KV.ck1, KV.tk1) <- hkdf ck0 (Some ss);
    KV.fdone <- false;
  }
}.

(* The chaining key after act one is itself uniform. *)
module Init1 : KSInit = {
  proc init() : unit = {
    KV.tk1 <$ dword;
    KV.ck1 <$ dword;
    KV.fdone <- false;
  }
}.

(* The reduction to the first key derivation assumption. *)
module CA (D : KSDist) : ExtAdv = {
  proc distinguish(v : word * word) : bool = {
    var b;

    (KV.ck1, KV.tk1) <- v;
    KV.fdone <- false;
    b <@ D(KSa).run();
    return b;
  }
}.

(* ---------------------------------------------------------------------- *)
(* Level one: HKDF under the chaining key after act one is asked of the
   multi-key oracle, under the index []. *)
module KSb (O : MuOracle) : KS = {
  proc tk1() : word = {
    return KV.tk1;
  }

  proc tk2(x2 : word) : word = {
    var v;

    v <@ O.f([], Some x2);
    return v.`2;
  }

  proc tk3(x2 : word, x3 : word) : word = {
    var v;

    v <@ O.f([], Some x2);
    return (hkdf v.`1 (Some x3)).`2;
  }

  proc fin(x2 : word, x3 : word) : word * word = {
    var r, a1, a2, v;

    if (!KV.fdone) {
      KV.fdone <- true;
      v <@ O.f([], Some x2);
      r <- hkdf (hkdf v.`1 (Some x3)).`1 None;
    } else {
      a1 <$ dword;
      a2 <$ dword;
      r <- (a1, a2);
    }
    return r;
  }
}.

(* The reduction's first query, at the zero-length input, only makes the
   oracle sample the key. The schedule never puts the zero-length input
   under this key, so the answer is thrown away. *)
module CB (D : KSDist) (O : MuOracle) = {
  proc distinguish() : bool = {
    var b;

    KV.tk1 <$ dword;
    KV.fdone <- false;
    O.f([], None);
    b <@ D(KSb(O)).run();
    return b;
  }
}.

(* Level two: temp_k2 is a stored uniform value, and HKDF under the
   chaining key after act two is asked of the oracle under the index [x2].
   When a new x2 appears, get2 makes the oracle sample that key with a
   throwaway query, again at the zero-length input. *)
module KSc (O : MuOracle) = {
  proc get2(x2 : word) : unit = {
    var t;

    if (x2 \notin KV.t2) {
      O.f([x2], None);
      t <$ dword;
      KV.t2.[x2] <- t;
    }
  }

  proc tk1() : word = {
    return KV.tk1;
  }

  proc tk2(x2 : word) : word = {
    get2(x2);
    return oget KV.t2.[x2];
  }

  proc tk3(x2 : word, x3 : word) : word = {
    var v;

    get2(x2);
    v <@ O.f([x2], Some x3);
    return v.`2;
  }

  proc fin(x2 : word, x3 : word) : word * word = {
    var r, a1, a2, v;

    if (!KV.fdone) {
      KV.fdone <- true;
      get2(x2);
      v <@ O.f([x2], Some x3);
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

    KV.tk1 <$ dword;
    KV.fdone <- false;
    KV.t2 <- empty;
    b <@ D(KSc(O)).run();
    return b;
  }
}.

(* Level three: temp_k3 is a stored uniform value too, and the final split
   is asked of the oracle under the index [x2; x3]. The split is the one use
   of the zero-length input, so here the throwaway query is at a fixed
   32-byte input instead. *)
module KSd (O : MuOracle) = {
  proc get2(x2 : word) : unit = {
    var t;

    if (x2 \notin KV.t2) {
      t <$ dword;
      KV.t2.[x2] <- t;
    }
  }

  proc get3(x2 : word, x3 : word) : unit = {
    var t;

    if ((x2, x3) \notin KV.t3) {
      O.f([x2; x3], Some witness);
      t <$ dword;
      KV.t3.[(x2, x3)] <- t;
    }
  }

  proc tk1() : word = {
    return KV.tk1;
  }

  proc tk2(x2 : word) : word = {
    get2(x2);
    return oget KV.t2.[x2];
  }

  proc tk3(x2 : word, x3 : word) : word = {
    get2(x2);
    get3(x2, x3);
    return oget KV.t3.[(x2, x3)];
  }

  proc fin(x2 : word, x3 : word) : word * word = {
    var r, a1, a2;

    if (!KV.fdone) {
      KV.fdone <- true;
      get2(x2);
      get3(x2, x3);
      r <@ O.f([x2; x3], None);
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

    KV.tk1 <$ dword;
    KV.fdone <- false;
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
  proc get2(x2 : word) : unit = {
    var t;

    if (x2 \notin KV.t2) {
      t <$ dword;
      KV.t2.[x2] <- t;
    }
  }

  proc get3(x2 : word, x3 : word) : unit = {
    var t;

    if ((x2, x3) \notin KV.t3) {
      t <$ dword;
      KV.t3.[(x2, x3)] <- t;
    }
  }

  proc tk1() : word = {
    return KV.tk1;
  }

  proc tk2(x2 : word) : word = {
    get2(x2);
    return oget KV.t2.[x2];
  }

  proc tk3(x2 : word, x3 : word) : word = {
    get2(x2);
    get3(x2, x3);
    return oget KV.t3.[(x2, x3)];
  }

  proc fin(x2 : word, x3 : word) : word * word = {
    var r, a1, a2;

    if (!KV.fdone) {
      KV.fdone <- true;
      get2(x2);
      get3(x2, x3);
    }
    a1 <$ dword;
    a2 <$ dword;
    r <- (a1, a2);
    return r;
  }
}.

module Init4 : KSInit = {
  proc init() : unit = {
    KV.tk1 <$ dword;
    KV.fdone <- false;
    KV.t2 <- empty;
    KV.t3 <- empty;
  }
}.

(* ---------------------------------------------------------------------- *)
section.

declare module D <: KSDist {-KV, -MuReal, -MuIdeal}.

(* The real schedule from a uniform act one secret is the reduction CA
   handed the real HKDF output. *)
lemma hopA_real &m :
  Pr[KSG(Init0, KSa, D).main() @ &m : res] = Pr[ExtReal(CA(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: ={KV.ck1, KV.tk1, KV.fdone}); first 4 by sim.
by auto.
qed.

(* Handed two uniform halves, CA is the schedule from a uniform chaining
   key. *)
lemma hopA_ideal &m :
  Pr[ExtIdeal(CA(D)).main() @ &m : res] = Pr[KSG(Init1, KSa, D).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
swap{2} 1 1.
wp; call (_: ={KV.ck1, KV.tk1, KV.fdone}); first 4 by sim.
by auto.
qed.

(* The schedule from a uniform chaining key is CB against the real oracle:
   the key the oracle samples for the index [] is that chaining key. *)
lemma hopB &m :
  Pr[KSG(Init1, KSa, D).main() @ &m : res] = Pr[MuGame(MuReal, CB(D)).main() @ &m : res].
proof.
byequiv => //; proc; inline *.
wp; call (_: ={KV.tk1, KV.fdone} /\ MuReal.keys{2}.[[]] = Some KV.ck1{1}).
+ by proc.
+ proc; inline *; sp.
  rcondf{2} 1; first by auto => />; smt(domE).
  by auto => /> /#.
+ proc; inline *; sp.
  rcondf{2} 1; first by auto => />; smt(domE).
  by auto => /> /#.
+ proc; if => //; last by auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt(domE).
  by auto => /> /#.
rcondt{2} 6; first by auto => />; smt(mem_empty).
by auto => />; smt(get_setE).
qed.

(* ---------------------------------------------------------------------- *)
(* Level one ideal against level two real. What the random function holds
   at ([], Some x2) on the left is, on the right, the key the oracle sampled
   for [x2] paired with the stored temp_k2. *)
op invC (m : (idx * word option, word * word) fmap) (keys : (idx, word) fmap)
        (t2 : (word, word) fmap) : bool =
  (forall x2, (([], Some x2) \in m) = (x2 \in t2)) /\
  (forall x2, ([x2] \in keys) = (x2 \in t2)) /\
  (forall x2, x2 \in t2 =>
     m.[([], Some x2)] = Some (oget keys.[[x2]], oget t2.[x2])).

lemma get2_C (y : word) :
  equiv[MuIdeal.f ~ KSc(MuReal).get2 :
    i{1} = [] /\ x{1} = Some y /\ x2{2} = y /\
    invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2}
    ==>
    invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2} /\ y \in KV.t2{2} /\
    res{1} = (oget MuReal.keys{2}.[[y]], oget KV.t2{2}.[y])].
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
wp; call (_: ={KV.tk1, KV.fdone} /\ invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2}).
+ by proc.
+ proc.
  exists* x2{2}; elim* => y.
  by wp; call (get2_C y); auto => /> /#.
+ proc.
  exists* x2{2}; elim* => y.
  seq 1 1 : (={x2, x3} /\ x2{2} = y /\ ={KV.tk1, KV.fdone} /\
             invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2} /\ y \in KV.t2{2} /\
             v{1} = (oget MuReal.keys{2}.[[y]], oget KV.t2{2}.[y])).
  - by call (get2_C y); auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
+ proc; if => //; last by auto.
  exists* x2{2}; elim* => y.
  seq 2 2 : (={x2, x3} /\ x2{2} = y /\ ={KV.tk1, KV.fdone} /\
             invC MuIdeal.m{1} MuReal.keys{2} KV.t2{2} /\ y \in KV.t2{2} /\
             v{1} = (oget MuReal.keys{2}.[[y]], oget KV.t2{2}.[y])).
  - by call (get2_C y); auto.
  inline *; sp.
  rcondf{2} 1; first by auto => />; smt().
  by auto.
inline *.
rcondt{1} 6; first by auto => />; smt(mem_empty).
wp; rnd{1}; rnd{1}; wp; rnd; auto => />.
by smt(dword_ll mem_empty get_setE mem_set).
qed.

(* ---------------------------------------------------------------------- *)
(* Level two ideal against level three real. The same relation one level
   down: the random function at ([x2], Some x3) on the left is the key for
   [x2; x3] paired with the stored temp_k3 on the right. *)
op invD (m : (idx * word option, word * word) fmap) (keys : (idx, word) fmap)
        (t3 : (word * word, word) fmap) : bool =
  (forall x2 x3, (([x2], Some x3) \in m) = ((x2, x3) \in t3)) /\
  (forall x2 x3, ([x2; x3] \in keys) = ((x2, x3) \in t3)) /\
  (forall x2 x3, (x2, x3) \in t3 =>
     m.[([x2], Some x3)] = Some (oget keys.[[x2; x3]], oget t3.[(x2, x3)])).

lemma get2_D :
  equiv[KSc(MuIdeal).get2 ~ KSd(MuReal).get2 :
    ={x2, KV.t2} /\ invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2}
    ==>
    ={KV.t2} /\ invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2}].
proof.
proc; if => //.
inline *; sp.
seq 1 0 : (={x2, KV.t2} /\ invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2}).
+ if{1}; auto => /> &1 &2 h1 h2 h3 _ _ a1 _ a2 _.
  by split => [y2 y3 | y2 y3 hin]; rewrite ?mem_set ?get_setE /= ?h1 ?h3.
by auto.
qed.

lemma get3_D (y2 y3 : word) :
  equiv[MuIdeal.f ~ KSd(MuReal).get3 :
    i{1} = [y2] /\ x{1} = Some y3 /\ x2{2} = y2 /\ x3{2} = y3 /\
    invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2}
    ==>
    invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2} /\ (y2, y3) \in KV.t3{2} /\
    res{1} = (oget MuReal.keys{2}.[[y2; y3]], oget KV.t3{2}.[(y2, y3)])].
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
wp; call (_: ={KV.tk1, KV.fdone, KV.t2} /\ invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2}).
+ by proc.
+ by proc; wp; call get2_D.
+ proc.
  exists* x2{2}, x3{2}; elim* => y2 y3.
  by wp; call (get3_D y2 y3); call get2_D; auto => /> /#.
+ proc; if => //; last by auto.
  exists* x2{2}, x3{2}; elim* => y2 y3.
  seq 3 3 : (={x2, x3} /\ x2{2} = y2 /\ x3{2} = y3 /\ ={KV.tk1, KV.fdone, KV.t2} /\
             invD MuIdeal.m{1} MuReal.keys{2} KV.t3{2} /\ (y2, y3) \in KV.t3{2} /\
             v{1} = (oget MuReal.keys{2}.[[y2; y3]], oget KV.t3{2}.[(y2, y3)])).
  - by call (get3_D y2 y3); call get2_D; auto.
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
op invE (nz : bool) (m : (idx * word option, word * word) fmap) : bool =
  nz => forall i, (i, None) \notin m.

lemma get3_E (nz : bool) :
  equiv[KSd(MuIdeal).get3 ~ KS4.get3 :
    ={x2, x3, KV.t3} /\ invE nz MuIdeal.m{1}
    ==>
    ={KV.t3} /\ invE nz MuIdeal.m{1}].
proof.
proc; if => //.
inline *; sp.
seq 1 0 : (={x2, x3, KV.t3} /\ invE nz MuIdeal.m{1}).
+ if{1}; auto => />.
  by smt(dword_ll get_setE mem_set).
by auto.
qed.

lemma get2_E :
  equiv[KSd(MuIdeal).get2 ~ KS4.get2 : ={x2, KV.t2} ==> ={KV.t2}].
proof. by sim. qed.

lemma hopE &m :
  Pr[MuGame(MuIdeal, CD(D)).main() @ &m : res] = Pr[KSG(Init4, KS4, D).main() @ &m : res].
proof.
byequiv => //; proc; inline CD(D, MuIdeal).distinguish.
wp; call (_: ={KV.tk1, KV.fdone, KV.t2, KV.t3} /\ invE (!KV.fdone{1}) MuIdeal.m{1}).
+ by proc.
+ by proc; wp; call get2_E.
+ proc.
  exists* KV.fdone{1}; elim* => fd.
  by wp; call (get3_E (!fd)); call get2_E; auto.
+ proc; if{1}; last first.
  - by rcondf{2} 1; auto.
  rcondt{2} 1; first by auto.
  seq 3 3 : (={x2, x3, KV.tk1, KV.fdone, KV.t2, KV.t3} /\ KV.fdone{1} /\
             invE true MuIdeal.m{1}).
  - by call (get3_E true); call get2_E; auto => /> /#.
  inline *; sp.
  rcondt{1} 1; first by auto => />; smt().
  by auto => />; smt(get_set_sameE).
inline *.
by auto => />; smt(mem_empty).
qed.

(* The whole schedule: from a uniform act one secret to independent uniform
   keys, for the price of one use of the first assumption and three of the
   second. *)
lemma ks_bound &m :
  `|Pr[KSG(Init0, KSa, D).main() @ &m : res] - Pr[KSG(Init4, KS4, D).main() @ &m : res]|
  <=
  `|Pr[ExtReal(CA(D)).main() @ &m : res] - Pr[ExtIdeal(CA(D)).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(D)).main() @ &m : res] - Pr[MuGame(MuIdeal, CB(D)).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(D)).main() @ &m : res] - Pr[MuGame(MuIdeal, CC(D)).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CD(D)).main() @ &m : res] - Pr[MuGame(MuIdeal, CD(D)).main() @ &m : res]|.
proof.
rewrite (hopA_real &m) (hopA_ideal &m) (hopB &m) (hopC &m) (hopD &m) -(hopE &m).
smt().
qed.

end section.

print ks_bound.
