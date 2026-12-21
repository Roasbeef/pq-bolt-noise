(* The X1Kmlkem handshake of docs/spec/pq-transport.md as a game, and the games
   its security is reduced to.

   This file holds definitions only. Schedule.ec proves the key schedule
   steps, Secrecy.ec proves the target lemmas, LeakAttack.ec is the
   negative control and Accept.ec checks that the honest run accepts.
   Keeping the definitions apart means all of them are about the same
   handshake and the same games. *)

require import AllCore Distr FMap List.
require (*--*) BitWord KeyEncapsulationMechanisms.

(* Chaining keys, handshake keys, transport keys and KEM shared secrets are
   all 32 bytes in the spec. They are one type here, and every random value
   in every game is uniform on it. *)
clone BitWord as W with
  op n <- 256
proof gt0_n by done.

type word = W.word.

op dword : word distr = W.DWord.dunifin.

lemma dword_ll : is_lossless dword by exact/W.DWord.dunifin_ll.

(* The suite's KEM is the Noise ML-KEM draft's hybrid: ML-KEM followed by a
   Diffie-Hellman group. The model keeps the two halves apart, because the
   proof rests on the ML-KEM half alone and has to see where the other half
   enters.

   The ML-KEM half is a key generation distribution, an encapsulation
   distribution for each public key, and a deterministic decapsulation that
   may fail. The distributions may be sub-distributions; no lemma except the
   controls assumes they are lossless, and the second target lemma assumes
   it only for encapsulation to a key that parses. Nothing is assumed about
   what decapsulation does with a ciphertext nobody encapsulated, so both
   explicit and implicit rejection are covered. mpk_ok is whether a received
   byte string parses as an ML-KEM public key. *)
type mpk, msk, mct.

op kg : (mpk * msk) distr.
op enc : mpk -> (word * mct) distr.
op dec : msk -> mct -> word option.
op mpk_ok : mpk -> bool.

(* The Diffie-Hellman half: a key generation distribution, the shared value
   of a secret key and a public key, and whether a received byte string
   parses as a public key. The adversary of the target lemmas holds the
   responder's static secret key of this half. The first target lemma
   assumes nothing about it, and the second assumes only that its key
   generation always returns. dh is total: the Go code fails only on a
   public key that does not parse. The responder checks dpk_ok on every key
   it receives, and the initiator's act one uses the responder's honestly
   generated key. *)
type dpk, dsk, dh_t.

op dkg : (dpk * dsk) distr.
op dh : dsk -> dpk -> dh_t.
op dpk_ok : dpk -> bool.

(* The hybrid. A public key is the ML-KEM public key followed by the
   Diffie-Hellman one, and a ciphertext is the ML-KEM ciphertext followed by
   a fresh Diffie-Hellman public key. The shared secret is the ML-KEM secret
   followed by the Diffie-Hellman value, concatenated with no combiner. *)
type pkey = mpk * dpk.
type skey = msk * dsk.
type ctxt = mct * dpk.
type ss = word * dh_t.

(* Whether a received public key parses: both halves must. The responder
   aborts on a key that does not. *)
op pk_ok (pk : pkey) : bool = mpk_ok pk.`1 /\ dpk_ok pk.`2.

(* Hybrid decapsulation. A ciphertext whose Diffie-Hellman half does not
   parse is a decapsulation failure, as is a failure of the ML-KEM half. *)
op hdec (sk : skey) (c : ctxt) : ss option =
  if dpk_ok c.`2 /\ dec sk.`1 c.`1 <> None
  then Some (oget (dec sk.`1 c.`1), dh sk.`2 c.`2)
  else None.

(* HKDF(salt, ikm) of the spec: 64 bytes cut into two halves. The second
   argument is None for the zero-length input of the final split and Some of
   a hybrid shared secret otherwise. ck0 is the chaining key after
   initialization, SHA256(protocolName), a constant of the suite. *)
op hkdf : word -> ss option -> word * word.
op ck0 : word.

(* The handshake hash. h0 is its value after initialization, as a function
   of the responder's static key; the protocol name and the prologue are
   constants folded into it. Each mix function is h = SHA256(h || data) for
   one kind of data. They are abstract and no lemma assumes anything about
   them: the statement proven does not rest on the hash. *)
type hstate.
type tag_t, cpk_t, cct_t.

op h0 : pkey -> hstate.
op mixct : hstate -> ctxt -> hstate.
op mixpk : hstate -> pkey -> hstate.
op mixtag : hstate -> tag_t -> hstate.
op mixcpk : hstate -> cpk_t -> hstate.
op mixcct : hstate -> cct_t -> hstate.

(* encryptWithAD and decryptWithAD of the spec, once per plaintext kind:
   the empty plaintext (the output is a bare tag), a public key (act three)
   and a KEM ciphertext (act four). The arguments are key, nonce, associated
   data and the plaintext or ciphertext. They are abstract, and no lemma
   except the negative control assumes anything about them. *)
op seal0 : word -> int -> hstate -> tag_t.
op open0 : word -> int -> hstate -> tag_t -> bool.
op sealpk : word -> int -> hstate -> pkey -> cpk_t.
op openpk : word -> int -> hstate -> cpk_t -> pkey option.
op sealct : word -> int -> hstate -> ctxt -> cct_t.
op openct : word -> int -> hstate -> cct_t -> ctxt option.

(* The four acts without their version byte. The version is a constant that
   each reader compares and that is never hashed, so it is left out. *)
type act1 = pkey * ctxt * tag_t.
type act2 = ctxt * tag_t.
type act3 = cpk_t * tag_t.
type act4 = cct_t * tag_t.

(* ---------------------------------------------------------------------- *)
(* The standard library's KEM theory and its IND-CCA game, for the ML-KEM
   half alone, with the random key uniform on 32-byte words for every
   public key. *)
clone KeyEncapsulationMechanisms as KEM with
  type pk_t <- mpk,
  type sk_t <- msk,
  type key_t <- word,
  type ctxt_t <- mct.

clone KEM.IND as IND with
  op dkeym <- (fun _ => dword).

module K : KEM.Scheme = {
  proc keygen() : mpk * msk = {
    var r;

    r <$ kg;
    return r;
  }

  proc encaps(pk : mpk) : word * mct = {
    var r;

    r <$ enc pk;
    return r;
  }

  proc decaps(sk : msk, c : mct) : word option = {
    return dec sk c;
  }
}.

(* Hybrid key generation and encapsulation, as hybrid/hybrid.go does them.
   Encapsulation runs ML-KEM to the first half of the key and makes a fresh
   Diffie-Hellman key pair, whose public key is the second half of the
   ciphertext. *)
module HK = {
  proc keygen() : pkey * skey = {
    var m, d;

    m <$ kg;
    d <$ dkg;
    return ((m.`1, d.`1), (m.`2, d.`2));
  }

  proc encaps(pk : pkey) : ss * ctxt = {
    var e, d;

    e <$ enc pk.`1;
    d <$ dkg;
    return ((e.`1, dh d.`2 pk.`2), (e.`2, d.`1));
  }
}.

(* ---------------------------------------------------------------------- *)
(* The first key derivation assumption: HKDF at the constant salt ck0 is a
   PRF keyed by the first 32 bytes of its input keying material, the ML-KEM
   secret, with the rest of the input keying material, the Diffie-Hellman
   value, as its input. The adversary chooses that input, and may ask more
   than once: the responder may mix the initiator's ML-KEM secret with a
   Diffie-Hellman value other than the initiator's. The real oracle samples
   one key and answers with HKDF. The ideal one answers with a random
   function of the input; its 64 bytes are sampled as two uniform halves. *)
module type IkmOracle = {
  proc f(x : dh_t) : word * word
}.

module type IkmOracleI = {
  proc init() : unit
  proc f(x : dh_t) : word * word
}.

module type IkmAdv (O : IkmOracle) = {
  proc distinguish() : bool
}.

module IkmReal : IkmOracleI = {
  var k : word

  proc init() : unit = {
    k <$ dword;
  }

  proc f(x : dh_t) : word * word = {
    return hkdf ck0 (Some (k, x));
  }
}.

module IkmIdeal : IkmOracleI = {
  var m : (dh_t, word * word) fmap

  proc init() : unit = {
    m <- empty;
  }

  proc f(x : dh_t) : word * word = {
    var a1, a2;

    if (x \notin m) {
      a1 <$ dword;
      a2 <$ dword;
      m.[x] <- (a1, a2);
    }
    return oget m.[x];
  }
}.

module IkmGame (O : IkmOracleI) (D : IkmAdv) = {
  proc main() : bool = {
    var b;

    O.init();
    b <@ D(O).distinguish();
    return b;
  }
}.

(* The second: HKDF keyed by its salt is a PRF, in the multi-key setting.
   Keys are named by an index and sampled on first use. The real oracle
   answers with HKDF under the named key. The ideal one answers with a
   random function of the index and the input; its 64 bytes are sampled as
   two uniform halves. An index is a Diffie-Hellman value and a list of
   shared secrets, because the proof names a chaining key by the
   Diffie-Hellman value mixed in at act one, together with the initiator's
   ML-KEM secret, and the shared secrets mixed in after act one. *)
type idx = dh_t * ss list.

module type MuOracle = {
  proc f(i : idx, x : ss option) : word * word
}.

module type MuOracleI = {
  proc init() : unit
  proc f(i : idx, x : ss option) : word * word
}.

module type MuAdv (O : MuOracle) = {
  proc distinguish() : bool
}.

module MuReal : MuOracleI = {
  var keys : (idx, word) fmap

  proc init() : unit = {
    keys <- empty;
  }

  proc f(i : idx, x : ss option) : word * word = {
    var k;

    if (i \notin keys) {
      k <$ dword;
      keys.[i] <- k;
    }
    return hkdf (oget keys.[i]) x;
  }
}.

module MuIdeal : MuOracleI = {
  var m : (idx * ss option, word * word) fmap

  proc init() : unit = {
    m <- empty;
  }

  proc f(i : idx, x : ss option) : word * word = {
    var a1, a2;

    if ((i, x) \notin m) {
      a1 <$ dword;
      a2 <$ dword;
      m.[(i, x)] <- (a1, a2);
    }
    return oget m.[(i, x)];
  }
}.

module MuGame (O : MuOracleI) (D : MuAdv) = {
  proc main() : bool = {
    var b;

    O.init();
    b <@ D(O).distinguish();
    return b;
  }
}.

(* ---------------------------------------------------------------------- *)
(* Which key the game stores when the initiator accepts: the real pair of
   transport keys, or a fresh uniform pair. *)
module type Mode = {
  proc pick(k : word * word) : word * word
}.

module RealKey : Mode = {
  proc pick(k : word * word) : word * word = {
    return k;
  }
}.

module RandKey : Mode = {
  proc pick(k : word * word) : word * word = {
    var a1, a2;

    a1 <$ dword;
    a2 <$ dword;
    return (a1, a2);
  }
}.

(* ---------------------------------------------------------------------- *)
(* The game. One initiator session and one responder session. The
   adversary is the network: it is handed the initiator's act one and then
   drives both sessions through these oracles in any order, with any
   messages. *)
module type HSOracles = {
  proc r1(m : act1) : act2 option
  proc r3(m : act3) : act4 option
  proc i2(m : act2) : act3 option
  proc i4(m : act4) : bool
  proc test() : (word * word) option
}.

(* Besides the two static public keys and act one, the adversary is given
   the initiator's static private key, the initiator's ephemeral private key
   and the Diffie-Hellman half of the responder's static private key. The
   only secret it does not get is the ML-KEM half of the responder's static
   key. *)
module type Adv (O : HSOracles) = {
  proc run(pkR : pkey, pkI : pkey, skI : skey, m1 : act1, esk : skey,
           dskR : dsk) : bool
}.

(* The two sessions, step for step as the spec's acts. A session state of 3
   is an abort: the session answers nothing further.

   Initiator: 0 waits for act two, 1 waits for act four, 2 has accepted.
   Responder: 0 waits for act one, 1 waits for act three, 2 has sent act
   four.

   The responder's own split into transport keys is left out. The game never
   reveals or uses those keys, so the step would be dead code. *)
module HS (M : Mode) : HSOracles = {
  var skR, skI, esk : skey
  var pkI : pkey
  var ct1 : ctxt
  var hR : hstate

  var ick : word
  var ih : hstate
  var itk : word
  var ist : int
  var key : (word * word) option

  var rck : word
  var rh : hstate
  var rtk : word
  var rst : int

  (* The responder reads act one and sends act two. *)
  proc r1(m : act1) : act2 option = {
    var r : act2 option;
    var h : hstate;
    var oss : ss option;
    var ck, tk : word;
    var es : ss * ctxt;
    var c2 : tag_t;

    r <- None;
    if (rst = 0) {
      rst <- 3;
      h <- mixpk hR m.`1;
      oss <- hdec skR m.`2;
      if (oss <> None) {
        (ck, tk) <- hkdf ck0 (Some (oget oss));
        h <- mixct h m.`2;
        if (open0 tk 0 h m.`3) {
          h <- mixtag h m.`3;
          if (pk_ok m.`1) {
            es <@ HK.encaps(m.`1);
            h <- mixct h es.`2;
            (ck, tk) <- hkdf ck (Some es.`1);
            c2 <- seal0 tk 0 h;
            h <- mixtag h c2;
            rck <- ck;
            rtk <- tk;
            rh <- h;
            rst <- 1;
            r <- Some (es.`2, c2);
          }
        }
      }
    }
    return r;
  }

  (* The responder reads act three and sends act four. *)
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
            tk <- (hkdf rck (Some es.`1)).`2;
            t4 <- seal0 tk 0 h;
            rst <- 2;
            r <- Some (c4, t4);
          }
        }
      }
    }
    return r;
  }

  (* The initiator reads act two and sends act three. *)
  proc i2(m : act2) : act3 option = {
    var r : act3 option;
    var h : hstate;
    var oss : ss option;
    var ck, tk : word;
    var c3 : cpk_t;
    var t3 : tag_t;

    r <- None;
    if (ist = 0) {
      ist <- 3;
      h <- mixct ih m.`1;
      oss <- hdec esk m.`1;
      if (oss <> None) {
        (ck, tk) <- hkdf ick (Some (oget oss));
        if (open0 tk 0 h m.`2) {
          h <- mixtag h m.`2;
          c3 <- sealpk tk 1 h pkI;
          h <- mixcpk h c3;
          t3 <- seal0 tk 2 h;
          h <- mixtag h t3;
          ick <- ck;
          itk <- tk;
          ih <- h;
          ist <- 1;
          r <- Some (c3, t3);
        }
      }
    }
    return r;
  }

  (* The initiator reads act four, and on success derives the transport
     keys. The Mode decides here which pair test will return. *)
  proc i4(m : act4) : bool = {
    var r : bool;
    var h : hstate;
    var oct : ctxt option;
    var oss : ss option;
    var ck, tk : word;
    var ks : word * word;

    r <- false;
    if (ist = 1) {
      ist <- 3;
      oct <- openct itk 3 ih m.`1;
      if (oct <> None) {
        h <- mixcct ih m.`1;
        oss <- hdec skI (oget oct);
        if (oss <> None) {
          (ck, tk) <- hkdf ick (Some (oget oss));
          if (open0 tk 0 h m.`2) {
            ks <- hkdf ck None;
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

  (* The initiator's transport keys, if it has accepted. *)
  proc test() : (word * word) option = {
    return key;
  }
}.

(* The game samples the responder's static key pair, runs the initiator's
   act one, and then runs the adversary. The initiator opens the connection,
   so its act one exists before the adversary acts. *)
module KX (M : Mode) (A : Adv) = {
  proc main() : bool = {
    var kR, kI, kE : pkey * skey;
    var e1 : ss * ctxt;
    var h : hstate;
    var tk : word;
    var c1 : tag_t;
    var b' : bool;

    kR <@ HK.keygen();
    e1 <@ HK.encaps(kR.`1);
    kI <@ HK.keygen();
    kE <@ HK.keygen();
    HS.skR <- kR.`2;
    HS.pkI <- kI.`1;
    HS.skI <- kI.`2;
    HS.esk <- kE.`2;
    HS.ct1 <- e1.`2;
    HS.hR <- h0 kR.`1;
    h <- mixpk HS.hR kE.`1;
    (HS.ick, tk) <- hkdf ck0 (Some e1.`1);
    h <- mixct h e1.`2;
    c1 <- seal0 tk 0 h;
    HS.ih <- mixtag h c1;
    HS.ist <- 0;
    HS.key <- None;
    HS.rst <- 0;
    HS.rck <- witness;
    HS.rtk <- witness;
    HS.itk <- witness;
    HS.rh <- witness;
    b' <@ A(HS(M)).run(kR.`1, kI.`1, kI.`2, (kE.`1, e1.`2, c1), kE.`2, kR.`2.`2);
    return b';
  }
}.
