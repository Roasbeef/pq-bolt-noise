# Post Quantum Noise: what was read, and what was checked

Yawning Angel, Benjamin Dowling, Andreas Hülsing, Peter Schwabe and Florian
Weber, "Post Quantum Noise", eprint 2022/539.

- eprint page: https://eprint.iacr.org/2022/539
- PDF on eprint: https://eprint.iacr.org/2022/539.pdf
- Copy actually read: https://cryptojedi.org/papers/pqnoise-20220519.pdf,
  dated May 19, 2022 on its title page, linked from one author's paper list
  at https://cryptojedi.org/papers/.

Read on 2026-12-07. This file is a pointer and a set of notes. It does not
reproduce the paper.

## How it was read

The eprint PDF URL answered an automated client with a Cloudflare challenge
page (HTML, "Just a moment..."), not the PDF. The challenge was not
bypassed. The author's copy above downloaded as a PDF and was converted to
text with `pdftotext`, in raw and in layout mode; the layout mode is what
made the pseudocode of Appendix G readable. Whether that copy is identical
to the current eprint revision was not checked.

The parts read closely are the abstract, the introduction, Section 2 (2.1
PQNoise, 2.2 SEEC, 2.3 Translating Patterns, 2.4 Fundamental Patterns,
Figure 1, Figure 2, Algorithm 1), the theorem statements of Section 4.2,
Table 2, Section 5 as far as the implementation and Table 3, Appendix G up
to and including Algorithm 16 (pqXK) and Algorithm 17 (pqXX), and the
sentence in Appendix A that introduces an IND-1CCA challenger. The proofs
in Appendix A, Appendices B to F and the rest of Appendix G were not read.

## Notes, each against where it was checked

| Question | What the paper says | Where |
|---|---|---|
| The pqXK pattern | `<- s`, `...`, `-> skem, e`, `<- ekem`, `-> s`, `<- skem`. This is what the design draft recalled. | Figure 2 |
| Where pqXK comes from | The translation recipe: an `es` sent by the initiator becomes an `skem` from the initiator; an `se` sent by the initiator becomes an `skem` from the responder, followed by a key confirmation message from the initiator. | Section 2.3 |
| Are `skem` ciphertexts encrypted? | Yes, whenever a key already exists and the KEM is not the ephemeral one: the ciphertext is put through the AEAD under the current key with `h` as associated data, and `h` absorbs the AEAD output. Otherwise it is sent in the clear and `h` absorbs it. | Section 2.1, Algorithm 1 |
| Are `ekem` ciphertexts encrypted? | No. Algorithm 1's condition excludes the ephemeral KEM. | Algorithm 1 |
| Is `e` encrypted? | The prose says Noise, and PQNoise with it, encrypts every message part once a key exists "except the ephemeral key shares". The generated pseudocode for pqXK contradicts this: in the first message the ephemeral public key is appended to the payload after the `skem` key is derived and encrypted with it. | Section 2.1; Algorithm 16, lines 20 to 30 |
| How a KEM secret is mixed | Into the key chain alone, as in Noise: `tmp = HMAC(ck, k)`, then the next chaining key and the next encryption key are `HMAC(tmp, 0)` and `HMAC(tmp, 1)`. The ciphertext reaches the key schedule only through `h`, which is the associated data of every AEAD call. | Section 2.1; Algorithm 1 |
| What enters `h` | The pattern label, then application associated data, then pre-known public keys, then every public key and every ciphertext as sent, AEAD ciphertexts included. | Section 2.1 |
| Pre-known key and prologue in the pseudocode | Algorithm 16's initialization hashes only the label. It mixes neither the pre-known responder key nor associated data into `h`, though Section 2.1 says both are added. | Algorithm 16, lines 8 to 10 and 32 to 34 |
| Internal inconsistency | In Algorithm 16 the responder sends the `ekem` ciphertext in the clear (lines 54 to 57), but the initiator's receive function for that message decrypts it under `k0` (lines 69 to 73), and decrypts the payload under `k0` again where `k1` is expected (line 79). Algorithm 1 and the sending side agree with each other, so the receive side looks like a generator error. | Algorithm 16 |
| Message three and four layout in the pseudocode | Message three encrypts the initiator's static key and the payload in one AEAD call under `k1`. Message four encrypts the `skem` ciphertext under `k1`, then derives the two session keys directly from the final secret, and encrypts its payload under the responder's session key. There is no separate tag under an intermediate key. | Algorithm 16, lines 84 to 93 and 102 to 122 |
| KEM requirements | The theorems use IND-CCA for the initiator's and the responder's static KEMs (with up to `n_S` queries) and IND-CCA with a single query, IND-1CCA, for the ephemeral KEM. Not IND-CPA. | Theorems 2 to 11 (Section 4.2); Appendix A, the game that replaces the ephemeral key |
| Different KEMs per role | The paper distinguishes the ephemeral, initiator and responder KEMs and allows them to differ, and says its proof also covers hybrid PQNoise protocols, which it does not specify. | Section 1, Section 2.1 |
| Bad randomness | SEEC, static-ephemeral entropy combination: every probabilistic step except static key generation draws its coins from `GenRand(seec_sk)`, which mixes a long-term secret into fresh randomness. The concrete method is left to the implementer, citing NAXOS, twisted PRFs and RFC 8937. | Section 2.2; Algorithm 4 |
| What SEEC buys for pqXK | Table 2 gives pqXK's stages with and without SEEC. With SEEC, confidentiality with only `s_I` and `e_R` uncorrupted holds from stage 2; without it, from stage 4. Without SEEC the rows for `s_I, s_R` are dropped as trivially insecure. | Table 2 |
| When each side is authenticated in pqXK | Responder authenticity (rows `e_I, s_R` and `s_I, s_R`) from stage 2. Initiator authenticity (rows `s_I, e_R` and `s_I, s_R`) from stage 5, the first message after the four handshake messages. | Table 2 |
| Kind of analysis | Computational, in a modified fACCE model, with the hash chain abstracted as a "hash object". No symbolic (Tamarin or ProVerif) analysis appears in the parts read, and a text search of the whole extracted text finds neither tool's name. | Abstract, Sections 3 and 4 |
| Implementation | Go, as an extension of the nyquist Noise library, with Kyber-768 from circl. | Section 5 |
| Hybrid forward secrecy extension | Not discussed in the parts read. That extension is part of the Noise specification's extensions, not of this paper. | Text search |

## What this changes in the design draft

- The pattern was recalled correctly.
- "IND-CPA would do" for the ephemeral key was wrong: the paper's proofs
  use IND-1CCA for the ephemeral KEM.
- "Post Quantum Noise comes with symbolic and computational analysis" was
  wrong: the analysis read is computational only.
- The draft's reason for encrypting `skem` ciphertexts (a ciphertext can
  reveal the public key it was made for) is not stated in the parts read.
  The rule itself is.
