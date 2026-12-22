#!/bin/sh
# Replay the Goose translation of pqnoise and check the proofs about it.
#
# Usage: docs/formal/goose/check.sh <Perennial checkout>
#
# The checkout must be at the pinned revision with no tracked file changed.
# The script rebuilds goose and proofgen there, regenerates Code/ and
# GeneratedProof/ and compares them byte for byte with the committed files,
# compiles the model files it needs from docs/formal/lean under Perennial's
# Lean, compiles the generated code and the proofs, and runs the axiom audit.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../../.." && pwd)
here="$root/docs/formal/goose"
model="$root/docs/formal/lean"
perennial=$(CDPATH='' cd -- "${1:?supply the pinned Perennial checkout}" && pwd)
rev=4b18a8f4bb14e57a2eec31007f881afa45711f2e

cd "$perennial"
if [ "$(git rev-parse HEAD)" != "$rev" ] || ! git diff --quiet HEAD -- .; then
    echo "Expected Perennial at $rev with unchanged tracked files." >&2
    exit 1
fi
cmp lean-toolchain "$here/lean-toolchain"

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
go build -o "$out/" ./goose/cmd/goose ./goose/cmd/proofgen
lake build Perennial.Proof.crypto.sha256.Base Perennial.Proof.crypto.rand.Base \
    Perennial.Proof.strings.Base Perennial.Proof.fmt.Base Perennial.Proof.io.Base \
    Perennial.Proof.encoding.binary.Base Perennial.Proof.encoding.binary.Results \
    Perennial.Proof.math.Base Perennial.Proof.hash.Base Perennial.Proof.errors.Base \
    Perennial.Proof.fmt.Link \
    Perennial.GeneratedProof.crypto.rand Perennial.GeneratedProof.crypto.sha256 \
    Perennial.GeneratedProof.fmt Perennial.GeneratedProof.strings \
    Perennial.GeneratedProof.hash Perennial.GeneratedProof.errors
deps=$(lake env printenv LEAN_PATH)
export LEAN_PATH="$out:$deps"

# The five packages Perennial has no model of are translated as
# declarations only (translate lists no function), so their bodies stay
# outside the proofs. Their configs are in Code/. The kem config is
# pq-sphinx's own, so its types and error variables are translated and
# proofgen gives them real instances.
external="crypto/cipher encoding/hex golang.org/x/crypto/chacha20poly1305 golang.org/x/crypto/hkdf github.com/roasbeef/pq-sphinx/kem"
roots=""
for pkg in $external; do
    "$out/goose" -out "$out/Code" -configdir "$here/Code" -dir "$root" \
        -lean-root "$pkg=" "$pkg"
    roots="$roots -lean-root $pkg="
done
# The word splitting of $roots is intended.
# shellcheck disable=SC2086
"$out/goose" -out "$out/Code" -configdir "$here/Code" -dir "$root" \
    $roots -lean-root github.com/roasbeef/pq-bolt-noise= .
"$out/proofgen" -out "$out/GeneratedProof" -configdir "$here/Code" -dir "$root" \
    -lean-root github.com/roasbeef/pq-sphinx/kem= github.com/roasbeef/pq-sphinx/kem
# shellcheck disable=SC2086
"$out/proofgen" -out "$out/GeneratedProof" -configdir "$here/Code" -dir "$root" \
    $roots -lean-root github.com/roasbeef/pq-bolt-noise= .
for file in crypto/cipher encoding/hex golang_org/x/crypto/chacha20poly1305 golang_org/x/crypto/hkdf \
        github_com/roasbeef/pq_sphinx/kem github_com/roasbeef/pq_bolt_noise; do
    cmp "$here/Code/$file.lean" "$out/Code/$file.lean"
done
for file in github_com/roasbeef/pq_sphinx/kem github_com/roasbeef/pq_bolt_noise; do
    cmp "$here/GeneratedProof/$file.lean" "$out/GeneratedProof/$file.lean"
done

# The model files, compiled here under Perennial's Lean. The model's own
# workspace keeps its toolchain.
for name in PqNoise/Prims PqNoise/Cipher PqNoiseHarness/Sha256 PqNoiseHarness/ChaChaPoly; do
    mkdir -p "$out/$(dirname "$name")"
    lean -DwarningAsError=true --root="$model" -o "$out/$name.olean" "$model/$name.lean"
done

compile() {
    mkdir -p "$out/$(dirname "$1")"
    lean -DwarningAsError=true --root="$here" -o "$out/$1.olean" "$here/$1.lean"
}
for file in crypto/cipher encoding/hex golang_org/x/crypto/chacha20poly1305 golang_org/x/crypto/hkdf \
        github_com/roasbeef/pq_sphinx/kem; do
    compile "Code/$file"
    compile "GeneratedProof/$file"
done
compile Code/github_com/roasbeef/pq_bolt_noise
compile GeneratedProof/github_com/roasbeef/pq_bolt_noise
for name in PkgInit Ready CheckAct Step Nonce NonceModel Advance Audit; do
    compile "$name"
done
echo "Verified the translation, the model files, the proofs and the axiom audit."
