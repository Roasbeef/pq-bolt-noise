# Gates for this repository. AGENTS.md says when to run which.

.PHONY: check fmt-check vet test race fuzz sizes vectors doc-check proverif \
	proverif-shared-key lean lean-vectors easycrypt goose vcvio

# The full gate. Run before calling any change done.
check: fmt-check vet race doc-check

fmt-check:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "gofmt needed" && exit 1)

vet:
	go vet ./...

test:
	go test ./...

# The race run and the coverage run are separate commands, as in pq-sphinx,
# where the two flags together pushed the lattice code past the timeout.
race:
	go test -race -count=1 ./...
	go test -count=1 -cover ./...

# A short fuzz run of the act one reader and of the act four reader.
fuzz:
	go test -run xxx -fuzz FuzzRecvActOne -fuzztime 30s .
	go test -run xxx -fuzz FuzzRecvActFour -fuzztime 30s .

# Print the act size table quoted in the spec and the README.
sizes:
	@go run ./cmd/actsize

# Rewrite testdata/vectors.json. Only after an intended wire format change.
vectors:
	go test -run TestVectors -update .

# Check that relative links in the docs resolve, and that wiki pages have
# frontmatter, an inbound link and a line in docs/index.md.
doc-check:
	@bash scripts/doc_check.sh

# Run every variant of the ProVerif model and compare the results with the
# expected files. Needs ProVerif 2.05; not part of check.
proverif:
	@bash docs/formal/proverif/run.sh

# Build the Lean model of the handshake, prove its theorems, and check it
# against testdata/vectors.json. Fails first if the generated data file is
# stale. Needs Go and elan; not part of check. docs/formal/lean/README.md
# says what is proven.
lean:
	@go run ./docs/formal/lean/gen 2>/dev/null | diff -q - docs/formal/lean/PqNoiseVectors/Data.lean >/dev/null \
		|| (echo "docs/formal/lean/PqNoiseVectors/Data.lean is stale: run make lean-vectors" && exit 1)
	cd docs/formal/lean && lake build

# Check the Goose translation of the Go package and the Perennial proofs
# about it against a Perennial checkout at the pinned revision, given as
# PERENNIAL=<path>. Needs Go and elan; not part of check. Takes about half a
# minute once Perennial is built. docs/formal/goose/README.md says what is
# proven and what is trusted.
goose:
	@test -n "$(PERENNIAL)" || (echo "usage: make goose PERENNIAL=<perennial checkout>" && exit 1)
	@bash docs/formal/goose/check.sh $(PERENNIAL)

# Rewrite the Lean data file from testdata/vectors.json.
lean-vectors:
	go run ./docs/formal/lean/gen > docs/formal/lean/PqNoiseVectors/Data.lean

# Check the EasyCrypt proof that the initiator's transport keys are secret
# while the responder's static key is, and its negative control, and compare
# the printed statements with the expected files. Needs EasyCrypt; not part
# of check. Takes under a minute.
easycrypt:
	@bash docs/formal/easycrypt/run.sh

# Run the joint model in which one static KEM key serves both this handshake
# and pq-sphinx's onion. Needs ProVerif 2.05; not part of check.
proverif-shared-key:
	@bash docs/formal/proverif/shared-key/run.sh

# Build the VCVio workspace: the handshake as a VCVio game, three of the
# EasyCrypt proof's game steps proved again, and its axiom check. Needs elan
# and VCVio's dependencies in docs/formal/vcvio/.lake; not part of check.
# docs/formal/vcvio/README.md says what is proven and how to get them.
vcvio:
	cd docs/formal/vcvio && lake build
