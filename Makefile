# Gates for this repository. AGENTS.md says when to run which.

.PHONY: check fmt-check vet test race fuzz sizes vectors doc-check proverif easycrypt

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

# Check the EasyCrypt proof that the initiator's transport keys are secret
# while the responder's static key is, and its negative control, and compare
# the printed statements with the expected files. Needs EasyCrypt; not part
# of check. Takes under a minute.
easycrypt:
	@bash docs/formal/easycrypt/run.sh
