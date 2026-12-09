#!/usr/bin/env bash
#
# Checks every EasyCrypt file of the handshake proof and compares the
# statements it prints with the files in expected/. With --update it
# rewrites those files instead; read the diff before committing it, since
# the expected files are the claims.
#
# A file passes only if EasyCrypt accepts it, it contains no admit, it
# declares no axiom outside a section (every hypothesis must be a "declare
# axiom", which becomes a premise of the lemmas that use it), and its
# printed statements match expected/.
#
# EasyCrypt is taken from $EASYCRYPT, then from the opam switch pq-formal,
# then from the path.

set -u

update=0
if [ "${1:-}" = "--update" ]; then
	update=1
fi

cd "$(dirname "$0")"

# Dependencies first: every file requires Handshake.ec, and Secrecy.ec
# requires Schedule.ec.
files=(Handshake Schedule Secrecy LeakAttack Accept)

if [ -n "${EASYCRYPT:-}" ]; then
	ec=($EASYCRYPT)
elif opam switch list --short 2>/dev/null | grep -qx pq-formal; then
	ec=(opam exec --switch pq-formal -- easycrypt)
elif command -v easycrypt >/dev/null; then
	ec=(easycrypt)
else
	echo "easycrypt not found; see docs/formal/easycrypt/README.md" >&2
	exit 2
fi

# The whole development checks in well under a minute. A file that has not
# finished in ten minutes has a prover stuck, and is reported as a failure.
limit=600

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

status=0
for f in "${files[@]}"; do
	if grep -nw admit "$f.ec"; then
		echo "FAIL $f: contains admit"
		status=1
		continue
	fi
	if grep -nE '^[[:space:]]*axiom[[:space:]]' "$f.ec"; then
		echo "FAIL $f: declares a global axiom"
		status=1
		continue
	fi

	# -no-eco makes EasyCrypt recheck every proof instead of trusting the
	# cache it writes next to each file.
	perl -e 'alarm shift; exec @ARGV' "$limit" \
		"${ec[@]}" compile -no-eco -I . "$f.ec" \
		>"$out/$f.txt" 2>"$out/$f.log"
	code=$?
	if [ "$code" != 0 ]; then
		echo "FAIL $f: easycrypt exited $code"
		tr '\r' '\n' <"$out/$f.log" | grep -m 3 -E 'critical|error'
		status=1
		continue
	fi

	if [ "$update" = 1 ]; then
		cp "$out/$f.txt" "expected/$f.txt"
		echo "wrote expected/$f.txt"
		continue
	fi
	if diff -u "expected/$f.txt" "$out/$f.txt"; then
		echo "ok   $f"
	else
		echo "FAIL $f: printed statements differ from expected/$f.txt"
		status=1
	fi
done

exit $status
