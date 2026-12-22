#!/usr/bin/env bash
#
# Runs every variant of the ProVerif model and compares the results with the
# files in expected/. With --update it rewrites those files instead; read the
# diff before keeping it, since the expected files are the claims.
#
# ProVerif is taken from $PROVERIF, then from the opam switch pq-formal, then
# from the path.

set -u

update=0
if [ "${1:-}" = "--update" ]; then
	update=1
fi

cd "$(dirname "$0")"

# Each variant is a name, a KEM library, a protocol library and a model.
variants=(
	"spec-implicit kem-implicit spec trace"
	"spec-explicit kem-explicit spec trace"
	"broken-no-idcheck kem-implicit broken-no-idcheck trace"
	"broken-accept-act3 kem-implicit broken-accept-act3 trace"
	"hiding-implicit kem-implicit spec hiding"
	"hiding-explicit kem-explicit spec hiding"
	"hiding-broken-clear-static kem-implicit broken-clear-static hiding"
	"idsecret-implicit kem-implicit spec idsecret"
	"idsecret-explicit kem-explicit spec idsecret"
	"idsecret-broken-no-idcheck kem-implicit broken-no-idcheck idsecret"
	"idsecret-broken-clear-static kem-implicit broken-clear-static idsecret"
	"scan-implicit kem-implicit spec scan"
	"scan-explicit kem-explicit spec scan"
	"scan-broken-no-psk kem-implicit broken-no-psk scan"
	"reach-implicit kem-implicit spec reach"
)

if [ -n "${PROVERIF:-}" ]; then
	pv=($PROVERIF)
elif opam switch list --short 2>/dev/null | grep -qx pq-formal; then
	pv=(opam exec --switch pq-formal -- proverif)
elif command -v proverif >/dev/null; then
	pv=(proverif)
else
	echo "proverif not found; it needs ProVerif 2.05" >&2
	exit 2
fi

# A variant that has not finished in ten minutes has diverged, and is
# reported as a failure.
limit=600

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

# The variants are independent, so they run side by side.
for v in "${variants[@]}"; do
	set -- $v
	(
		perl -e 'alarm shift; exec @ARGV' "$limit" \
			"${pv[@]}" -lib prims.pvl -lib "$2.pvl" -lib "$3.pvl" \
			-lib proto.pvl "$4.pv" >"$out/$1.log" 2>&1
		echo $? >"$out/$1.status"
		grep '^RESULT' "$out/$1.log" >"$out/$1.txt"
	) &
done
wait

status=0
for v in "${variants[@]}"; do
	set -- $v
	if [ "$(cat "$out/$1.status")" != 0 ] || [ ! -s "$out/$1.txt" ]; then
		echo "FAIL $1: proverif did not finish"
		grep -i -m 3 error "$out/$1.log"
		status=1
		continue
	fi
	if [ "$update" = 1 ]; then
		cp "$out/$1.txt" "expected/$1.txt"
		echo "wrote expected/$1.txt"
		continue
	fi
	if diff -u "expected/$1.txt" "$out/$1.txt"; then
		echo "ok   $1 ($(grep -c . "$out/$1.txt") results)"
	else
		echo "FAIL $1: results differ from expected/$1.txt"
		status=1
	fi
done

exit $status
