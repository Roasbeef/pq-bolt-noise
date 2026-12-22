#!/usr/bin/env bash
#
# Runs every variant of the joint model, one static KEM key used by both the
# handshake and the onion, and compares the results with the files in
# expected/. With --update it rewrites those files instead; read the diff
# before keeping it, since the expected files are the claims.
#
# With one or more variant names as arguments, only those run.
#
# ProVerif is taken from $PROVERIF, then from the opam switch pq-formal, then
# from the path.

set -u

update=0
if [ "${1:-}" = "--update" ]; then
	update=1
	shift
fi

cd "$(dirname "$0")"

# Each variant is a name, a model, a KEM library, an extra KEM library
# ("-" for none), a key derivation library and an oracle library. The
# handshake's own libraries are the X1Kmlkem ones in x1kmlkem/, copied from
# the directory above as they were at commit e1c1473, before the handshake
# became X1X1psk0+mlkem.
all=(
	"spec-implicit joint kem-implicit - kdf-sep oracle-none"
	"spec-explicit joint kem-explicit rej-explicit kdf-sep oracle-none"
	"nosep-implicit joint kem-implicit - kdf-nosep oracle-none"
	"tagleak-implicit joint kem-implicit - kdf-sep oracle-tag"
	"nosep-tagleak-implicit joint kem-implicit - kdf-nosep oracle-tag"
	"fs-spec-implicit joint-fs kem-implicit - kdf-sep oracle-none"
	"fs-spec-explicit joint-fs kem-explicit rej-explicit kdf-sep oracle-none"
	"fs-nosep-implicit joint-fs kem-implicit - kdf-nosep oracle-none"
	"fs-tagleak-implicit joint-fs kem-implicit - kdf-sep oracle-tag"
	"fs-nosep-tagleak-implicit joint-fs kem-implicit - kdf-nosep oracle-tag"
)

variants=()
if [ $# -gt 0 ]; then
	for want in "$@"; do
		for v in "${all[@]}"; do
			[ "${v%% *}" = "$want" ] && variants+=("$v")
		done
	done
else
	variants=("${all[@]}")
fi

if [ -n "${PROVERIF:-}" ]; then
	pv=($PROVERIF)
elif opam switch list --short 2>/dev/null | grep -qx pq-formal; then
	# The binary itself, so that the time limit below stops ProVerif and
	# not only opam.
	pv=("$(opam exec --switch pq-formal -- which proverif)")
elif command -v proverif >/dev/null; then
	pv=(proverif)
else
	echo "proverif not found; it needs ProVerif 2.05" >&2
	exit 2
fi

# A variant that has not finished in this many seconds has diverged, and is
# reported as a failure.
limit=${PV_LIMIT:-1800}

# The logs go to $PV_OUT when it is set, and are kept there.
if [ -n "${PV_OUT:-}" ]; then
	out=$PV_OUT
	mkdir -p "$out"
else
	out=$(mktemp -d)
	trap 'rm -rf "$out"' EXIT
fi

# The variants are independent, so they run side by side.
for v in "${variants[@]}"; do
	set -- $v
	libs=(-lib x1kmlkem/prims.pvl -lib "x1kmlkem/$3.pvl")
	[ "$4" != - ] && libs+=(-lib "$4.pvl")
	libs+=(-lib x1kmlkem/spec.pvl -lib x1kmlkem/proto.pvl -lib "$5.pvl"
		-lib sphinx.pvl -lib "$6.pvl" -lib nodes.pvl)
	(
		perl -e 'alarm shift; exec @ARGV' "$limit" \
			"${pv[@]}" "${libs[@]}" "$2.pv" >"$out/$1.log" 2>&1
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
