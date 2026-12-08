#!/usr/bin/env bash
# Checks that every relative markdown link under the repository resolves to a
# file, and that every wiki page is listed in docs/index.md.
set -u

cd "$(dirname "$0")/.."
status=0

while IFS= read -r file; do
	dir=$(dirname "$file")
	# Pull out link targets, drop anchors, skip URLs and bare anchors.
	while IFS= read -r target; do
		path=${target%%#*}
		[ -z "$path" ] && continue
		case "$path" in
		http://* | https://* | mailto:*) continue ;;
		esac
		if [ ! -e "$dir/$path" ]; then
			echo "broken link: $file -> $target"
			status=1
		fi
	done < <(grep -o '\]([^)]*)' "$file" | sed 's/^](//; s/)$//')
done < <(find . -name '*.md' -not -path './.git/*' -not -path './docs/raw/*')

if [ -f docs/index.md ]; then
	while IFS= read -r page; do
		rel=${page#docs/}
		if ! grep -q "($rel)" docs/index.md; then
			echo "not in docs/index.md: $page"
			status=1
		fi
	done < <(find docs/wiki -name '*.md' 2>/dev/null)
fi

[ "$status" -eq 0 ] && echo "doc-check: ok"
exit "$status"
