#!/usr/bin/env bash
# Checks the documentation:
#   - every relative markdown link under the repository resolves to a file;
#   - every page under docs/wiki is listed in docs/index.md;
#   - every wiki page starts with YAML frontmatter holding title, type,
#     updated and sources;
#   - every wiki page is linked from some other page that is not
#     docs/index.md.
# Lake package trees (.lake directories) hold third-party sources and are
# skipped.
set -u

cd "$(dirname "$0")/.."
status=0
links=$(mktemp)
trap 'rm -f "$links"' EXIT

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
		else
			# Record "linking file<TAB>resolved target" for the
			# inbound check below.
			resolved=$(cd "$dir/$(dirname "$path")" 2>/dev/null &&
				printf '%s/%s' "$(pwd -P)" "$(basename "$path")")
			printf '%s\t%s\n' "$(cd "$dir" && pwd -P)/$(basename "$file")" \
				"$resolved" >>"$links"
		fi
	done < <(grep -o '\]([^)]*)' "$file" | sed 's/^](//; s/)$//')
done < <(find . -name '*.md' -not -path './.git/*' -not -path './docs/raw/*' -not -path '*/.lake/*')

if [ -f docs/index.md ]; then
	root=$(pwd -P)
	while IFS= read -r page; do
		rel=${page#docs/}
		if ! grep -q "($rel)" docs/index.md; then
			echo "not in docs/index.md: $page"
			status=1
		fi

		# Frontmatter: a first line of ---, then the four keys, before
		# the closing ---.
		head=$(awk 'NR == 1 && $0 != "---" { exit 1 }
			NR > 1 && $0 == "---" { exit 0 }
			NR > 1 { print }
			END { if (NR == 0) exit 1 }' "$page") || {
			echo "no frontmatter: $page"
			status=1
			continue
		}
		for key in title type updated sources; do
			if ! printf '%s\n' "$head" | grep -q "^$key:"; then
				echo "frontmatter lacks $key: $page"
				status=1
			fi
		done

		# Inbound link from a page other than itself and the index.
		abs="$root/$page"
		if ! awk -F '\t' -v t="$abs" -v i="$root/docs/index.md" \
			'$2 == t && $1 != t && $1 != i { found = 1 }
			END { exit !found }' "$links"; then
			echo "no inbound link: $page"
			status=1
		fi
	done < <(find docs/wiki -name '*.md' 2>/dev/null | sort)
fi

[ "$status" -eq 0 ] && echo "doc-check: ok"
exit "$status"
