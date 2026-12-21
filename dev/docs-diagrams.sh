#!/bin/sh
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Renders the docs' D2 diagrams (docs/*.d2) into the SVGs the docs link,
# which are committed: GitHub and the GUI's Help page show them, and
# building the GUI needs no d2.
#
# A diagram that sets its own theme (theme-id in its d2-config) is rendered
# once, as it says: <name>.svg. Any other gets a light <name>.svg and a dark
# <name>-dark.svg, which the Help page shows in dark mode.
#
#   dev/docs-diagrams.sh          render them
#   dev/docs-diagrams.sh --check  fail when an SVG isn't what its .d2 renders
#                                 (make lint; skipped without d2)
set -eu

cd "$(dirname "$0")/.."
LIGHT=0   # Neutral default
DARK=200  # Dark Mauve
PAD=40

check=false
[ "${1:-}" = --check ] && check=true

if ! command -v d2 >/dev/null; then
	if $check; then
		echo "d2 not installed: the docs' diagrams not checked (https://d2lang.com)"
		exit 0
	fi
	echo "d2 not installed (https://d2lang.com)" >&2
	exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
stale=0

# out <name.svg> <d2 options...>: render into the temporary directory, then
# compare (--check) or move it into docs/.
out() {
	svg=$1
	shift
	d2 --pad "$PAD" "$@" "$src" "$tmp/$svg" >/dev/null 2>"$tmp/err" || {
		cat "$tmp/err" >&2
		exit 1
	}
	if $check; then
		if ! cmp -s "$tmp/$svg" "docs/$svg"; then
			echo "docs/$svg is not what $src renders: run make docs-diagrams" >&2
			stale=1
		fi
	else
		mv "$tmp/$svg" "docs/$svg"
		echo "docs/$svg"
	fi
}

for src in docs/*.d2; do
	[ -e "$src" ] || continue
	name=$(basename "$src" .d2)
	if grep -q 'theme-id' "$src"; then
		out "$name.svg"
	else
		out "$name.svg" --theme "$LIGHT"
		out "$name-dark.svg" --theme "$DARK"
	fi
done
exit $stale
