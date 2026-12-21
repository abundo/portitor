#!/bin/sh
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Builds the online user guide (web/frontend's book.html: docs/*.md as the
# GUI's Help page shows them) into build/book, and with --pdf prints its
# whole book to build/portitor-guide-<tag>.pdf with headless Chrome.
# release.yml runs it for a tag, then dev/book-publish.py.
#
#   dev/book.sh [--pdf] [tag]    the tag defaults to git describe's
set -eu

cd "$(dirname "$0")/.."
pdf=false
if [ "${1:-}" = --pdf ]; then
	pdf=true
	shift
fi
tag=${1:-$(git describe --tags --always --dirty)}

# A tag's links into the repository go to that tag; anything else's to main.
ref=main
case $tag in v[0-9]*) git rev-parse -q --verify "refs/tags/$tag" >/dev/null && ref=$tag ;; esac

VITE_BOOK_VERSION=$tag VITE_DOCS_REF=$ref npm --prefix web/frontend run build:book >/dev/null
echo "build/book ($tag)"

$pdf || exit 0

chrome=
for c in google-chrome google-chrome-stable chromium chromium-browser; do
	if command -v "$c" >/dev/null; then
		chrome=$c
		break
	fi
done
[ -n "$chrome" ] || {
	echo "no Chrome or Chromium to print the PDF with" >&2
	exit 1
}

# Served over HTTP (the pages are modules), on a free port.
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
python3 -m http.server -b 127.0.0.1 -d build/book "$port" >/dev/null 2>&1 &
server=$!
profile=$(mktemp -d)
trap 'kill $server 2>/dev/null; rm -rf "$profile"' EXIT
for _ in 1 2 3 4 5 6 7 8 9 10; do
	python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:$port/')" 2>/dev/null && break
	sleep 0.5
done

out=build/portitor-guide-$tag.pdf
rm -f "$out"
# The virtual time lets the book render (all its chapters) before printing.
"$chrome" --headless=new --disable-gpu --no-sandbox --user-data-dir="$profile" \
	--no-pdf-header-footer --virtual-time-budget=30000 \
	--print-to-pdf="$out" "http://127.0.0.1:$port/book/" 2>/dev/null
[ -s "$out" ] || {
	echo "printing the PDF failed" >&2
	exit 1
}
echo "$out"
