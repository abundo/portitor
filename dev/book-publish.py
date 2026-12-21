#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The Portitor contributors
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Publish the online user guide (dev/book.sh's build/book) to GitHub Pages.

The site is the branch gh-pages, served from its root:

    <minor>/        a minor release's guide (1.3/), its newest bug fix
                    release's; VERSION holds that release's tag
    latest/         a copy of the newest minor's
    versions.json   {"latest": "1.3", "versions": [{"folder", "tag"}, ...]},
                    newest first, latest/ first of all: the guide's
                    release picker
    index.html      to latest/
    404.html        a missing page: to its release's guide, else latest/
    .nojekyll       the files as they are

A release older than the one its folder holds (a workflow run again) changes
nothing, and neither does a tag that is not a release (v1.2.3 alone: no
pre-releases). Run from the repository, by release.yml:

    dev/book-publish.py v1.3.2 build/book [--no-push]

--no-push leaves the commit in the branch gh-pages of the local repository.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

RELEASE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
MINOR = re.compile(r"^\d+\.\d+$")


def git(*args: str, cwd: Path | None = None, check: bool = True) -> str:
    r = subprocess.run(["git", *args], cwd=cwd, check=check, capture_output=True, text=True)
    return r.stdout.strip()


def version(tag: str) -> tuple[int, ...]:
    m = RELEASE.match(tag)
    return tuple(int(x) for x in m.groups()) if m else (-1,)


def site_root(site: Path) -> str:
    """The site's path on its host: / with a custom domain (CNAME), else
    /<repository>/ (GitHub Pages of a project)."""
    if (site / "CNAME").exists():
        return "/"
    url = os.environ.get("GITHUB_REPOSITORY") or git("remote", "get-url", "origin", check=False)
    name = re.sub(r"\.git$", "", url.rstrip("/").split("/")[-1].split(":")[-1])
    return f"/{name}/" if name else "/"


INDEX = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="refresh" content="0; url=latest/">
<link rel="canonical" href="latest/">
<title>Portitor user guide</title>
</head>
<body><p><a href="latest/">Portitor user guide</a></p></body>
</html>
"""

NOT_FOUND = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Not found · Portitor user guide</title>
<script>
// A missing page: its release's guide when the path names one, else latest/.
(function () {
  var root = %(root)s
  var rest = location.pathname.indexOf(root) === 0 ? location.pathname.slice(root.length) : ''
  var m = rest.match(/^(latest|\\d+\\.\\d+)\\//)
  location.replace(root + (m ? m[1] : 'latest') + '/')
})()
</script>
</head>
<body><p>Not found. <a href="%(href)slatest/">Portitor user guide</a></p></body>
</html>
"""


def update(site: Path, tag: str, book: Path) -> bool:
    """Put the book of tag into site; False when it is older than the
    guide its folder holds."""
    major, minor, _ = version(tag)
    folder = f"{major}.{minor}"
    dest = site / folder
    held = (dest / "VERSION").read_text().strip() if (dest / "VERSION").exists() else ""
    if held and version(held) > version(tag):
        print(f"{folder}/ holds {held}, newer than {tag}: not changed")
        return False
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(book, dest)
    (dest / "VERSION").write_text(tag + "\n")

    releases = {}
    for d in site.iterdir():
        if d.is_dir() and MINOR.match(d.name) and (d / "VERSION").exists():
            releases[d.name] = (d / "VERSION").read_text().strip()
    order = sorted(releases, key=lambda f: version(releases[f]), reverse=True)
    newest = order[0]
    latest = site / "latest"
    if latest.exists():
        shutil.rmtree(latest)
    shutil.copytree(site / newest, latest)

    versions = [{"folder": "latest", "tag": releases[newest]}]
    versions += [{"folder": f, "tag": releases[f]} for f in order]
    (site / "versions.json").write_text(
        json.dumps({"latest": newest, "versions": versions}, indent=2) + "\n"
    )
    root = site_root(site)
    (site / "index.html").write_text(INDEX)
    (site / "404.html").write_text(NOT_FOUND % {"root": json.dumps(root), "href": root})
    (site / ".nojekyll").write_text("")
    print(f"{folder}/ is {tag}; latest/ is {releases[newest]}")
    return True


def main() -> int:
    ap = argparse.ArgumentParser(description="Publish the user guide to the branch gh-pages.")
    ap.add_argument("tag")
    ap.add_argument("book", type=Path)
    ap.add_argument("--no-push", action="store_true")
    ap.add_argument("--branch", default="gh-pages")
    a = ap.parse_args()

    if not RELEASE.match(a.tag):
        print(f"{a.tag} is not a release (vX.Y.Z): the guide is not published")
        return 0
    if not (a.book / "index.html").exists():
        print(f"{a.book}/index.html missing: run dev/book.sh first", file=sys.stderr)
        return 1
    book = a.book.resolve()

    # The branch in a worktree of this repository, so the push takes its
    # credentials (actions/checkout's).
    remote = bool(git("ls-remote", "--heads", "origin", a.branch, check=False)) and not a.no_push
    if remote:
        git("fetch", "-q", "origin", a.branch)
        start = "FETCH_HEAD"
    elif git("rev-parse", "-q", "--verify", f"refs/heads/{a.branch}", check=False):
        start = a.branch
    else:
        start = ""
    with tempfile.TemporaryDirectory() as tmp:
        site = Path(tmp) / "site"
        try:
            if start:
                git("worktree", "add", "-q", "--detach", str(site), start)
            else:
                git("worktree", "add", "-q", "--detach", str(site))
                git("checkout", "-q", "--orphan", f"{a.branch}-new", cwd=site)
                git("rm", "-rqf", "--ignore-unmatch", ".", cwd=site)
                git("clean", "-qfdx", cwd=site)
            if not update(site, a.tag, book):
                return 0
            git("add", "-A", cwd=site)
            if not git("status", "--porcelain", cwd=site):
                print("nothing changed")
                return 0
            ident = []
            if not git("config", "user.email", check=False):
                ident = ["-c", "user.name=github-actions[bot]",
                         "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com"]
            git(*ident, "commit", "-q", "-m", f"User guide {a.tag}", cwd=site)
            if a.no_push:
                git("branch", "-f", a.branch, "HEAD", cwd=site)
                print(f"committed to the local branch {a.branch}, not pushed")
            else:
                git("push", "-q", "origin", f"HEAD:refs/heads/{a.branch}", cwd=site)
                print(f"pushed to {a.branch}")
        finally:
            git("worktree", "remove", "--force", str(site), check=False)
            git("branch", "-D", f"{a.branch}-new", check=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
