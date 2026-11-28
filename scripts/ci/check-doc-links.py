#!/usr/bin/env python3
"""Check tracked Markdown links. Pass the four repo checkouts to include fork links."""

import argparse
from functools import lru_cache
from pathlib import Path, PurePosixPath
import posixpath
import re
import subprocess
from urllib.parse import unquote, urlsplit

NAMES = ("komari", "komari-agent", "komari-web", "komari-proto")
FORK = re.compile(r"^/r11234567/([^/]+)/(blob|tree)/([^/]+)/(.+)$")
LINKS = re.compile(r"""\]\(\s*(?:<([^>]+)>|([^\s)]+))|^ {0,3}\[[^\]]+\]:\s*(?:<([^>]+)>|(\S+))|\b(?:href|src)=["']([^"']+)["']""")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
HEADING = re.compile(r"^ {0,3}#{1,6}\s+(.+?)\s*#*\s*$")
HTML_ANCHOR = re.compile(r'\b(?:id|name)=["\']([^"\']+)["\']')
CODE_ANCHOR = re.compile(r"^L\d+(?:-L\d+)?$")


def markdown_lines(source):
    fence = None
    for line_no, line in enumerate(source.splitlines(), 1):
        m = FENCE.match(line)
        if m:
            token = m[1]
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence) and not line[m.end():].strip():
                fence = None
        elif not fence:
            yield line_no, line


def anchor_base(text):
    text = re.sub(r"!?\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"[^\w\s-]", "", text.lower())
    return re.sub(r"\s", "-", text.strip())


@lru_cache
def headings(source):
    anchors = set()
    previous = ""
    for _, line in markdown_lines(source):
        match = HEADING.match(line)
        title = match[1] if match else previous if re.fullmatch(r" {0,3}(?:=+|-+)\s*", line) else None
        previous = line if line.strip() else ""
        anchors.update(HTML_ANCHOR.findall(line))
        if title is None:
            continue
        anchor = anchor_base(title)
        key = anchor
        i = 1
        while key in anchors:
            key = f"{anchor}-{i}"
            i += 1
        anchors.add(key)
    return anchors


def git(root, *args):
    return subprocess.check_output(["git", "-c", f"safe.directory={root.as_posix()}", "-C", str(root), *args])


@lru_cache
def available(root, ref):
    if ref != "main":
        raw = git(root, "ls-tree", "-rz", "--name-only", ref)
    else:
        raw = git(root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
    return frozenset(p for p in raw.decode("utf-8").split("\0") if p and (ref != "main" or (root / p).exists()))


@lru_cache
def contents(root, ref, path):
    if ref == "main":
        return (root / path).read_text(encoding="utf-8")
    return git(root, "show", f"{ref}:{path}").decode("utf-8")


def check(repos):
    failures = []
    checked = 0
    for name, root in repos.items():
        for path in sorted(available(root, "main")):
            if not path.lower().endswith(".md"):
                continue
            for num, line in markdown_lines(contents(root, "main", path)):
                for m in LINKS.finditer(line):
                    raw = next(x for x in m.groups() if x is not None)
                    loc = urlsplit(raw)
                    target_repo, ref = name, "main"
                    if loc.netloc or loc.scheme:
                        target = FORK.fullmatch(loc.path) if loc.netloc == "github.com" else None
                        if not target or target[1] not in repos:
                            continue
                        target_repo, ref, target_path = target[1], target[3], unquote(target[4]).rstrip("/")
                    elif loc.path:
                        target_path = unquote(loc.path)
                        target_path = posixpath.normpath(target_path.lstrip("/") if target_path.startswith("/") else posixpath.join(posixpath.dirname(path), target_path))
                    else:
                        if not loc.fragment:
                            continue
                        target_path = path
                    label = f"{name}:{path}:{num} → {raw}"
                    target_root = repos[target_repo]
                    target_files = available(target_root, ref)
                    checked += 1
                    if target_path not in target_files and not any(p.startswith(target_path + "/") for p in target_files):
                        failures.append(f"{label}: missing target {target_repo}:{target_path}")
                    elif loc.fragment and not CODE_ANCHOR.fullmatch(loc.fragment) and PurePosixPath(target_path).suffix.lower() == ".md":
                        if unquote(loc.fragment) not in headings(contents(target_root, ref, target_path)):
                            failures.append(f"{label}: missing Markdown anchor")
    return checked, failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repos", type=Path, help="parent of the four Git checkouts, each named by its repository")
    args = parser.parse_args()
    repos = {name: (args.repos / name).resolve() for name in NAMES} if args.repos else {"komari": Path(__file__).resolve().parents[2]}
    checked, failures = check(repos)
    print(f"Checked {checked} Markdown links; {len(failures)} failures")
    for issue in failures:
        print(issue)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
