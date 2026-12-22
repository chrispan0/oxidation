#!/bin/bash
# Offline documentation consistency check. Needs python3.
# Usage: scripts/docs-check.sh [root]      (default: the checkout root)
# Scans README.md, SUPPORT.md, SECURITY.md, CONTRIBUTING.md,
# CODE_OF_CONDUCT.md and docs/**/*.md (fenced code blocks skipped) for:
#   1. relative Markdown links whose target file or directory is missing;
#   2. links to a Markdown file with a #fragment that matches no heading
#      there (GitHub-style slugs);
#   3. `scripts/NAME.sh` / `tests/NAME.sh` references to files that do
#      not exist (a documented command that is not real);
#   4. overclaim phrases on lines without negation, covering production
#      readiness, reproducibility, default-on or opt-out telemetry,
#      production signing, and Secure Boot readiness or enforcement.
# It checks that references resolve, not that prose is true. Exit: 0
# clean, 1 problems found, 2 usage / python3 missing.
set -euo pipefail

if [ "$#" -gt 1 ] || [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: scripts/docs-check.sh [root]" >&2
  exit 2
fi
root="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
[ -d "$root" ] || { echo "error: not a directory: $root" >&2; exit 2; }
command -v python3 >/dev/null || { echo "error: python3 not found" >&2; exit 2; }

exec python3 -I - "$root" <<'PY'
import os
import re
import sys
from urllib.parse import unquote

root = os.path.realpath(sys.argv[1])
TOP = ["README.md", "SUPPORT.md", "SECURITY.md", "CONTRIBUTING.md", "CODE_OF_CONDUCT.md"]
files = [f for f in TOP if os.path.isfile(os.path.join(root, f))]
for base, _dirs, names in os.walk(os.path.join(root, "docs")):
    files += [os.path.relpath(os.path.join(base, n), root)
              for n in names if n.endswith(".md")]
files.sort()

LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
SCRIPT = re.compile(r"(?<![\w./-])((?:scripts|tests)/[A-Za-z0-9._-]+\.sh)\b")
OVERCLAIM = re.compile(
    r"production[- ]ready|fully reproducible|bit[- ]for[- ]bit|"
    r"\btelemetry(?: is)?[- ](?:enabled[- ]by[- ]default|opt[- ]out)\b|"
    r"\bopt[- ]out[- ]telemetry\b|\bproduction[- ]signed\b|"
    r"\bsecure[- ]boot(?: is)?[- ](?:ready|enforced)\b", re.I)
NEGATION = re.compile(
    r"\b(not|no|never|without|until|yet|before|cannot|nothing|isn't|aren't|"
    r"doesn't|don't|won't)\b|n't", re.I)
# Paths that name files in other trees (the Linux kernel source), not here.
EXTERNAL = {"scripts/min-tool-version.sh"}
problems = []


def slug(heading):
    h = re.sub(r"[`*_]", "", heading.strip().lower())
    h = re.sub(r"[^\w\s-]", "", h)
    return re.sub(r"\s", "-", h)


def headings(path, cache={}):
    if path not in cache:
        found, fence = set(), False
        try:
            lines = open(path, encoding="utf-8").read().splitlines()
        except OSError:
            lines = []
        for line in lines:
            if line.lstrip().startswith("```"):
                fence = not fence
            elif not fence and line.startswith("#"):
                found.add(slug(line.lstrip("#")))
        cache[path] = found
    return cache[path]


for rel in files:
    path = os.path.join(root, rel)
    try:
        text = open(path, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError) as exc:
        problems.append(f"{rel}: unreadable: {exc}")
        continue
    fence = False
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            fence = not fence
            continue
        if fence:
            continue
        for target in LINK.findall(line):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I) or target.startswith("//"):
                continue
            file_part, _, frag = target.partition("#")
            dest = path if not file_part else os.path.normpath(
                os.path.join(os.path.dirname(path), unquote(file_part)))
            if not os.path.realpath(dest).startswith(root + os.sep) and \
                    os.path.realpath(dest) != root:
                problems.append(f"{rel}:{n}: link escapes the checkout: {target}")
                continue
            if not os.path.exists(dest):
                problems.append(f"{rel}:{n}: broken link: {target}")
            elif frag and dest.endswith(".md") and slug(unquote(frag)) not in headings(dest):
                problems.append(f"{rel}:{n}: no heading for #{frag} in {os.path.relpath(dest, root)}")
        for ref in SCRIPT.findall(line):
            if ref not in EXTERNAL and not os.path.isfile(os.path.join(root, ref)):
                problems.append(f"{rel}:{n}: references missing file {ref}")
        if OVERCLAIM.search(line) and not NEGATION.search(line):
            problems.append(f"{rel}:{n}: unqualified overclaim: {line.strip()[:100]}")

for p in problems:
    print(p, file=sys.stderr)
print(f"docs-check: {len(files)} files, {len(problems)} problem(s)")
sys.exit(1 if problems else 0)
PY
