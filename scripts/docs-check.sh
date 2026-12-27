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
#      production signing, Secure Boot readiness or enforcement, and
#      unproven speed or size comparisons (faster/smaller than, fast
#      boot). Measured comparisons belong in docs/benchmarks.md with
#      the numbers on the same line or a negation;
#   5. web-token policy-vs-wording drift: the login page and
#      docs/web-ui-auth-tls.md tell the admin to read
#      /var/lib/oxidation/web-token, so selinux/pure/policy.conf
#      must allow admin_t to read web_token_t (and neverallow
#      writing it), and the docs must name the rotation route
#      (`oxctl web-token rotate` via PID 1) that the read-only
#      policy makes necessary. Checked only when all three files exist, so
#      fixture trees without them are unaffected. (Run-2255
#      found page/docs promising a read the policy neverallowed;
#      no human could sign in. Run-2355.)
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
REFDEF = re.compile(r"^\s{0,3}\[(?!\^)([^\]]+)\]:\s*<?([^>\s]+)>?(?:\s+\"[^\"]*\")?\s*$")
SCRIPT = re.compile(r"(?<![\w./-])((?:scripts|tests)/[A-Za-z0-9._-]+\.sh)\b")
OVERCLAIM = re.compile(
    r"production[- ]ready|fully reproducible|bit[- ]for[- ]bit|"
    r"\btelemetry(?: is)?[- ](?:enabled[- ]by[- ]default|opt[- ]out)\b|"
    r"\bopt[- ]out[- ]telemetry\b|\bproduction[- ]signed\b|"
    r"\bsecure[- ]boot(?: is)?[- ](?:ready|enforced)\b|"
    r"\b(?:faster|smaller) than\b|\bfast boot\b", re.I)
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


def fence_marker(line):
    s = line.lstrip()
    for ch in ("`", "~"):
        n = len(s) - len(s.lstrip(ch))
        if n >= 3:
            return ch, n
    return None


def headings(path, cache={}):
    if path not in cache:
        found, fence, counts = set(), None, {}
        try:
            lines = open(path, encoding="utf-8").read().splitlines()
        except OSError:
            lines = []
        for line in lines:
            marker = fence_marker(line)
            if marker and fence is None:
                fence = marker
            elif marker and fence and marker[0] == fence[0] and marker[1] >= fence[1]:
                fence = None
            elif not fence and line.startswith("#"):
                base = slug(line.lstrip("#"))
                n = counts.get(base, 0)
                counts[base] = n + 1
                found.add(base if n == 0 else f"{base}-{n}")
        cache[path] = found
    return cache[path]


for rel in files:
    path = os.path.join(root, rel)
    try:
        text = open(path, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError) as exc:
        problems.append(f"{rel}: unreadable: {exc}")
        continue
    fence = None
    for n, line in enumerate(text.splitlines(), 1):
        marker = fence_marker(line)
        if marker and fence is None:
            fence = marker
            continue
        if marker and fence and marker[0] == fence[0] and marker[1] >= fence[1]:
            fence = None
            continue
        if fence:
            continue
        targets = LINK.findall(line)
        refdef = REFDEF.match(line)
        if refdef:
            targets.append(refdef.group(2))
        for target in targets:
            if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I) or target.startswith("//"):
                continue
            file_part, _, frag = target.partition("#")
            if not file_part:
                dest = path
            elif file_part.startswith("/"):
                dest = os.path.normpath(os.path.join(root, unquote(file_part).lstrip("/")))
            else:
                dest = os.path.normpath(
                    os.path.join(os.path.dirname(path), unquote(file_part)))
            if not os.path.realpath(dest).startswith(root + os.sep) and \
                    os.path.realpath(dest) != root:
                problems.append(f"{rel}:{n}: link escapes the checkout: {target}")
                continue
            if not os.path.exists(dest):
                problems.append(f"{rel}:{n}: broken link: {target}")
            elif frag and dest.endswith(".md") and unquote(frag).lower() not in headings(dest) and slug(unquote(frag)) not in headings(dest):
                problems.append(f"{rel}:{n}: no heading for #{frag} in {os.path.relpath(dest, root)}")
        for ref in SCRIPT.findall(line):
            if ref not in EXTERNAL and not os.path.isfile(os.path.join(root, ref)):
                problems.append(f"{rel}:{n}: references missing file {ref}")
        # A question ("Is it faster than Debian?") claims nothing.
        if OVERCLAIM.search(line) and not NEGATION.search(line) and not line.rstrip().endswith("?"):
            problems.append(f"{rel}:{n}: unqualified overclaim: {line.strip()[:100]}")

# Check 5: web-token wording vs SELinux policy (see header).
_policy = os.path.join(root, "selinux/pure/policy.conf")
_wording = [os.path.join(root, "docs/web-ui-auth-tls.md"),
            os.path.join(root, "crates/oxidation-web/src/auth.rs")]
if os.path.isfile(_policy) and all(os.path.isfile(p) for p in _wording):
    _pol = open(_policy, encoding="utf-8").read()
    _allow = re.search(
        r"(?m)^allow\s+admin_t\s+web_token_t:file\s*\{([^}]*)\}", _pol)
    _never = re.search(
        r"(?m)^neverallow\s+admin_t\s+web_token_t:file\s*\{([^}]*)\}",
        _pol)
    if not _allow or not {"open", "read"} <= set(_allow.group(1).split()):
        problems.append(
            "selinux/pure/policy.conf: admin_t must be allowed to "
            "read web_token_t (login page/docs tell the admin to "
            "read /var/lib/oxidation/web-token)")
    if not _never or not {"write", "append"} <= set(_never.group(1).split()) \
            or {"open", "read"} & set(_never.group(1).split()):
        problems.append(
            "selinux/pure/policy.conf: admin_t web_token_t must be "
            "neverallow write/append only, not read/open")
    for _p in _wording:
        _text = open(_p, encoding="utf-8").read()
        if "/var/lib/oxidation/web-token" not in _text or "admin" not in _text:
            problems.append(
                f"{os.path.relpath(_p, root)}: must name the admin "
                "read route for /var/lib/oxidation/web-token "
                "(policy grants admin_t read; wording must match)")
    _auth_doc = open(_wording[0], encoding="utf-8").read()
    if "oxctl web-token rotate" not in _auth_doc:
        problems.append(
            "docs/web-ui-auth-tls.md: must name the rotation route "
            "`oxctl web-token rotate` (admin_t cannot write "
            "web_token_t, so PID 1 rotates on request)")

for p in problems:
    print(p, file=sys.stderr)
print(f"docs-check: {len(files)} files, {len(problems)} problem(s)")
sys.exit(1 if problems else 0)
PY
