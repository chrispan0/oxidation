#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
python3 -I - "$PWD/scripts/bootc-policy-check.sh" "$tmp" <<'PY'
import json
from pathlib import Path
import subprocess
import sys

guard = sys.argv[1]
tmp = Path(sys.argv[2]).resolve()
policy_file = tmp / "policy.json"
key = tmp / "public key.fixture"
writable = tmp / "writable.fixture"
key.touch()
key.chmod(0o644)
writable.touch()
writable.chmod(0o646)
link = tmp / "link.fixture"
link.symlink_to(writable)

repo = "ghcr.io/chrispan0/oxidation"
deny = [{"type": "reject"}]
allow = [{"type": "insecureAcceptAnything"}]
sig = {"type": "sigstoreSigned", "keyPath": str(key)}
pass_count = fail_count = 0


def check(label, expected=None, path=policy_file):
    global pass_count, fail_count
    result = subprocess.run([guard, str(path)], capture_output=True, text=True)
    if expected is None:
        ok = result.returncode == 0 and "policy shape OK" in result.stdout
    else:
        ok = result.returncode == 1 and "REFUSED:" in result.stderr and expected in result.stderr
    if ok:
        pass_count += 1
    else:
        fail_count += 1
        print(f"FAIL {label}: exit={result.returncode}, {result.stdout}{result.stderr}")


def policy_case(label, scopes, expected=None, default=deny):
    policy_file.write_text(json.dumps({"default": default, "transports": {"docker": scopes}}))
    check(label, expected)


policy_case("repo Sigstore policy", {repo: [sig]})
policy_case("registry Sigstore policy", {"ghcr.io": [sig]})
policy_case("namespace GPG policy", {
    "ghcr.io/chrispan0": [{"type": "signedBy", "keyType": "GPGKeys", "keyPath": str(key)}]
})
policy_case("key list and repository matching", {repo: [{
    "type": "sigstoreSigned", "keyPaths": [str(key)], "signedIdentity": {"type": "matchRepository"}
}]})
policy_case("unrelated registry allowance", {repo: [sig], "quay.io": allow})
policy_case("deny one tag", {repo: [sig], repo + ":blocked": deny})

policy_case("permissive global default", {repo: [sig]}, "global default", allow)
for scope in ("", "*.io", "ghcr.io", "ghcr.io/chrispan0", "ghcr.io:443",
              repo + ":latest", repo + "@sha256:" + "a" * 64):
    policy_case(f"permissive override {scope!r}", {repo: [sig], scope: allow}, "insecureAcceptAnything")
policy_case("mixed signing and permissive", {repo: [sig, *allow]}, "insecureAcceptAnything")
policy_case("repo rejects over registry signer", {"ghcr.io": [sig], repo: deny}, "needs a signature")
policy_case("tag-only signer", {repo + ":latest": [sig]}, "needs a signature")
policy_case("empty requirements", {repo: []}, "nonempty array")
policy_case("malformed requirement", {repo: ["sigstoreSigned"]}, "must be objects")
policy_case("unrecognized requirement", {repo: [{"type": "signed"}]}, "unsupported requirement")
policy_case("missing path field", {repo: [{"type": "sigstoreSigned"}]}, "exactly one")
policy_case("multiple key sources", {repo: [dict(sig, keyPaths=[str(key)])]}, "exactly one")
policy_case("empty key list", {repo: [{"type": "sigstoreSigned", "keyPaths": []}]}, "nonempty array")
for path, error in (
    ("relative.fixture", "absolute filename"),
    (tmp / "missing.fixture", "No such file"),
    (tmp, "regular file"),
    (writable, "world-write"),
    (link, "world-write"),
):
    policy_case(f"bad path {path}", {repo: [dict(sig, keyPath=str(path))]}, error)
policy_case("bad second key in list", {repo: [{
    "type": "sigstoreSigned", "keyPaths": [str(key), str(writable)]
}]}, "world-write")
policy_case("unsupported image identity", {repo: [dict(sig, signedIdentity=None)]}, "signedIdentity")
policy_case("GPG key type required", {repo: [dict(sig, type="signedBy")]}, "keyType GPGKeys")

check("absent policy file", "existing regular file", tmp / "missing.json")
policy_file.write_text("{")
check("malformed JSON", "Expecting property name")
policy_file.write_text('{"default":[{"type":"reject","type":"insecureAcceptAnything"}]}')
check("duplicate JSON fields", "duplicate JSON field")
policy_file.write_text("[]")
check("wrong top-level type", "expected default and transports")
policy_file.write_text(json.dumps({"default": deny, "transports": {"docker": []}}))
check("wrong docker scope table type", "docker transport must be an object")

print(f"bootc-policy-check: {pass_count} pass, {fail_count} fail")
sys.exit(bool(fail_count))
PY
