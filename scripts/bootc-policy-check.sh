#!/usr/bin/env bash
# Offline shape check for the Oxidation GHCR signature policy.
set -euo pipefail

usage() { echo "Usage: ${0##*/} [policy.json] (default: /etc/containers/policy.json)"; }
if [[ $# -eq 1 && ( $1 == -h || $1 == --help ) ]]; then
    usage
    exit 0
fi
if [[ $# -gt 1 ]]; then
    usage >&2
    exit 2
fi
command -v python3 >/dev/null || {
    echo "bootc-policy-check: python3 is required" >&2
    exit 2
}

exec python3 -I - "${1-/etc/containers/policy.json}" <<'PY'
import json
from pathlib import Path
import stat
import sys

REGISTRY = "ghcr.io"
NAMESPACE = f"{REGISTRY}/chrispan0"
REPOSITORY = f"{NAMESPACE}/oxidation"
REJECT = [{"type": "reject"}]


def unique_object(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"duplicate JSON field {name!r}")
        result[name] = value
    return result


def validate_key(path):
    if not isinstance(path, str) or not Path(path).is_absolute():
        raise ValueError("key path must be an absolute filename")
    mode = Path(path).stat().st_mode
    if not stat.S_ISREG(mode) or mode & stat.S_IWOTH:
        raise ValueError(f"key path must resolve to a regular file without world-write permission: {path!r}")


def validate_signature(rule):
    fields = {"type", "keyPath", "keyPaths", "signedIdentity"}
    if rule["type"] == "signedBy":
        fields.add("keyType")
        if rule.get("keyType") != "GPGKeys":
            raise ValueError("signedBy requires keyType GPGKeys")
    if rule.keys() - fields:
        raise ValueError("unsupported signature requirement fields")
    if ("keyPath" in rule) == ("keyPaths" in rule):
        raise ValueError("signature requirement needs exactly one of keyPath or keyPaths")
    paths = [rule["keyPath"]] if "keyPath" in rule else rule["keyPaths"]
    if not isinstance(paths, list) or not paths:
        raise ValueError("keyPaths must be a nonempty array")
    for path in paths:
        validate_key(path)
    if "signedIdentity" in rule and rule["signedIdentity"] not in (
        {"type": "matchExact"}, {"type": "matchRepoDigestOrExact"}, {"type": "matchRepository"}
    ):
        raise ValueError("unsupported signedIdentity")


def validate_scope(scope, rules):
    if not isinstance(rules, list) or not rules:
        raise ValueError("requirements must be a nonempty array")
    host = scope.split("/", 1)[0].split(":", 1)[0].lower().rstrip(".")
    covers_ghcr = not scope or host == REGISTRY or (
        host.startswith("*.") and REGISTRY.endswith(host[1:])
    )
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("requirements must be objects")
        kind = rule.get("type")
        if rule == {"type": "reject"}:
            continue
        if rule == {"type": "insecureAcceptAnything"}:
            if covers_ghcr:
                raise ValueError("insecureAcceptAnything is forbidden for GHCR and the docker default")
        elif kind in ("sigstoreSigned", "signedBy"):
            validate_signature(rule)
        else:
            raise ValueError(f"unsupported requirement {kind!r}")


def validate_policy(policy):
    if not isinstance(policy, dict) or policy.keys() != {"default", "transports"}:
        raise ValueError("expected default and transports policy fields")
    if policy["default"] != REJECT:
        raise ValueError("global default must be reject")
    transports = policy["transports"]
    if not isinstance(transports, dict) or transports.keys() != {"docker"}:
        raise ValueError("expected only the docker transport")
    docker = transports["docker"]
    if not isinstance(docker, dict):
        raise ValueError("docker transport must be an object of policy scopes")
    for scope, rules in docker.items():
        try:
            validate_scope(scope, rules)
        except (OSError, ValueError) as error:
            raise ValueError(f"docker scope {scope!r}: {error}") from None
    # A tag or digest can override this policy, but cannot replace the requirement
    # for ordinary repository references. The most specific base scope wins.
    for scope in (REPOSITORY, NAMESPACE, REGISTRY):
        if scope in docker:
            if all(rule["type"] in ("sigstoreSigned", "signedBy") for rule in docker[scope]):
                return
            break
    raise ValueError(f"{REPOSITORY} needs a signature requirement at repository, namespace, or registry scope")


try:
    path = Path(sys.argv[1])
    if not path.is_file():
        raise ValueError("policy path must be an existing regular file")
    with path.open(encoding="utf-8") as stream:
        validate_policy(json.load(stream, object_pairs_hook=unique_object))
except (OSError, ValueError, RecursionError) as error:
    print(f"bootc-policy-check: REFUSED: {error}", file=sys.stderr)
    sys.exit(1)
print(f"bootc-policy-check: policy shape OK for {REPOSITORY}")
PY
