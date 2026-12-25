#!/usr/bin/env python3
"""Oxidation Pure alpha artifact manifest + verification.

Design: docs/pure-signed-artifacts.md. This tool is the local,
offline half of the pipeline; signing itself is keyless cosign in
.github/workflows/pure-alpha-artifacts.yml (GitHub OIDC, no key
material anywhere in this repo or on a maintainer machine).

Subcommands:
  manifest  Hash artifacts, refuse key material, write
            manifest.json + SHA256SUMS into the output directory.
  verify    Re-hash artifacts against manifest.json/SHA256SUMS;
            optionally verify cosign bundles and GitHub build
            provenance attestations when those tools are present.

Keyless gate (the 1.0 qcow2 lesson): a public Pure artifact must
contain no SSH private key, no baked authorized_keys, and no
pre-generated SSH host key. Host keys are generated on first
boot; operator keys arrive via first-boot/cloud-init seed, never
inside the image. The manifest step fails closed on any of:
  - a "PRIVATE KEY" PEM header anywhere in an artifact
    (tar/tar.gz members are scanned individually; other files
    are scanned as bytes),
  - a tar member named authorized_keys with non-empty content,
  - a tar member that looks like an SSH host private key
    (ssh_host_*_key without .pub, or a bare host_key file).
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path

SCHEMA = "oxidation-pure-artifacts/v1"
PRIVATE_KEY_RE = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
HOST_KEY_RE = re.compile(r"(^|/)(ssh_host_[^/]*_key|host_key)$")
CHUNK = 1024 * 1024


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def scan_bytes(label: str, data: bytes, problems: list) -> None:
    if PRIVATE_KEY_RE.search(data):
        problems.append(f"{label}: contains a PRIVATE KEY header")


def scan_artifact(path: Path) -> list:
    """Return key-material problems found in one artifact."""
    problems = []
    if tarfile.is_tarfile(path):
        with tarfile.open(path) as tar:
            for member in tar.getmembers():
                name = member.name.lstrip("./")
                if HOST_KEY_RE.search(name):
                    problems.append(
                        f"{path.name}: member {name} looks like a "
                        "pre-generated SSH host key"
                    )
                if not member.isfile():
                    continue
                fh = tar.extractfile(member)
                if fh is None:
                    continue
                data = fh.read()
                if name.endswith("authorized_keys") and data.strip():
                    problems.append(
                        f"{path.name}: member {name} is a baked "
                        "authorized_keys (public artifacts are keyless)"
                    )
                scan_bytes(f"{path.name}:{name}", data, problems)
    else:
        # qcow2/ISO/other blobs: scan raw bytes. A PEM header inside
        # a disk image is either a baked key or a false positive a
        # human must clear before release; either way, fail closed.
        scan_bytes(path.name, path.read_bytes(), problems)
    return problems


def artifact_kind(name: str) -> str:
    if name.endswith((".tar.gz", ".tgz")):
        return "rootfs"
    if name.endswith(".qcow2"):
        return "qcow2"
    if name.endswith(".iso"):
        return "iso"
    if name.endswith(".spdx.json"):
        return "sbom"
    return "other"


def cmd_manifest(args) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    artifacts = []
    problems = []
    for raw in args.files:
        path = Path(raw)
        if not path.is_file():
            print(f"error: artifact not found: {path}", file=sys.stderr)
            return 2
        problems.extend(scan_artifact(path))
        artifacts.append(
            {
                "name": path.name,
                "kind": artifact_kind(path.name),
                "size": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    if problems:
        for problem in problems:
            print(f"error: keyless gate: {problem}", file=sys.stderr)
        print(
            "error: refusing to manifest artifacts with key material; "
            "public Pure artifacts are keyless (docs/pure-signed-artifacts.md)",
            file=sys.stderr,
        )
        return 1
    artifacts.sort(key=lambda a: a["name"])
    manifest = {
        "schema": SCHEMA,
        "product": "oxidation-pure",
        "version": args.version,
        "codename": args.codename,
        "channel": args.channel,
        "arch": args.arch,
        "git_rev": args.git_rev,
        "keyless": True,
        "artifacts": artifacts,
    }
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )
    sums = "".join(f"{a['sha256']}  {a['name']}\n" for a in artifacts)
    (out / "SHA256SUMS").write_text(sums)
    print(f"manifest: {out / 'manifest.json'} ({len(artifacts)} artifacts, keyless gate passed)")
    return 0


def cmd_verify(args) -> int:
    dist = Path(args.dir)
    manifest_path = dist / "manifest.json"
    if not manifest_path.is_file():
        print(f"error: {manifest_path} not found", file=sys.stderr)
        return 2
    manifest = json.loads(manifest_path.read_text())
    if manifest.get("schema") != SCHEMA:
        print(f"error: unknown manifest schema: {manifest.get('schema')!r}", file=sys.stderr)
        return 1
    failures = 0
    for entry in manifest["artifacts"]:
        path = dist / entry["name"]
        if not path.is_file():
            print(f"FAIL {entry['name']}: missing")
            failures += 1
            continue
        digest = sha256_file(path)
        if digest != entry["sha256"] or path.stat().st_size != entry["size"]:
            print(f"FAIL {entry['name']}: hash/size mismatch")
            failures += 1
            continue
        print(f"ok {entry['name']} sha256 verified")
        if args.cosign:
            bundle = dist / f"{entry['name']}.sigstore.json"
            if not bundle.is_file():
                print(f"FAIL {entry['name']}: cosign bundle {bundle.name} missing")
                failures += 1
                continue
            rc = subprocess.run(
                [
                    "cosign", "verify-blob",
                    "--bundle", str(bundle),
                    "--certificate-identity-regexp", args.identity_regexp,
                    "--certificate-oidc-issuer",
                    "https://token.actions.githubusercontent.com",
                    str(path),
                ],
                capture_output=True, text=True,
            ).returncode
            print(f"{'ok' if rc == 0 else 'FAIL'} {entry['name']} cosign verify-blob")
            failures += 0 if rc == 0 else 1
        if args.gh_attestation:
            rc = subprocess.run(
                ["gh", "attestation", "verify", str(path),
                 "--repo", args.repo],
                capture_output=True, text=True,
            ).returncode
            print(f"{'ok' if rc == 0 else 'FAIL'} {entry['name']} gh attestation verify")
            failures += 0 if rc == 0 else 1
    if failures:
        print(f"verify: {failures} failure(s)", file=sys.stderr)
        return 1
    print("verify: all artifacts verified")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_manifest = sub.add_parser("manifest", help="hash artifacts, keyless gate, write manifest")
    p_manifest.add_argument("--version", required=True)
    p_manifest.add_argument("--codename", default="bronze")
    p_manifest.add_argument("--channel", default="alpha")
    p_manifest.add_argument("--arch", default="x86_64")
    p_manifest.add_argument("--git-rev", required=True)
    p_manifest.add_argument("--out", required=True)
    p_manifest.add_argument("files", nargs="+")
    p_manifest.set_defaults(func=cmd_manifest)

    p_verify = sub.add_parser("verify", help="verify artifacts against manifest")
    p_verify.add_argument("--dir", required=True)
    p_verify.add_argument("--cosign", action="store_true",
                          help="also cosign verify-blob each artifact bundle")
    p_verify.add_argument(
        "--identity-regexp",
        default=r"^https://github\.com/chrispan0/oxidation/\.github/workflows/pure-alpha-artifacts\.yml@refs/(heads/main|tags/v2.*)$",
        help="expected cosign certificate identity (workflow + ref)",
    )
    p_verify.add_argument("--gh-attestation", action="store_true",
                          help="also gh attestation verify each artifact")
    p_verify.add_argument("--repo", default="chrispan0/oxidation")
    p_verify.set_defaults(func=cmd_verify)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
