#!/bin/bash
# Tests for scripts/rechunk-publish-check.sh: real publish.yml must be
# WIRED-APPLY (opt-in rechunk_apply, publish-gated) with
# gating/order intact; mutated fixtures that break
# publish gating or step order must FAIL. Static only: no push, sign,
# login, dispatch, or rechunk.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

out="$(scripts/rechunk-publish-check.sh)" || fail "real publish check failed: $out"
case "$out" in *"integration state: WIRED-APPLY"*)
  echo "ok   real state WIRED-APPLY (opt-in, publish-gated)" ;;
  *) fail "real state not WIRED-APPLY: $out" ;; esac
case "$out" in *"0 fail"*) echo "ok   real publish gating/order intact" ;;
  *) fail "real publish check has FAILs: $out" ;; esac

if ! scripts/rechunk-publish-check.sh --require-wired >"$tmp/out" 2>&1; then
  fail "--require-wired failed while apply wiring present: $(cat "$tmp/out")"
fi
echo "ok   --require-wired passes with opt-in apply wiring"

for flag in --apply --push --publish --sign --dispatch; do
  if scripts/rechunk-publish-check.sh "$flag" >"$tmp/out" 2>&1; then
    fail "$flag not refused"
  fi
done
echo "ok   apply/push/publish/sign/dispatch refused"

mutate() { # mutate <name> <python-mutation>
  local name="$1" mutation="$2"
  cp .github/workflows/publish.yml "$tmp/fixture.yml"
  FIXTURE="$tmp/fixture.yml" python3 -c "$mutation"
  if scripts/rechunk-publish-check.sh --workflow "$tmp/fixture.yml" \
       >"$tmp/out" 2>&1; then
    fail "$name: mutated workflow still passed"
  fi
  grep -q '^FAIL ' "$tmp/out" \
    || fail "$name: failed without a FAIL line: $(cat "$tmp/out")"
  echo "ok   $name"
}

mutate "publish environment removal fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
assert "    environment: ghcr-release\n" in s
p.write_text(s.replace("    environment: ghcr-release\n", ""))'
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
mutate "per-ref concurrency group fails" '
import os, pathlib, re
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
s2 = re.sub(r"^      group: .*$", "      group: publish-${{ github.ref }}", s, flags=re.M)
assert s2 != s; p.write_text(s2)'
mutate "single pending publish slot fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
assert "queue: max" in s; p.write_text(s.replace("queue: max", "queue: single"))'
mutate "dry run joining the publish queue fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
p.write_text(s.replace("  dry-run:\n", "  dry-run:\n    concurrency: publish-release\n"))'
mutate "extra publish write scope fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
p.write_text(s.replace("      packages: write", "      issues: write\n      packages: write"))'
mutate "os-release ID assert removal fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); lines = p.read_text().splitlines(True)
kept = [l for l in lines if "grep -qx" not in l]
assert len(kept) < len(lines); p.write_text("".join(kept))'
mutate "dry_run default false fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
s = s.replace("default: true", "default: false", 1); p.write_text(s)'
mutate "publish gate script call removal fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
s = s.replace("scripts/publish-gate-check.sh", "true"); p.write_text(s)'
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
mutate "gate no longer fed dry_run input fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
s = s.replace("OX_DRY_INPUT: ${{ inputs.dry_run }}", "OX_DRY_INPUT: false"); p.write_text(s)'
mutate "manual publish can run the rechunk audit fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
guard = "if: needs.gate.outputs.publish == \x27false\x27 && github.event_name"
assert s.count(guard) == 2
p.write_text(s.replace(guard, "if: github.event_name"))'
mutate "rechunk step moved after SBOM fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); lines = p.read_text().splitlines(True)
step = [l for l in lines if ("rechunk-publish-check.sh" in l or "rechunk-image.sh" in l)
        and not l.lstrip().startswith("#")]
lines = [l for l in lines if l not in step]
idx = next(i for i, l in enumerate(lines) if "scripts/sbom.sh" in l)
lines[idx + 1:idx + 1] = step
p.write_text("".join(lines))'
mutate "ungated rechunk --apply fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
s = s.replace("scripts/rechunk-image.sh --dry-run",
              "scripts/rechunk-image.sh --apply")
s = "\n".join(line for line in s.split("\n") if "if:" not in line or "inputs.rechunk_dry_run" not in line)
p.write_text(s)'
# shellcheck disable=SC2016 # literal $IMAGE in fixture mutation
mutate "sign-by-tag instead of digest fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
s = s.replace("cosign sign --yes \"$IMAGE@$DIGEST\"",
              "cosign sign --yes \"$IMAGE:latest\"", 1); p.write_text(s)'

# Docker Hub mirror mutations: the mirror must stay signed, attested,
# provenance-covered, digest-checked, and configured only from the
# ghcr-release environment with no hardcoded namespace.
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
mutate "Docker Hub signing removal fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
line = "          cosign sign --yes \"$DOCKERHUB_IMAGE@$DIGEST\"\n"
assert line in s; p.write_text(s.replace(line, "", 1))'
mutate "Docker Hub login removal fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
assert "podman login docker.io" in s
p.write_text(s.replace("podman login docker.io", "true # docker.io", 1))'
mutate "Docker Hub token secret removal fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
assert "secrets.DOCKERHUB_TOKEN" in s
p.write_text(s.replace("secrets.DOCKERHUB_TOKEN", "secrets.MISSING_TOKEN"))'
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
mutate "hardcoded Docker Hub namespace fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
old = "image=\"docker.io/$DOCKERHUB_NAMESPACE/oxidation\""
assert old in s
p.write_text(s.replace(old, "image=\"docker.io/guessed/oxidation\"", 1))'
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
mutate "provenance verification removal fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
old = "gh attestation verify"
assert old in s; p.write_text(s.replace(old, "true", 1))'
mutate "locked run re-signing fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
old = "        if: steps.push.outputs.mode == \x27fresh\x27\n"
assert old in s; p.write_text(s.replace(old, "", 1).replace("        id: verify\n", "        id: verify\n" + old))'
mutate "promotion without verified evidence fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
old = "        if: steps.verify.outcome == \x27success\x27\n"
assert old in s; p.write_text(s.replace(old, "", 1))'
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
mutate "inline tag push before verify fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
old = "            scripts/publish-registry.sh prepare\n"
assert old in s
p.write_text(s.replace(old, old + "          podman push \"$IMAGE:latest\"\n", 1))'
# shellcheck disable=SC2016 # literal $ in single-quoted pattern/fixture, no expansion intended
mutate "Docker Hub provenance subject removal fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
old = "subject-name: ${{ steps.mirror-config.outputs.dockerhub_image }}"
assert old in s
p.write_text(s.replace(old, "subject-name: ghcr.io/chrispan0/oxidation", 1))'
mutate "mirror config validation removal fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
assert "Refusing to publish GHCR-only" in s
p.write_text(s.replace("Refusing to publish GHCR-only", "publishing anyway", 1))'

mutate "publish job ungated fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
s = s.replace("if: needs.gate.outputs.publish == \x27true\x27", "if: true", 1)
p.write_text(s)'
mutate "ungated --apply on continuation line fails" '
import os, pathlib
p = pathlib.Path(os.environ["FIXTURE"]); s = p.read_text()
s = s.replace("scripts/rechunk-image.sh --dry-run \\\n            --source",
              "scripts/rechunk-image.sh \\\n            --apply --source")
s = "\n".join(line for line in s.split("\n") if "if:" not in line or "inputs.rechunk_dry_run" not in line)
p.write_text(s)'

# Gated --apply on a continuation line is WIRED-APPLY and passes.
cp .github/workflows/publish.yml "$tmp/fixture.yml"
python3 - "$tmp/fixture.yml" <<'PYEOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1]); s = p.read_text()
s = s.replace("scripts/rechunk-image.sh --dry-run \\\n            --source",
              "scripts/rechunk-image.sh \\\n            --apply --source")
s = s.replace("if: needs.gate.outputs.publish == 'false' && github.event_name == 'workflow_dispatch' && inputs.rechunk_dry_run",
              "if: needs.gate.outputs.publish == 'true'")
p.write_text(s)
PYEOF
out="$(scripts/rechunk-publish-check.sh --workflow "$tmp/fixture.yml")" \
  || fail "gated continuation --apply fixture failed: $out"
case "$out" in *"integration state: WIRED-APPLY"*)
  echo "ok   gated continuation --apply is WIRED-APPLY" ;;
  *) fail "gated continuation --apply not WIRED-APPLY: $out" ;; esac

# Gate mutations: run the checker against a temp copy of the gate with
# the fork/PR forced-dry rule altered. Real tree is never touched.
for pair in "fork:forced dry: not chrispan0/oxidation" "PR:forced dry: pull request event"; do
  name="${pair%%:*}" needle="${pair#*:}"
  cp scripts/publish-gate-check.sh "$tmp/gate.sh"
  NEEDLE="$needle" GATE="$tmp/gate.sh" python3 -c '
import os, pathlib
p = pathlib.Path(os.environ["GATE"]); s = p.read_text()
assert os.environ["NEEDLE"] in s
p.write_text(s.replace(os.environ["NEEDLE"], "publish allowed"))'
  if scripts/rechunk-publish-check.sh --gate "$tmp/gate.sh" >"$tmp/out" 2>&1; then
    fail "$name forced-dry rule removed from gate: still passed"
  fi
  grep -q '^FAIL .*forced dry (gate)' "$tmp/out" \
    || fail "$name mutation failed without the matching FAIL line: $(cat "$tmp/out")"
  echo "ok   $name forced-dry rule removal fails"
done
cp scripts/publish-gate-check.sh "$tmp/gate.sh"
scripts/rechunk-publish-check.sh --gate "$tmp/gate.sh" >"$tmp/out" 2>&1 \
  || fail "unmutated gate copy failed: $(cat "$tmp/out")"
echo "ok   unmutated gate copy passes"

echo "rechunk-publish-check: all checks passed"
