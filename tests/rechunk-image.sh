#!/bin/bash
# Tests for scripts/rechunk-image.sh using stub podman/rpm-ostree.
# No real image, registry, or network is touched: the stubs log every
# invocation, and the tests assert the dry-run/guards never publish
# and never mutate anything.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
log="$tmp/calls.log"
: > "$log"

# Stub podman: inspect/history answer canned JSON; run succeeds.
cat > "$tmp/podman" <<'STUB'
#!/bin/bash
echo "podman $*" >> "$STUB_LOG"
case "$*" in
  *"image inspect"*"--format"*) echo "1" ;;
  *"image inspect"*)
    cat <<'JSON'
[{"Size":1919205280,"Architecture":"amd64",
  "Labels":{"containers.bootc":"1"},
  "RootFS":{"Layers":["sha256:a","sha256:b","sha256:c","sha256:d"]}}]
JSON
    ;;
  "history"*)
    cat <<'JSON'
[{"size":335000000,"createdBy":"dnf install server packages"},
 {"size":25300000,"createdBy":"COPY --from=builder /out/ /"}]
JSON
    ;;
  "run"*) echo "stub run ok: $*" ;;
  "tag "*|"rmi "*) echo "stub promote ok: $*" ;;
  *" save "*|*" pull "*|"save "*|"pull "*) echo "stub transfer ok: $*" ;;
  "unshare "*) echo "stub unshare ok: $*" ;;
  *) echo "unexpected stub podman call: $*" >&2; exit 1 ;;
esac
STUB

# Stub rpm-ostree: log only, pretend the rechunk happened.
cat > "$tmp/rpm-ostree" <<'STUB'
#!/bin/bash
echo "rpm-ostree $*" >> "$STUB_LOG"
echo "stub rechunk ok"
STUB
chmod +x "$tmp/podman" "$tmp/rpm-ostree"

export STUB_LOG="$log"
export OXIDATION_RECHUNK_PODMAN="$tmp/podman"
export OXIDATION_RECHUNK_RPM_OSTREE="$tmp/rpm-ostree"

fail() { echo "FAIL: $*" >&2; exit 1; }
expect_fail() { # expect_fail <name> <cmd...>
  local name="$1"; shift
  if "$@" >"$tmp/out" 2>&1; then
    cat "$tmp/out" >&2
    fail "$name: expected failure, got success"
  fi
  echo "ok   $name"
}

# 1. Default is a dry run: audit + plan + estimate, no rechunk call.
out="$(scripts/rechunk-image.sh)"
case "$out" in *"mode:       dry-run"*) echo "ok   default dry-run" ;; *) fail "default not dry-run" ;; esac
case "$out" in *"audit: size_bytes=1919205280"*) echo "ok   layer audit" ;; *) fail "audit missing" ;; esac
case "$out" in *"build-chunked-oci"*"--format-version=2"*) echo "ok   planned command" ;; *) fail "plan missing" ;; esac
case "$out" in *"Measured 2026-12-21"*"1,799,692,876"*) echo "ok   measured numbers" ;; *) fail "measured numbers missing" ;; esac
if grep -q '^rpm-ostree ' "$log"; then fail "dry run invoked rpm-ostree"; fi
echo "ok   dry run changed nothing"

# 2. Guards: registry refs, digest refs, publish flags, bad caps.
expect_fail "remote output refused" \
  scripts/rechunk-image.sh --apply --output ghcr.io/chrispan0/oxidation:latest
expect_fail "remote source refused" \
  scripts/rechunk-image.sh --source quay.io/almalinuxorg/almalinux-bootc:10
expect_fail "digest ref refused" \
  scripts/rechunk-image.sh --output "localhost/oxidation@sha256:abc"
expect_fail "push flag refused" scripts/rechunk-image.sh --push
expect_fail "publish flag refused" scripts/rechunk-image.sh --publish
expect_fail "same source/output refused" \
  scripts/rechunk-image.sh --source localhost/oxidation:dev --output localhost/oxidation:dev
expect_fail "max-layers zero refused" scripts/rechunk-image.sh --max-layers 0
expect_fail "max-layers text refused" scripts/rechunk-image.sh --max-layers many
expect_fail "unknown flag refused" \
  scripts/rechunk-image.sh --frobnicate
if OXIDATION_PUBLISH=1 scripts/rechunk-image.sh >"$tmp/out" 2>&1; then
  fail "publish env not refused"
fi
echo "ok   publish env refused"

# 3. The script must not even contain a publish/sign command path.
if grep -Eq 'podman[[:space:]]+push|skopeo[[:space:]]+copy|cosign[[:space:]]+(sign|attest)' \
     scripts/rechunk-image.sh; then
  fail "script contains a publish/sign command"
fi
echo "ok   no publish/sign command in script"

# 4. --apply with stubs: rechunks locally and verifies, nothing else.
: > "$log"
out="$(scripts/rechunk-image.sh --apply --max-layers 96)"
case "$out" in *"Rechunked image ready locally"*) echo "ok   apply completes" ;; *) fail "apply output" ;; esac
grep -q 'rpm-ostree compose build-chunked-oci --bootc --format-version=2 --max-layers=96 --from=localhost/oxidation:dev --output=containers-storage:localhost/oxidation:rechunked-candidate-' "$log" ||
  fail "apply command shape wrong: $(cat "$log")"
echo "ok   apply command is local containers-storage only"
if grep -Eq 'push|login|cosign|skopeo' "$log"; then
  fail "apply touched a registry/signing tool: $(cat "$log")"
fi
grep -q 'podman tag localhost/oxidation:rechunked-candidate-' "$log" || fail "candidate not promoted after verify: $(cat "$log")"
echo "ok   candidate promoted to output only after verify"
echo "ok   apply never publishes"

# 5. --apply without rpm-ostree is an honest blocker (exit 3).
rc=0
OXIDATION_RECHUNK_RPM_OSTREE=none scripts/rechunk-image.sh --apply \
  >"$tmp/out" 2>&1 || rc=$?
[ "$rc" -eq 3 ] || fail "missing rpm-ostree exit $rc, want 3"
grep -q 'rpm-ostree not found' "$tmp/out" || fail "blocker message missing"
echo "ok   missing rpm-ostree blocker"

# 6. --apply --in-image with stubs: isolated storage, privileged
# rootless tool container, import back; still nothing published.
: > "$log"
out="$(XDG_CACHE_HOME="$tmp/cache" scripts/rechunk-image.sh --apply --in-image)"
case "$out" in *"Rechunked image ready locally"*) echo "ok   in-image apply completes" ;; *) fail "in-image output: $out" ;; esac
grep -q 'podman run --rm --privileged' "$log" || fail "in-image run shape: $(cat "$log")"
grep -q 'rpm-ostree compose build-chunked-oci --bootc --format-version=2 --max-layers=128 --from=localhost/oxidation:dev --output=containers-storage:localhost/oxidation:rechunked-candidate-' "$log" ||
  fail "in-image rechunk shape: $(cat "$log")"
echo "ok   in-image rechunk is local containers-storage only"
if grep -Eq 'push|login|cosign|skopeo' "$log"; then
  fail "in-image apply touched a registry/signing tool: $(cat "$log")"
fi
echo "ok   in-image apply never publishes"

echo "rechunk-image: all checks passed"
