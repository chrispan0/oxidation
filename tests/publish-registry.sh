#!/usr/bin/env bash
# Tests for scripts/publish-registry.sh against stub podman/skopeo that
# keep a fake registry in a temp directory. No network, no real
# registry, no credentials.
#
# Covered: first publish, digest mismatch before promotion, failure
# partway through promotion, retry after each, refusing to move an
# existing version tag, listing failure is not "absent", ordering
# (version in both registries before aliases, latest last), and the
# Docker Hub auth key alias.
# ok/bad always return 0, so A && ok || bad is a safe if/else here.
# shellcheck disable=SC2015
set -euo pipefail
cd "$(dirname "$0")/.."
script="$PWD/scripts/publish-registry.sh"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export REG="$tmp/reg" STUBLOG="$tmp/stub.log"
mkdir -p "$tmp/bin"

# Fake registry: $REG/<image path>/tags/<tag> holds the manifest text;
# $REG/<image path>/m/<digest> holds every manifest the repo has.
# Fault injection:
#   STUB_FAIL_LIST=<image>        list-tags fails (network style)
#   STUB_FAIL_COPY=<image:tag>    copy to that destination fails
#   STUB_LOSE_ACK=<image:tag>     copy writes, then reports failure
#   STUB_MIRROR_RECOMPRESS=1      copy to a new repo changes the manifest
cat >"$tmp/bin/skopeo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "skopeo $*" >>"$STUBLOG"
args=(); for a in "$@"; do case "$a" in --authfile|--all|--preserve-digests) ;; *) args+=("$a") ;; esac; done
set -- "${args[@]}"
# drop the value that followed --authfile (an absolute path)
args=(); for a in "$@"; do case "$a" in /*) ;; *) args+=("$a") ;; esac; done
set -- "${args[@]}"
dir() { local r="${1#docker://}"; r="${r%@*}"; case "${r##*/}" in *:*) r="${r%:*}" ;; esac; echo "$REG/$r"; }
ref() { local r="${1#docker://}"; case "$r" in *@*) echo "@${r#*@}" ;; *) echo ":${r##*:}" ;; esac; }
dig() { printf 'sha256:%s\n' "$(sha256sum <"$1" | cut -d' ' -f1)"; }
cmd="$1"; shift
case "$cmd" in
  list-tags)
    img="${1#docker://}"
    [ "${STUB_FAIL_LIST:-}" != "$img" ] || { echo "dial tcp: i/o timeout" >&2; exit 1; }
    d="$(dir "$1")"
    [ -d "$d/tags" ] || { echo "Error: name unknown: repository name not known to registry" >&2; exit 1; }
    printf '{"Tags":[%s]}\n' "$(ls "$d/tags" | sed 's/.*/"&"/' | paste -sd,)" ;;
  inspect)
    [ "$1" = --raw ] && shift
    d="$(dir "$1")"; r="$(ref "$1")"
    case "$r" in
      :*) f="$d/tags/${r#:}" ;;
      @*) f="$d/m/${r#@}" ;;
    esac
    [ -f "$f" ] || { echo "manifest unknown" >&2; exit 1; }
    cat "$f" ;;
  copy)
    src="$1" dst="$2"
    sd="$(dir "$src")"; sr="$(ref "$src")"
    [ -f "$sd/m/${sr#@}" ] || { echo "manifest unknown" >&2; exit 1; }
    dd="$(dir "$dst")"; dr="$(ref "$dst")"; dname="${dst#docker://}"
    [ "${STUB_FAIL_COPY:-}" != "$dname" ] || { echo "unauthorized" >&2; exit 1; }
    mkdir -p "$dd/tags" "$dd/m"
    tmp_m="$(mktemp)"; cp "$sd/m/${sr#@}" "$tmp_m"
    if [ "${STUB_MIRROR_RECOMPRESS:-}" = 1 ] && [ "$sd" != "$dd" ]; then echo recompressed >>"$tmp_m"; fi
    cp "$tmp_m" "$dd/tags/${dr#:}"; cp "$tmp_m" "$dd/m/$(dig "$tmp_m")"; rm -f "$tmp_m"
    [ "${STUB_LOSE_ACK:-}" != "$dname" ] || { echo "context deadline exceeded" >&2; exit 1; } ;;
  *) echo "stub skopeo: unsupported $cmd" >&2; exit 2 ;;
esac
EOF
cat >"$tmp/bin/podman" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "podman $*" >>"$STUBLOG"
case "$1" in
  tag) echo "$2" >"$REG/.tag-$(printf '%s' "$3" | tr '/:' '__')" ;;
  push)
    shift; df=""; ref=""
    while [ $# -gt 0 ]; do case "$1" in --authfile) shift 2 ;; --digestfile) df="$2"; shift 2 ;; *) ref="$1"; shift ;; esac; done
    id="$(cat "$REG/.tag-$(printf '%s' "$ref" | tr '/:' '__')")"
    img="${ref%:*}"; tag="${ref##*:}"; d="$REG/$img"
    mkdir -p "$d/tags" "$d/m"
    printf 'manifest for %s\n' "$id" >"$d/tags/$tag"
    dg="sha256:$(sha256sum <"$d/tags/$tag" | cut -d' ' -f1)"
    cp "$d/tags/$tag" "$d/m/$dg"; echo "$dg" >"$df" ;;
  *) exit 2 ;;
esac
EOF
chmod +x "$tmp/bin/skopeo" "$tmp/bin/podman"
export PATH="$tmp/bin:$PATH"
mkdir -p "$REG"

G=ghcr.io/chrispan0/oxidation H=docker.io/ns/oxidation
export OX_GHCR=$G OX_HUB=$H OX_AUTHFILE="$tmp/auth.json" OX_PROGRESS="$tmp/progress"
V=v1.0.0 SHA=sha-0123456789ab
TAGS="$V $SHA v1.0 latest"
ID1=$(printf 'a%.0s' {1..64}) ID2=$(printf 'b%.0s' {1..64})

pass=0 fail=0
ok() { echo "ok   $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; fail=$((fail + 1)); }
tagd() { local f="$REG/$1/tags/$2"; [ -f "$f" ] && echo "sha256:$(sha256sum <"$f" | cut -d' ' -f1)" || echo absent; }
reset() { rm -rf "$REG"; mkdir -p "$REG"; : >"$STUBLOG"; : >"$OX_PROGRESS"; unset STUB_FAIL_LIST STUB_FAIL_COPY STUB_LOSE_ACK STUB_MIRROR_RECOMPRESS; }
prepare() { # <image-id> <stage>  -> sets rc, out
    rc=0; out=$(OX_VERSION=$V OX_IMAGE_ID=$1 OX_STAGE_TAG=$2 "$script" prepare 2>"$tmp/err") || rc=$?
}
promote() { # <digest>
    rc=0; OX_VERSION=$V OX_DIGEST=$1 OX_TAGS=$TAGS "$script" promote 2>"$tmp/err" || rc=$?
}
val() { sed -n "s/^$1=//p" <<<"$out"; }
writes() { grep -c '^skopeo copy\|^podman push' "$STUBLOG" || true; }

# 1. First publish: stage only, no public tag; then promote.
reset
prepare "$ID1" stage-1-1
d1=$(val digest)
if [ $rc -eq 0 ] && [ "$(val mode)" = fresh ] && [ "$(tagd $G stage-1-1)" = "$d1" ] \
   && [ "$(tagd $H stage-1-1)" = "$d1" ] && [ "$(tagd $G $V)" = absent ] && [ "$(tagd $G $SHA)" = absent ]; then
    ok "fresh prepare stages one digest in both registries, no public tag"
else bad "fresh prepare: rc=$rc $out $(cat "$tmp/err")"; fi
grep -q "copy .*$G@$d1 .*$H:stage-1-1" "$STUBLOG" && ok "mirror is a digest copy from GHCR, not a second push" || bad "mirror not copied from GHCR digest"
[ "$(grep -c '^podman push' "$STUBLOG")" -eq 1 ] && ok "exactly one podman push" || bad "podman push count"
: >"$STUBLOG"
promote "$d1"
order=$(grep '^skopeo copy' "$STUBLOG" | sed -E 's/.*docker:\/\/([^ ]+)$/\1/' | paste -sd' ')
want="$G:$V $H:$V $G:$SHA $H:$SHA $G:v1.0 $H:v1.0 $G:latest $H:latest"
[ $rc -eq 0 ] && [ "$order" = "$want" ] && ok "promote order: version both, aliases, latest last" || bad "promote order rc=$rc: $order"
grep -q "skopeo copy .*docker://$G@$d1 docker://$G:latest" "$STUBLOG" && ok "promotion copies by digest within the registry" || bad "promotion not by digest"

# 2. Digest mismatch before promotion: nothing public moves; retry is fresh.
reset
rc=0; out=$(STUB_MIRROR_RECOMPRESS=1 OX_VERSION=$V OX_IMAGE_ID=$ID1 OX_STAGE_TAG=stage-2-1 "$script" prepare 2>"$tmp/err") || rc=$?
[ $rc -ne 0 ] && [ "$(tagd $G $V)$(tagd $H $V)" = absentabsent ] && grep -q 'Docker Hub stage-2-1 is' "$tmp/err" \
    && ok "mirror digest mismatch stops before any public tag" || bad "mismatch not caught: rc=$rc"
grep -q '^FAILED: ' "$OX_PROGRESS" && ok "progress log records the failure" || bad "no FAILED line"
prepare "$ID2" stage-2-2
d2=$(val digest)
[ $rc -eq 0 ] && [ "$(val mode)" = fresh ] && promote "$d2" && [ $rc -eq 0 ] && [ "$(tagd $H $V)" = "$d2" ] \
    && ok "retry after mismatch publishes a fresh build (leftover stage does not block)" || bad "retry after mismatch rc=$rc $(cat "$tmp/err")"

# A stale unsigned sha- alias from an earlier attempt must not block.
reset
mkdir -p "$REG/$G/tags" "$REG/$G/m"; echo stale >"$REG/$G/tags/$SHA"; cp "$REG/$G/tags/$SHA" "$REG/$G/m/$(tagd $G $SHA)"
prepare "$ID1" stage-3-1; d=$(val digest)
promote "$d"
[ $rc -eq 0 ] && [ "$(tagd $G $SHA)" = "$d" ] && ok "stale sha- alias is moved, never blocks a retry" || bad "stale sha alias rc=$rc $(cat "$tmp/err")"

# 3. Failure partway through promotion, then retry (rebuilt image ID2).
for case in "fail:$H:$V" "fail:$G:latest" "lostack:$G:$V" "lostack:$H:latest"; do
    kind="${case%%:*}" target="${case#*:}"
    reset
    prepare "$ID1" stage-4-1; d1=$(val digest)
    if [ "$kind" = fail ]; then export STUB_FAIL_COPY="$target"; else export STUB_LOSE_ACK="$target"; fi
    promote "$d1"
    unset STUB_FAIL_COPY STUB_LOSE_ACK
    [ $rc -ne 0 ] || { bad "$case: promote did not fail"; continue; }
    if [ "$target" = "$G:latest" ] || [ "$target" = "$H:latest" ]; then
        [ "$(tagd $G $V)$(tagd $H $V)" = "$d1$d1" ] || bad "$case: versions not both done before latest"
    fi
    # Retry: a rebuild (ID2) must lock to the public digest, not push.
    : >"$STUBLOG"
    prepare "$ID2" stage-4-2
    if [ "$(tagd $G $V)$(tagd $H $V)" = absentabsent ]; then
        [ $rc -eq 0 ] && [ "$(val mode)" = fresh ] || bad "$case: retry with no public version should be fresh"
        d_retry=$(val digest)
    else
        if [ $rc -eq 0 ] && [ "$(val mode)" = locked ] && [ "$(val digest)" = "$d1" ] && ! grep -q '^podman push' "$STUBLOG"; then
            ok "$case: retry locks to the already public digest, pushes nothing"
        else bad "$case: retry not locked rc=$rc $out $(cat "$tmp/err")"; continue; fi
        d_retry=$d1
    fi
    promote "$d_retry"
    all=ok
    for img in $G $H; do for t in $TAGS; do [ "$(tagd "$img" "$t")" = "$d_retry" ] || all=bad; done; done
    [ $rc -eq 0 ] && [ $all = ok ] && ok "$case: retry completes every tag in both registries" || bad "$case: retry incomplete rc=$rc"
done

# 4. Existing version tag never moves.
reset
prepare "$ID1" stage-5-1; d1=$(val digest); promote "$d1"
prepare "$ID2" stage-5-2   # locked
mkdir -p "$REG/$G/m"; echo other >"$REG/$G/m/x"; d_other="sha256:$(sha256sum <"$REG/$G/m/x" | cut -d' ' -f1)"; mv "$REG/$G/m/x" "$REG/$G/m/$d_other"
mkdir -p "$REG/$H/m"; cp "$REG/$G/m/$d_other" "$REG/$H/m/$d_other"
: >"$STUBLOG"
promote "$d_other"
[ $rc -ne 0 ] && [ "$(tagd $G $V)" = "$d1" ] && grep -q 'refusing to move existing' "$tmp/err" && [ "$(writes)" -eq 0 ] \
    && ok "promote refuses to move an existing version tag, writes nothing" || bad "version moved rc=$rc"
# Version split across registries with different digests: stop.
cp "$REG/$G/m/$d_other" "$REG/$H/tags/$V"
prepare "$ID2" stage-5-3
[ $rc -ne 0 ] && grep -q 'differs between registries' "$tmp/err" && ok "conflicting version digests stop prepare" || bad "conflict not caught rc=$rc"

# 5. Listing failure is never "absent" (would allow a fresh push over v1.0.0).
reset
prepare "$ID1" stage-6-1; d1=$(val digest); promote "$d1"
: >"$STUBLOG"
rc=0; STUB_FAIL_LIST=$H OX_VERSION=$V OX_IMAGE_ID=$ID2 OX_STAGE_TAG=stage-6-2 "$script" prepare >/dev/null 2>"$tmp/err" || rc=$?
[ $rc -ne 0 ] && [ "$(writes)" -eq 0 ] && ok "list-tags failure stops prepare with no writes" || bad "list failure tolerated rc=$rc"
rc=0; STUB_FAIL_LIST=$G OX_VERSION=$V OX_DIGEST=$d1 OX_TAGS=$TAGS "$script" promote 2>"$tmp/err" || rc=$?
[ $rc -ne 0 ] && ok "list-tags failure stops promote" || bad "promote tolerated list failure"
# Locked digest missing from a registry: stop, recover by hand.
reset
prepare "$ID1" stage-7-1; d1=$(val digest); promote "$d1"
rm -f "$REG/$H/m/$d1"
prepare "$ID2" stage-7-2
[ $rc -ne 0 ] && grep -q 'is not in' "$tmp/err" && ok "locked digest missing in a registry stops" || bad "missing locked digest rc=$rc"
# Promote refuses when a registry lacks the digest (no tag moves).
reset
prepare "$ID1" stage-8-1; d1=$(val digest); rm -f "$REG/$H/m/$d1"; : >"$STUBLOG"
promote "$d1"
[ $rc -ne 0 ] && [ "$(writes)" -eq 0 ] && ok "promote with digest missing in a registry moves nothing" || bad "promote moved tags rc=$rc"
# Stage tags are never reused.
reset
prepare "$ID1" stage-9-1
rc=0; OX_VERSION="" OX_IMAGE_ID=$ID1 OX_STAGE_TAG=stage-9-1 "$script" prepare >/dev/null 2>"$tmp/err" || rc=$?
[ $rc -ne 0 ] && grep -q 'never reused' "$tmp/err" && ok "existing stage tag is refused" || bad "stage reuse rc=$rc"
# Main dispatch (no version): aliases move, latest last.
reset
rc=0; out=$(OX_VERSION="" OX_IMAGE_ID=$ID1 OX_STAGE_TAG=stage-10-1 "$script" prepare 2>"$tmp/err") || rc=$?
d1=$(val digest); : >"$STUBLOG"
rc=0; OX_VERSION="" OX_DIGEST=$d1 OX_TAGS="main latest $SHA" "$script" promote 2>"$tmp/err" || rc=$?
last=$(grep '^skopeo copy' "$STUBLOG" | tail -n 2 | sed -E 's/.*:([^:]+)$/\1/' | paste -sd' ')
[ $rc -eq 0 ] && [ "$last" = "latest latest" ] && ok "main dispatch moves latest last" || bad "main dispatch order rc=$rc $last"

# 6. auth-alias: adds the index key cosign reads, keeps docker.io, prints no secret.
printf '{"auths":{"docker.io":{"auth":"c2VjcmV0"},"ghcr.io":{"auth":"eA=="}}}\n' >"$OX_AUTHFILE"
out=$("$script" auth-alias 2>&1)
if jq -e '.auths["https://index.docker.io/v1/"].auth == "c2VjcmV0" and .auths["docker.io"].auth == "c2VjcmV0"' "$OX_AUTHFILE" >/dev/null \
   && ! grep -q c2VjcmV0 <<<"$out" && [ "$(stat -c %a "$OX_AUTHFILE")" = 600 ]; then
    ok "auth-alias adds index.docker.io key, keeps docker.io, 0600, no secret printed"
else bad "auth-alias: $out"; fi
"$script" auth-alias 2>/dev/null && ok "auth-alias is idempotent" || bad "auth-alias not idempotent"
printf '{"auths":{}}\n' >"$OX_AUTHFILE"
"$script" auth-alias 2>/dev/null && bad "auth-alias without docker.io login passed" || ok "auth-alias fails without a docker.io login"

echo "publish-registry: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
