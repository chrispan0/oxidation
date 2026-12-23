#!/usr/bin/env bash
# Tests for scripts/publish-registry.sh against stub podman/skopeo that
# keep a fake registry in a temp directory. No network, no real
# registry, no credentials.
#
# Covered: first publish, digest mismatch before promotion, failure
# partway through promotion, retry after each, refusing to move an
# existing version tag, read failure is not "absent", ordering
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
export GITHUB_OUTPUT="$tmp/output"
mkdir -p "$tmp/bin"

# Fake registry: $REG/<image path>/tags/<tag> holds the manifest text;
# $REG/<image path>/m/<digest> holds every manifest the repo has.
# Fault injection:
#   STUB_FAIL_PUSH=<image:tag>    GHCR push fails
#   STUB_FAIL_READ=<image:tag>    inspect fails even if the tag exists
#   STUB_FAIL_COPY=<image:tag>    copy to that destination fails
#   STUB_LOSE_ACK=<image:tag>     copy writes, then reports failure
#   STUB_MIRROR_RECOMPRESS=1      copy to a new repo changes the manifest
cat >"$tmp/bin/skopeo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "skopeo $*" >>"$STUBLOG"
if [ "$1" = copy ]; then
    [[ " $* " == *' --preserve-digests '* ]] || exit 98
fi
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
  inspect)
    [ "$1" = --raw ] || exit 98
    shift
    d="$(dir "$1")"; r="$(ref "$1")"
    if [ ! -d "$d/tags" ]; then
        case "$1" in *ghcr.io/*) echo '403 Forbidden' >&2 ;; *) echo 'access denied' >&2 ;; esac
        exit 1
    fi
    [ "${STUB_FAIL_READ:-}" != "${1#docker://}" ] || { echo "${STUB_ERROR:-403 Forbidden}" >&2; exit 1; }
    case "$r" in
      :*) f="$d/tags/${r#:}" ;;
      @*) f="$d/m/${r#@}" ;;
    esac
    [ -f "$f" ] || { echo "reading manifest ${r:1} in ${d#"$REG/"}: manifest unknown" >&2; exit 1; }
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
    [ "${STUB_FAIL_PUSH:-}" != "$ref" ] || exit 125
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
reset() { rm -rf "$REG"; mkdir -p "$REG"; : >"$STUBLOG"; : >"$OX_PROGRESS"; unset STUB_FAIL_READ STUB_FAIL_COPY STUB_LOSE_ACK STUB_MIRROR_RECOMPRESS; }
prepare() { # <image-id> <stage>  -> sets rc, out
    : >"$GITHUB_OUTPUT"
    rc=0; out=$(OX_VERSION=$V OX_IMAGE_ID=$1 OX_STAGE_TAG=$2 "$script" prepare 2>"$tmp/err") || rc=$?
}
promote() { # <digest>
    rc=0; OX_VERSION=$V OX_DIGEST=$1 OX_TAGS=$TAGS "$script" promote 2>"$tmp/err" || rc=$?
}
val() { sed -n "s/^$1=//p" <<<"$out"; }
writes() { grep -c '^skopeo copy\|^podman push' "$STUBLOG" || true; }

# 1. Unpublished repositories deny reads. Stage before resolving tags.
reset
prepare "$ID1" stage-1-1
d1=$(val digest)
if [ $rc -eq 0 ] && [ "$(val mode)" = fresh ] && [ "$(tagd $G stage-1-1)" = "$d1" ] \
   && [ "$(tagd $H stage-1-1)" = "$d1" ] && [ "$(tagd $G $V)" = absent ] && [ "$(tagd $G $SHA)" = absent ] \
   && [ "$(cat "$GITHUB_OUTPUT")" = "$(printf 'mode=fresh\ndigest=%s' "$d1")" ]; then
    ok "fresh prepare stages one digest in both registries, no public tag"
else bad "fresh prepare: rc=$rc $out $(cat "$tmp/err")"; fi
grep -q "copy .*$G@$d1 .*$H:stage-1-1" "$STUBLOG" && ok "mirror is a digest copy from GHCR, not a second push" || bad "mirror not copied from GHCR digest"
[ "$(grep -c '^podman push' "$STUBLOG")" -eq 1 ] && ok "exactly one podman push" || bad "podman push count"
: >"$STUBLOG"
promote "$d1"
order=$(grep '^skopeo copy' "$STUBLOG" | sed -E 's/.*docker:\/\/([^ ]+)$/\1/' | paste -sd' ')
want="$G:$V $H:$V $G:$SHA $H:$SHA $G:v1.0 $H:v1.0 $G:latest $H:latest"
[ $rc -eq 0 ] && [ "$order" = "$want" ] && ok "promote order: version both, aliases, latest last" || bad "promote order rc=$rc: $order"
[ "$(grep -c "^skopeo copy .*docker://\(.*\)@$d1 docker://\1:" "$STUBLOG")" -eq 8 ] && ok "every promotion copies by digest within the registry" || bad "promotion not by digest"
: >"$STUBLOG"; promote "$d1"
[ $rc -eq 0 ] && [ "$(writes)" -eq 0 ] && ok "repeat promote writes nothing" || bad "repeat promotion"

# 2. Digest mismatch before promotion: nothing public moves; retry is fresh.
reset
STUB_MIRROR_RECOMPRESS=1 prepare "$ID1" stage-2-1
[ $rc -ne 0 ] && [ ! -s "$GITHUB_OUTPUT" ] && [ "$(tagd $G $V)$(tagd $H $V)" = absentabsent ] && grep -q 'Docker Hub stage-2-1 is' "$tmp/err" \
    && ok "mirror digest mismatch stops before any public tag" || bad "mismatch not caught: rc=$rc"
grep -q '^FAILED: ' "$OX_PROGRESS" && ok "progress log records the failure" || bad "no FAILED line"
prepare "$ID2" stage-2-2
d2=$(val digest)
[ $rc -eq 0 ] && [ "$(val mode)" = fresh ] && promote "$d2" && [ $rc -eq 0 ] && [ "$(tagd $H $V)" = "$d2" ] \
    && ok "retry after mismatch publishes a fresh build (leftover stage does not block)" || bad "retry after mismatch rc=$rc $(cat "$tmp/err")"

reset
STUB_FAIL_PUSH="$G:stage-2-1" prepare "$ID1" stage-2-1
[ $rc -ne 0 ] && [ ! -s "$GITHUB_OUTPUT" ] && [ "$(writes)" -eq 1 ] && ok "GHCR push failure stops before mirror" || bad "failed push continued"
STUB_FAIL_COPY="$H:stage-2-2" prepare "$ID1" stage-2-2
[ $rc -ne 0 ] && [ ! -s "$GITHUB_OUTPUT" ] && [ "$(tagd $G $V)$(tagd $H $V)" = absentabsent ] \
    && ok "stage copy failure leaves no release" || bad "failed mirror continued"
prepare "$ID2" stage-2-3
[ $rc -eq 0 ] && [ "$(val mode)" = fresh ] && [ "$(val digest)" = "$d2" ] && ok "retry after stage failure is fresh" || bad "failed stage retry"

# A stale unsigned sha- alias from an earlier attempt must not block.
reset
mkdir -p "$REG/$G/tags" "$REG/$G/m"; echo stale >"$REG/$G/tags/$SHA"; cp "$REG/$G/tags/$SHA" "$REG/$G/m/$(tagd $G $SHA)"
prepare "$ID1" stage-3-1; d=$(val digest)
promote "$d"
[ $rc -eq 0 ] && [ "$(tagd $G $SHA)" = "$d" ] && ok "stale sha- alias is moved, never blocks a retry" || bad "stale sha alias rc=$rc $(cat "$tmp/err")"

# 3. Failure partway through promotion, then retry (rebuilt image ID2).
for case in "fail:$G:$V" "fail:$H:$V" "fail:$G:$SHA" "fail:$H:$SHA" "fail:$G:v1.0" "fail:$H:v1.0" \
            "fail:$G:latest" "fail:$H:latest" "lostack:$G:$V" "lostack:$H:latest"; do
    kind="${case%%:*}" target="${case#*:}"
    reset
    prepare "$ID1" stage-4-1; d1=$(val digest)
    if [ "$kind" = fail ]; then export STUB_FAIL_COPY="$target"; else export STUB_LOSE_ACK="$target"; fi
    promote "$d1"
    unset STUB_FAIL_COPY STUB_LOSE_ACK
    [ $rc -ne 0 ] || { bad "$case: promote did not fail"; continue; }
    if [ "$case" = "fail:$H:$V" ]; then
        : >"$STUBLOG"
        report=$(STUB_FAIL_READ="$H:latest" OX_TAGS="$TAGS" OX_STAGE_TAG=stage-4-1 "$script" report)
        grep -Fq "| $V | $d1 | absent | **REGISTRIES DISAGREE**" <<<"$report" \
            && ok "summary calls out the split release" || bad "missing split in summary"
        grep -Fq '| latest | absent | unknown |' <<<"$report" && [ "$(writes)" -eq 0 ] \
            && ok "read-only summary distinguishes unknown from absent" || bad "unreadable tag in summary"
    fi
    if [ "$target" = "$G:latest" ] || [ "$target" = "$H:latest" ]; then
        [ "$(tagd $G $V)$(tagd $H $V)" = "$d1$d1" ] || bad "$case: versions not both done before latest"
    fi
    # Retry stages ID2, but never selects it if either version is public.
    : >"$STUBLOG"
    prepare "$ID2" stage-4-2
    if [ "$(tagd $G $V)$(tagd $H $V)" = absentabsent ]; then
        d_retry=$(val digest)
        [ $rc -eq 0 ] && [ "$(val mode)" = fresh ] && [ "$d_retry" != "$d1" ] || bad "$case: retry with no public version should be fresh"
    else
        if [ $rc -eq 0 ] && [ "$(cat "$GITHUB_OUTPUT")" = "$(printf 'mode=locked\ndigest=%s' "$d1")" ] && [ "$(tagd $G stage-4-2)" != "$d1" ]; then
            ok "$case: retry locks to the already public digest, not the rebuild"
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
rc=0; OX_VERSION="" OX_DIGEST=$d_other OX_TAGS=$TAGS "$script" promote 2>"$tmp/err" || rc=$?
[ $rc -ne 0 ] && [ "$(writes)" -eq 0 ] && ok "missing version input cannot turn a release into an alias" || bad "unguarded version"
# Version split across registries with different digests: stop.
cp "$REG/$G/m/$d_other" "$REG/$H/tags/$V"
prepare "$ID2" stage-5-3
[ $rc -ne 0 ] && grep -q 'differs between registries' "$tmp/err" && ok "conflicting version digests stop prepare" || bad "conflict not caught rc=$rc"

# 5. A Hub-only version locks either registry, even if it appeared after prepare.
reset
prepare "$ID1" stage-6-1; d1=$(val digest)
prepare "$ID2" stage-6-2; d2=$(val digest)
cp "$REG/$H/m/$d1" "$REG/$H/tags/$V"
: >"$STUBLOG"; promote "$d2"
[ $rc -ne 0 ] && [ "$(writes)" -eq 0 ] && ok "Hub version conflict stops before writing GHCR" || bad "missed Hub-only conflict"
prepare "$ID2" stage-6-3
[ $rc -eq 0 ] && [ "$(val mode)" = locked ] && [ "$(val digest)" = "$d1" ] && ok "Hub-only version locks prepare" || bad "missed Hub lock"
attempt=3
for error in '403 Forbidden' 'access denied' 'name unknown' 'dial tcp: i/o timeout'; do
    attempt=$((attempt + 1))
    STUB_FAIL_READ="$H:$V" STUB_ERROR="$error" prepare "$ID2" "stage-6-$attempt"
    [ $rc -ne 0 ] && [ ! -s "$GITHUB_OUTPUT" ] && ok "$error stops prepare, no digest emitted" || bad "$error treated as absent"
    : >"$STUBLOG"; STUB_FAIL_READ="$H:$V" STUB_ERROR="$error" promote "$d2"
    [ $rc -ne 0 ] && [ "$(writes)" -eq 0 ] && ok "$error stops promote before any write" || bad "$error allowed a write"
done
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
# Only run/attempt scratch tags are allowed before verification.
reset
prepare "$ID1" latest
[ $rc -ne 0 ] && [ "$(writes)" -eq 0 ] && ok "cannot stage under a public alias" || bad "public stage allowed"
# A prerelease gets the same immutable lock but no minor or latest.
V=v1.0.0-rc.1 TAGS="v1.0.0-rc.1 $SHA"
prepare "$ID1" stage-9-1; d1=$(val digest); promote "$d1"
prepare "$ID2" stage-9-2
[ $rc -eq 0 ] && [ "$(val mode)" = locked ] && [ "$(val digest)" = "$d1" ] \
    && [ "$(tagd $H latest)" = absent ] && ok "prerelease locks without latest" || bad "prerelease retry"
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
printf '{"auths":{"docker.io":{"auth":"bmV3"},"https://index.docker.io/v1/":{"auth":"b2xk"}}}\n' >"$OX_AUTHFILE"
out=$("$script" auth-alias 2>&1)
jq -e '.auths["https://index.docker.io/v1/"].auth == "bmV3"' "$OX_AUTHFILE" >/dev/null && ! grep -Eq 'bmV3|b2xk' <<<"$out" \
    && ok "a stale index key is refreshed from the new login" || bad "stale index credentials"
printf '{"auths":{}}\n' >"$OX_AUTHFILE"
"$script" auth-alias 2>/dev/null && bad "auth-alias without docker.io login passed" || ok "auth-alias fails without a docker.io login"

echo "publish-registry: $pass pass, $fail fail"
[ "$fail" -eq 0 ]
