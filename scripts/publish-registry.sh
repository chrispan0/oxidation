#!/usr/bin/env bash
# Registry state machine for .github/workflows/publish.yml.
#
# Extracted from inline YAML so the dangerous parts of a publish (what
# gets pushed, which tags may move, in which order) are tested with
# stub registry tools (tests/publish-registry.sh). Signing, SBOM
# attestation, provenance and verification stay in the workflow.
#
# Subcommands (inputs are OX_* environment variables):
#   auth-alias  Copy the "docker.io" entry of the auth file to the
#               "https://index.docker.io/v1/" key if that key is absent.
#               podman/skopeo read "docker.io"; cosign's pinned
#               go-containerregistry keychain reads only the index URL.
#               Never prints credentials.
#   prepare     Stage OX_IMAGE_ID once to GHCR under OX_STAGE_TAG
#               (stage-<run_id>-<run_attempt>), copy that exact digest
#               to Docker Hub and check both readbacks. Then either:
#               locked: the full version tag OX_VERSION already exists
#                 in GHCR or Docker Hub. Both must hold its digest.
#                 Ignore the rebuild and never sign or attest again.
#               fresh: use the staged digest for signing and attestation.
#               Prints mode= and digest= (also to $GITHUB_OUTPUT).
#   promote     Point OX_TAGS at OX_DIGEST inside each registry by digest
#               (skopeo copy --preserve-digests image@digest image:tag),
#               reading every tag back. Order: the full version in both
#               registries, then other aliases in both, latest last.
#               An existing full version tag never moves; an alias
#               already at the digest is skipped, so a retry resumes.
#
# Common inputs: OX_GHCR, OX_HUB (image names without tag), OX_AUTHFILE
# (default $HOME/.docker/config.json), OX_PROGRESS (append-only log of
# attempted/confirmed writes for the run summary).
set -efuo pipefail

auth="${OX_AUTHFILE:-$HOME/.docker/config.json}"
progress="${OX_PROGRESS:-/dev/null}"
digest_re='^sha256:[0-9a-f]{64}$'
index_key='https://index.docker.io/v1/'

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

note() { printf '%s\n' "$*" >>"$progress"; echo "$*" >&2; }
die() { printf 'FAILED: %s\n' "$*" >>"$progress"; echo "publish-registry: ERROR: $*" >&2; exit 1; }

# Read the exact reference, not a possibly incomplete tag list. Only an
# explicit MANIFEST_UNKNOWN for the requested optional tag means absent.
digest_of() {
    local sum
    if ! skopeo inspect --raw --authfile "$auth" "docker://$1" >"$tmpdir/manifest" 2>"$tmpdir/err"; then
        if [ "${2:-}" = optional ] && grep -Fq \
            "reading manifest ${1##*:} in ${1%:*}: manifest unknown" "$tmpdir/err"; then
            return 0
        fi
        die "cannot read manifest of $1; refusing to assume absence"
    fi
    [ -s "$tmpdir/manifest" ] || die "empty manifest for $1"
    sum="$(sha256sum <"$tmpdir/manifest")" || die "cannot hash manifest of $1"
    sum="sha256:${sum%% *}"
    [[ $sum =~ $digest_re ]] || die "bad digest for $1"
    printf '%s\n' "$sum"
}

need() { [ -n "${!1:-}" ] || die "$1 is empty"; }

emit() {
    echo "$1"
    if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1" >>"$GITHUB_OUTPUT"; fi
}

cmd_auth_alias() {
    [ -f "$auth" ] || die "auth file $auth missing"
    if jq -e --arg k "$index_key" '.auths[$k]' "$auth" >/dev/null; then
        echo "auth-alias: $index_key already present" >&2
        return 0
    fi
    jq -e '.auths["docker.io"]' "$auth" >/dev/null || die "no docker.io entry in $auth; log in first"
    local tmp
    tmp="$(umask 077; mktemp "$auth.XXXXXX")"
    jq --arg k "$index_key" '.auths[$k] = .auths["docker.io"]' "$auth" >"$tmp" \
        || { rm -f "$tmp"; die "could not rewrite $auth"; }
    chmod 600 "$tmp"
    mv "$tmp" "$auth"
    echo "auth-alias: added $index_key beside docker.io (values not printed)" >&2
}

# Check both versions before the first public write, even when only
# the mirror has the version or it appeared after prepare.
version_digest() {
    local img d locked=""
    [ -n "${OX_VERSION:-}" ] || return 0
    for img in "$OX_GHCR" "$OX_HUB"; do
        d="$(digest_of "$img:$OX_VERSION" optional)" || exit 1
        [ -n "$d" ] || continue
        note "found: $img:$OX_VERSION -> $d"
        if [ -n "$locked" ] && [ "$d" != "$locked" ]; then
            die "version $OX_VERSION differs between registries ($locked vs $d); fix by hand, never by retry"
        fi
        locked="$d"
    done
    printf '%s\n' "$locked"
}

cmd_prepare() {
    need OX_GHCR; need OX_HUB
    need OX_IMAGE_ID; need OX_STAGE_TAG
    [[ $OX_IMAGE_ID =~ ^[0-9a-f]{64}$ ]] || die "OX_IMAGE_ID is not a 64-hex image ID"
    [[ $OX_STAGE_TAG =~ ^stage-[0-9]+-[0-9]+$ ]] || die "OX_STAGE_TAG is not stage-<run_id>-<attempt>"
    local stage="$OX_STAGE_TAG" digest got locked img

    # An unpublished repository may deny reads. The workflow gives each
    # attempt a unique scratch tag, so no pre-push lookup is needed.
    note "attempted: push $OX_GHCR:$stage (image ID $OX_IMAGE_ID)"
    podman tag "$OX_IMAGE_ID" "$OX_GHCR:$stage"
    podman push --authfile "$auth" --digestfile "$tmpdir/digest" "$OX_GHCR:$stage" >&2 \
        || die "push of $OX_GHCR:$stage failed"
    digest="$(cat "$tmpdir/digest")"
    [[ $digest =~ $digest_re ]] || die "unexpected digest from GHCR push: '$digest'"
    got="$(digest_of "$OX_GHCR:$stage")" || exit 1
    [ "$got" = "$digest" ] || die "GHCR $stage reads back $got, push reported $digest"
    note "confirmed: $OX_GHCR:$stage -> $digest"

    note "attempted: copy $OX_GHCR@$digest -> $OX_HUB:$stage"
    skopeo copy --all --preserve-digests --authfile "$auth" \
        "docker://$OX_GHCR@$digest" "docker://$OX_HUB:$stage" >&2 \
        || die "copy to $OX_HUB:$stage failed"
    got="$(digest_of "$OX_HUB:$stage")" || exit 1
    [ "$got" = "$digest" ] || die "Docker Hub $stage is $got, GHCR is $digest; nothing signed, no alias moved"
    note "confirmed: $OX_HUB:$stage -> $digest"

    locked="$(version_digest)" || exit 1
    if [ -n "$locked" ]; then
        for img in "$OX_GHCR" "$OX_HUB"; do
            got="$(digest_of "$img@$locked")" || die "locked digest $locked is not in $img; recover by hand"
            [ "$got" = "$locked" ] || die "$img@$locked read back as $got"
        done
        note "mode: locked to $locked ($OX_VERSION already public); ignore rebuild $digest and its SBOM"
        digest="$locked"
        emit "mode=locked"
    else
        emit "mode=fresh"
    fi
    emit "digest=$digest"
}

promote_one() { # <image> <tag> <immutable 0|1>
    local img="$1" tag="$2" immutable="$3" cur got
    cur="$(digest_of "$img:$tag" optional)" || exit 1
    if [ -n "$cur" ]; then
        if [ "$cur" = "$OX_DIGEST" ]; then
            note "already: $img:$tag -> $OX_DIGEST"
            return 0
        fi
        [ "$immutable" = 0 ] || die "refusing to move existing $img:$tag from $cur to $OX_DIGEST"
    fi
    note "attempted: $img:$tag -> $OX_DIGEST (was ${cur:-absent})"
    skopeo copy --all --preserve-digests --authfile "$auth" \
        "docker://$img@$OX_DIGEST" "docker://$img:$tag" >&2 \
        || die "copy to $img:$tag failed; its state is unknown, inspect it"
    got="$(digest_of "$img:$tag")" || exit 1
    [ "$got" = "$OX_DIGEST" ] || die "$img:$tag reads back $got, expected $OX_DIGEST"
    note "confirmed: $img:$tag -> $OX_DIGEST"
}

cmd_promote() {
    need OX_GHCR; need OX_HUB; need OX_DIGEST; need OX_TAGS
    [[ $OX_DIGEST =~ $digest_re ]] || die "OX_DIGEST is not sha256:<64 hex>"
    local version="${OX_VERSION:-}" img tag d middle=() last=() t
    for t in $OX_TAGS; do
        [[ $t =~ ^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$ ]] || die "bad tag '$t'"
        case "$t" in
            "$version") ;;
            v*.*.*) die "unexpected version $t; refusing to treat it as a mutable alias" ;;
            latest) last+=("$t") ;;
            stage-*) die "stage tags are never promoted" ;;
            *) middle+=("$t") ;;
        esac
    done
    if [ -n "$version" ]; then
        [[ " $OX_TAGS " == *" $version "* ]] || die "OX_TAGS lacks version $version"
    fi
    # Both registries must already hold the verified digest.
    for img in "$OX_GHCR" "$OX_HUB"; do
        d="$(digest_of "$img@$OX_DIGEST")" || die "$img does not hold $OX_DIGEST; no tag moved"
        [ "$d" = "$OX_DIGEST" ] || die "$img@$OX_DIGEST reads back $d; no tag moved"
    done
    if [ -n "$version" ]; then
        d="$(version_digest)" || exit 1
        [ -z "$d" ] || [ "$d" = "$OX_DIGEST" ] || die "refusing to move existing $version from $d to $OX_DIGEST"
        for img in "$OX_GHCR" "$OX_HUB"; do promote_one "$img" "$version" 1; done
    fi
    for tag in "${middle[@]}"; do
        for img in "$OX_GHCR" "$OX_HUB"; do promote_one "$img" "$tag" 0; done
    done
    for tag in "${last[@]}"; do
        for img in "$OX_GHCR" "$OX_HUB"; do promote_one "$img" "$tag" 0; done
    done
    note "promote: all tags confirmed in both registries"
}

case "${1:-}" in
    auth-alias) cmd_auth_alias ;;
    prepare) cmd_prepare ;;
    promote) cmd_promote ;;
    -h|--help) sed -n '2,/^set -/{ /^set -/d; s/^# \{0,1\}//; p; }' "$0" ;;
    *) echo "usage: $0 auth-alias|prepare|promote" >&2; exit 2 ;;
esac
