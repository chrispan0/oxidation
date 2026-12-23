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
#   prepare     Preflight both registries, then either:
#               locked: the full version tag OX_VERSION already exists
#                 in GHCR or Docker Hub. Its digest is the release; the
#                 run must not push, sign, or attest anything new. Both
#                 registries must hold that digest, and any two version
#                 digests must agree.
#               fresh: push OX_IMAGE_ID once to GHCR as OX_STAGE_TAG
#                 (stage-<run_id>-<run_attempt>, never reused), copy that
#                 exact digest to Docker Hub with --preserve-digests, and
#                 read both back. No public alias moves.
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
# Tag listing failures stop the run; they are never read as "absent".
# The only exception is a repository that does not exist yet
# (NAME_UNKNOWN) during prepare, which is the first publish.
set -euo pipefail

auth="${OX_AUTHFILE:-$HOME/.docker/config.json}"
progress="${OX_PROGRESS:-/dev/null}"
digest_re='^sha256:[0-9a-f]{64}$'
index_key='https://index.docker.io/v1/'

note() { printf '%s\n' "$*" >>"$progress"; echo "$*" >&2; }
die() { printf 'FAILED: %s\n' "$*" >>"$progress"; echo "publish-registry: ERROR: $*" >&2; exit 1; }

# list_tags <image> [allow_missing] -> one tag per line.
list_tags() {
    local err out rc=0
    err="$(mktemp)"
    out="$(skopeo list-tags --authfile "$auth" "docker://$1" 2>"$err")" || rc=$?
    if [ "$rc" -ne 0 ]; then
        if [ "${2:-}" = allow_missing ] \
            && grep -qiE 'name unknown|NAME_UNKNOWN|repository name not known' "$err"; then
            rm -f "$err"
            return 0
        fi
        sed 's/^/  skopeo: /' "$err" >&2
        rm -f "$err"
        die "cannot list tags of $1; refusing to treat that as 'tag absent'"
    fi
    rm -f "$err"
    jq -r '.Tags[]?' <<<"$out"
}

has_tag() { grep -Fqx -- "$2" <<<"$1"; }

# digest_of <image:tag|image@digest> -> sha256 of the exact raw manifest.
digest_of() {
    local sum
    sum="$(skopeo inspect --raw --authfile "$auth" "docker://$1" | sha256sum)" \
        || die "cannot read manifest of $1"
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

cmd_prepare() {
    need OX_GHCR; need OX_HUB
    local version="${OX_VERSION:-}" g_tags h_tags locked="" img tags d
    g_tags="$(list_tags "$OX_GHCR" allow_missing)" || exit 1
    h_tags="$(list_tags "$OX_HUB" allow_missing)" || exit 1

    if [ -n "$version" ]; then
        for img in "$OX_GHCR" "$OX_HUB"; do
            if [ "$img" = "$OX_GHCR" ]; then tags="$g_tags"; else tags="$h_tags"; fi
            has_tag "$tags" "$version" || continue
            d="$(digest_of "$img:$version")" || exit 1
            note "found: $img:$version -> $d"
            if [ -z "$locked" ]; then
                locked="$d"
            elif [ "$d" != "$locked" ]; then
                die "version $version differs between registries ($locked vs $d); fix by hand, never by retry"
            fi
        done
    fi

    if [ -n "$locked" ]; then
        for img in "$OX_GHCR" "$OX_HUB"; do
            d="$(digest_of "$img@$locked")" || die "locked digest $locked is not in $img; recover by hand"
            [ "$d" = "$locked" ] || die "$img@$locked read back as $d"
        done
        note "mode: locked to $locked ($version already public); nothing new is pushed or signed"
        emit "mode=locked"
        emit "digest=$locked"
        return 0
    fi

    need OX_IMAGE_ID; need OX_STAGE_TAG
    [[ $OX_IMAGE_ID =~ ^[0-9a-f]{64}$ ]] || die "OX_IMAGE_ID is not a 64-hex image ID"
    [[ $OX_STAGE_TAG =~ ^stage-[0-9]+-[0-9]+$ ]] || die "OX_STAGE_TAG is not stage-<run_id>-<attempt>"
    local stage="$OX_STAGE_TAG" df digest got
    has_tag "$g_tags" "$stage" && die "$OX_GHCR:$stage already exists; stage tags are never reused"
    has_tag "$h_tags" "$stage" && die "$OX_HUB:$stage already exists; stage tags are never reused"

    df="$(mktemp)"
    note "attempted: push $OX_GHCR:$stage (image ID $OX_IMAGE_ID)"
    podman tag "$OX_IMAGE_ID" "$OX_GHCR:$stage"
    podman push --authfile "$auth" --digestfile "$df" "$OX_GHCR:$stage" >&2 \
        || { rm -f "$df"; die "push of $OX_GHCR:$stage failed"; }
    digest="$(cat "$df")"; rm -f "$df"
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
    emit "mode=fresh"
    emit "digest=$digest"
}

promote_one() { # <image> <tag> <immutable 0|1>
    local img="$1" tag="$2" immutable="$3" tags cur="" got
    tags="$(list_tags "$img")" || exit 1
    if has_tag "$tags" "$tag"; then
        cur="$(digest_of "$img:$tag")" || exit 1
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
            latest) last+=("$t") ;;
            stage-*) die "stage tags are never promoted" ;;
            *) middle+=("$t") ;;
        esac
    done
    if [ -n "$version" ]; then
        has_tag "$(tr ' ' '\n' <<<"$OX_TAGS")" "$version" || die "OX_TAGS lacks version $version"
    fi
    # Both registries must already hold the verified digest.
    for img in "$OX_GHCR" "$OX_HUB"; do
        d="$(digest_of "$img@$OX_DIGEST")" || die "$img does not hold $OX_DIGEST; no tag moved"
        [ "$d" = "$OX_DIGEST" ] || die "$img@$OX_DIGEST reads back $d; no tag moved"
    done
    if [ -n "$version" ]; then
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
    -h|--help) sed -n '2,37p' "$0" | sed 's/^# \{0,1\}//' ;;
    *) echo "usage: $0 auth-alias|prepare|promote" >&2; exit 2 ;;
esac
