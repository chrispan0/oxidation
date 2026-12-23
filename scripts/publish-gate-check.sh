#!/usr/bin/env bash
# Publish gate for .github/workflows/publish.yml (GHCR + cosign + SBOM).
#
# Extracted from inline workflow YAML so the publish/dry-run decision
# and the tag computation are unit-tested (tests/publish-gate-check.sh)
# instead of only exercised during a real release. This script never
# pushes, signs, or logs in anywhere: it only resolves the decision.
#
# Inputs (environment, mirroring the workflow):
#   OX_EVENT      github.event_name (workflow_dispatch, push, ...)
#   OX_DRY_INPUT  inputs.dry_run as a string; only exact "false"
#                 publishes on dispatch (fail-closed, wave 8)
#   OX_REPO       github.repository
#   OX_REF        github.ref (refs/heads/main, refs/tags/vX.Y.Z, ...)
#   OX_SHA        github.sha (40 hex, resolved to a commit)
#
# Outputs: publish=, tags=, reason= lines on stdout, appended to
# $GITHUB_OUTPUT when set. Exit 1 = refuse before building anything.
# Exit 2 = usage.
#
# Rules:
# - Forks and pull requests are always dry.
# - Tag pushes publish only for vX.Y.Z or vX.Y.Z-<prerelease>. A v*
#   tag that is not a release version (vfoo, v1, v1.2) fails loudly
#   instead of publishing a garbage tag set under a signed identity.
# - Dispatch with dry_run=false publishes only from main or a valid
#   release tag. A branch dispatch that asks to publish is refused,
#   not silently downgraded: an operator who unchecked dry_run must
#   not walk away believing a branch build was (or was not) pushed.
#   Dry-run dispatch stays allowed from any branch.
# - latest moves only on main or a stable (non-prerelease) tag.
# - publish=true requires a clean tracked tree at the OX_SHA commit,
#   reachable from refs/remotes/origin/main (checkout fetch-depth: 0).
#   For tag publishes, OX_REF must also resolve to that same commit,
#   for both lightweight and annotated tags. If any check fails, the
#   gate refuses to publish.
# - Raw input never reaches reason= (a newline in it could append a
#   second publish= line to $GITHUB_OUTPUT).
set -euo pipefail

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    sed -n '2,38p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
fi
[ $# -eq 0 ] || { echo "publish-gate-check: no arguments; inputs are OX_* env" >&2; exit 2; }

event="${OX_EVENT:-}"
dry_input="${OX_DRY_INPUT:-}"
repo="${OX_REPO:-}"
ref="${OX_REF:-}"
sha="${OX_SHA:-}"

refuse() { echo "publish-gate-check: REFUSED: $*" >&2; exit 1; }

[[ $sha =~ ^[0-9a-f]{40}$ ]] || refuse "OX_SHA is not a 40-hex commit sha: '$sha'"
[ -n "$event" ] || refuse "OX_EVENT is empty"
case "$event" in *[!A-Za-z0-9_-]*) refuse "OX_EVENT has unexpected characters" ;; esac
case "$ref" in *$'\n'*|*$'\r'*) refuse "OX_REF contains a newline" ;; esac
[ -n "$ref" ] || refuse "OX_REF is empty"

# Release tag shape: vX.Y.Z, optional -prerelease with dot-separated
# alphanumeric/hyphen identifiers (no empty identifier, no build
# metadata: '+' is not a valid OCI tag character anyway).
is_release_tag() {
    [[ $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]]
}

version=""
case "$ref" in
    refs/tags/*)
        version="${ref#refs/tags/}"
        is_release_tag "$version" || refuse \
            "tag '$version' is not vX.Y.Z[-prerelease]; refusing to build a publish decision for it"
        ;;
esac

publish=false
reason="dry run (default)"
if [ "$repo" != "chrispan0/oxidation" ]; then
    reason="forced dry: not chrispan0/oxidation"
elif [ "$event" = "pull_request" ] || [ "$event" = "pull_request_target" ]; then
    reason="forced dry: pull request event"
elif [ "$event" = "push" ]; then
    if [ -n "$version" ]; then
        publish=true
        reason="tag push $ref"
    else
        reason="dry: branch push never publishes"
    fi
elif [ "$event" = "workflow_dispatch" ]; then
    if [ "$dry_input" = "false" ]; then
        case "$ref" in
            refs/heads/main|refs/tags/*)
                publish=true
                reason="workflow_dispatch with dry_run=false from $ref"
                ;;
            *)
                refuse "dry_run=false dispatch from $ref: publish dispatches run from main or a release tag only (dry-run dispatch is allowed from any branch)"
                ;;
        esac
    else
        shown="$(printf '%s' "$dry_input" | tr -cd 'A-Za-z0-9_-' | cut -c1-16)"
        reason="dry run (dry_run input is '$shown', not exact 'false')"
    fi
else
    reason="forced dry: event '$event' never publishes"
fi

short="$(printf '%s' "$sha" | cut -c1-12)"
tags="sha-$short"
if [ -n "$version" ]; then
    tags="$version $tags"
    case "$version" in
        *-*) ;; # Prerelease: no latest, no minor alias.
        *)
            minor="$(printf '%s' "$version" | cut -d. -f1,2)"
            tags="$tags $minor latest"
            ;;
    esac
elif [ "$ref" = "refs/heads/main" ]; then
    tags="main latest $tags"
else
    branch="$(printf '%s' "${ref#refs/heads/}" | tr '/' '-' | tr -cd 'A-Za-z0-9_.-')"
    [ -n "$branch" ] || refuse "ref '$ref' does not sanitize to a usable image tag"
    tags="$branch $tags"
fi

if [ "$publish" = true ]; then
    for t in $tags; do
        [[ $t =~ ^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$ ]] || refuse "computed tag '$t' is not a valid OCI tag"
    done
    head="$(git rev-parse --verify --quiet 'HEAD^{commit}')" \
        || refuse "cannot read HEAD; publish gate must run inside the checkout"
    want="$(git rev-parse --verify --quiet "$sha^{commit}")" \
        || refuse "commit $sha is not in the checkout"
    [ "$head" = "$want" ] || refuse "checkout HEAD $head is not OX_SHA $want"
    if [ -n "$version" ]; then
        tag_object="$(git show-ref --verify --hash "$ref")" \
            || refuse "cannot read release tag $ref in the checkout"
        tag_commit="$(git rev-parse --verify --quiet "$tag_object^{commit}")" \
            || refuse "release tag $ref does not resolve to a commit"
        [ "$tag_commit" = "$want" ] || refuse "release tag $ref points to $tag_commit, expected $want"
    fi
    git diff --quiet HEAD -- || refuse "tracked files differ from $sha; refusing to publish a dirty tree"
    main_tip="$(git show-ref --verify --hash refs/remotes/origin/main)" \
        || refuse "cannot read refs/remotes/origin/main (checkout needs fetch-depth: 0)"
    git merge-base --is-ancestor "$want" "$main_tip" \
        || refuse "cannot prove commit $want is reachable from refs/remotes/origin/main"
fi

echo "publish=$publish"
echo "tags=$tags"
echo "reason=$reason"
if [ -n "${GITHUB_OUTPUT:-}" ]; then
    {
        echo "publish=$publish"
        echo "tags=$tags"
        echo "reason=$reason"
    } >> "$GITHUB_OUTPUT"
fi
echo "Mode: publish=$publish ($reason); tags: $tags" >&2
