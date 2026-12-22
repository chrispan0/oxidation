#!/bin/bash
# Upgrade + rollback test for a booted bootc guest, driven over SSH:
# baseline -> stage upgrade -> reboot -> verify changed -> rollback ->
# reboot -> verify baseline, with health gates after every boot.
#
# Default is a dry run. --mock runs the same state machine, guest commands
# and parser against stub commands in a temp dir; it proves the harness
# logic and nothing about a real host. Only --apply produces evidence for
# the upgrade/rollback gate in docs/beta-readiness.md, and only when it
# ends in result=pass.
#
# Guest state is read from `rpm-ostree status --json`, which works without
# root (`bootc status` does not). Staging, rollback and reboot need root:
# an SSH login as root or passwordless sudo. A guest without either (the
# rootless proof images lock the password) is refused, never prompted.
# Nothing here edits /var/lib/oxidation or ostree state directly.
set -euo pipefail
cd "$(dirname "$0")/.."

usage() {
  cat <<'USAGE'
Usage: scripts/upgrade-rollback-test.sh [--dry-run] [options]
       scripts/upgrade-rollback-test.sh --mock [--mock-fail CASE] [options]
       scripts/upgrade-rollback-test.sh --check --host H --port P --user U --identity KEY
       scripts/upgrade-rollback-test.sh --apply --host H --port P --user U --identity KEY
           --target IMAGE --i-understand-this-reboots-the-guest
Modes (at most one):
  --dry-run            Default. Print the plan; contact and write nothing.
  --mock               Run against a stub guest in a temp dir. Offline.
  --check              Read-only preflight of a real guest over SSH.
  --apply              Real run: stages an image, reboots the guest twice.
Guest (all four required by --check and --apply):
  --host H --port P --user U --identity KEYFILE
  --allow-remote       Required for a non-loopback host. Its host key must
                       already be in ~/.ssh/known_hosts.
Upgrade:
  --target IMAGE       Image to upgrade to (required by --apply)
  --stage-with HOW     switch (default): bootc switch IMAGE
                       upgrade: oxpkg update --apply (bootc upgrade if oxpkg is
                       absent); the guest must already track IMAGE
  --transport T        bootc switch transport: registry (default), oci,
                       oci-archive, containers-storage
  --expect-digest D    sha256:... that the staged deployment must report
Other:
  --stage-timeout S    Limit for the stage and rollback commands (default 1800)
  --reboot-timeout S   Limit per reboot, until systemd settles (default 600;
                       always 2 with --mock)
  --log-dir DIR        Evidence directory, must be new or empty
                       (default output/upgrade-rollback/<UTC time>; --mock
                       without --log-dir keeps nothing)
  --mock-fail CASE     Inject a failure: no-root, unhealthy-baseline,
                       permissive-baseline, already-staged, upgrade-noop,
                       upgrade-refused, upgrade-not-booted, upgrade-no-return,
                       unhealthy-upgrade, rollback-refused,
                       rollback-not-returned, rollback-no-return,
                       unhealthy-rollback
  -h, --help           Show this help
Health gate, every boot: systemd "running", zero failed units, SELinux
Enforcing. "degraded" fails.
Rollback uses oxpkg rollback --apply when oxpkg is present and the upgraded
deployment is healthy, otherwise bootc rollback (oxpkg refuses while units
are failed).
Exit codes:
  0  passed (--dry-run: plan printed; --check: preflight only)
  1  failed; the guest is on its baseline deployment
  2  usage error, or refused before anything was changed
  3  a human must look: rollback failed, or the guest state is unknown
Evidence: result.txt (result=pass|fail|inconclusive) plus one log per phase.
USAGE
}

die() { echo "ERROR: $*" >&2; exit 2; }
note() { echo "[$(date -u +%H:%M:%S)] $*"; }

mode="" host="" port="" user="" identity="" target="" expect="" log_dir="" mock_fail=""
stage_with=switch transport=registry stage_timeout=1800 reboot_timeout=600
allow_remote=0 confirmed=0
set_mode() { [ -z "$mode" ] || die "choose one mode, got --$mode and --$1"; mode=$1; }
while [ "$#" -gt 0 ]; do
  case "$1" in
    --host|--port|--user|--identity|--target|--stage-with|--transport|--expect-digest|--stage-timeout|--reboot-timeout|--log-dir|--mock-fail)
      [ -n "${2:-}" ] || die "$1 needs a value"
      case "$1" in
        --host) host=$2 ;;
        --port) port=$2 ;;
        --user) user=$2 ;;
        --identity) identity=$2 ;;
        --target) target=$2 ;;
        --stage-with) stage_with=$2 ;;
        --transport) transport=$2 ;;
        --expect-digest) expect=$2 ;;
        --stage-timeout) stage_timeout=$2 ;;
        --reboot-timeout) reboot_timeout=$2 ;;
        --log-dir) log_dir=$2 ;;
        --mock-fail) mock_fail=$2 ;;
      esac
      shift 2 ;;
    --dry-run|--mock|--check|--apply) set_mode "${1#--}"; shift ;;
    --allow-remote) allow_remote=1; shift ;;
    --i-understand-this-reboots-the-guest) confirmed=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
mode=${mode:-dry-run}

# These values reach a remote shell or ssh argv: allow only inert characters.
[[ -z "$host" || "$host" =~ ^([A-Za-z0-9][A-Za-z0-9.:_-]*|::1)$ ]] || die "invalid --host: $host"
[[ -z "$user" || "$user" =~ ^[a-z_][a-z0-9_-]*$ ]] || die "invalid --user: $user"
[[ -z "$target" || "$target" =~ ^[A-Za-z0-9/][A-Za-z0-9._/:@-]*$ ]] || die "invalid --target: $target"
[[ -z "$expect" || "$expect" =~ ^sha256:[0-9a-f]{64}$ ]] || die "--expect-digest must be sha256:<64 hex>: $expect"
[[ -z "$port" || ( "$port" =~ ^[1-9][0-9]{0,4}$ && "$port" -le 65535 ) ]] || die "--port must be 1-65535: $port"
for v in "$stage_timeout" "$reboot_timeout"; do
  [[ "$v" =~ ^[1-9][0-9]{0,5}$ ]] || die "timeouts must be positive whole seconds: $v"
done
case "$stage_with" in switch|upgrade) ;; *) die "--stage-with must be switch or upgrade: $stage_with" ;; esac
case "$transport" in registry|oci|oci-archive|containers-storage) ;; *) die "unsupported --transport: $transport" ;; esac
[ "$stage_with" = switch ] || [ "$transport" = registry ] || die "--transport only applies to --stage-with switch"
case "$mock_fail" in
  ""|no-root|unhealthy-baseline|permissive-baseline|already-staged|upgrade-noop|upgrade-refused|upgrade-not-booted|upgrade-no-return|unhealthy-upgrade|rollback-refused|rollback-not-returned|rollback-no-return|unhealthy-rollback) ;;
  *) die "unknown --mock-fail case: $mock_fail" ;;
esac
[ -z "$mock_fail" ] || [ "$mode" = mock ] || die "--mock-fail requires --mock"

loopback=0
case "$host" in 127.0.0.1|::1|localhost) loopback=1 ;; esac
if [ "$mode" = check ] || [ "$mode" = apply ]; then
  [[ -n "$host" && -n "$port" && -n "$user" && -n "$identity" ]] ||
    die "--$mode requires --host, --port, --user and --identity"
  [ "$loopback" -eq 1 ] || [ "$allow_remote" -eq 1 ] ||
    die "$host is not loopback; pass --allow-remote if you mean a remote machine"
  [[ -f "$identity" && -r "$identity" ]] || die "--identity is not a readable file"
  for t in ssh python3 timeout; do command -v "$t" >/dev/null 2>&1 || die "missing $t"; done
fi
if [ "$mode" = apply ]; then
  [ -n "$target" ] || die "--apply requires --target IMAGE"
  [ "$confirmed" -eq 1 ] || die "--apply reboots the guest twice; add --i-understand-this-reboots-the-guest"
fi
if [ "$mode" = mock ]; then
  command -v python3 >/dev/null 2>&1 || die "missing python3"
  target=${target:-mock.invalid/oxidation:next}
fi

if [ "$mode" = dry-run ]; then
  if [ "$stage_with" = switch ]; then stage_text="bootc switch --transport $transport ${target:-<TARGET>}"
  else stage_text="oxpkg update --apply (bootc upgrade if oxpkg is absent)"; fi
  cat <<PLAN
Dry run (upgrade-rollback-test): no guest contacted, nothing written.
Guest:  ${user:-<USER>}@${host:-<HOST>} port ${port:-<PORT>} (key-only SSH, no prompts)
Target: ${target:-<TARGET>}${expect:+ (staged digest must be $expect)}
Plan:
  1. baseline: record booted deployment checksum, digest, boot id; require bootc,
     root or passwordless sudo, no pending staged deployment, and the health gate
  2. stage (root, limit ${stage_timeout}s): $stage_text
     require a staged deployment that differs from the baseline
  3. reboot (limit ${reboot_timeout}s): systemctl reboot; wait for a new boot id
  4. verify: booted deployment is the staged one; health gate
  5. rollback (root, limit ${stage_timeout}s): oxpkg rollback --apply if present and
     healthy, otherwise bootc rollback
  6. reboot (limit ${reboot_timeout}s)
  7. verify: booted deployment is the baseline again; health gate
Health gate: systemd running, zero failed units, SELinux Enforcing.
The guest's existing rollback deployment, if any, is replaced by the baseline.
Evidence would go to ${log_dir:-output/upgrade-rollback/<UTC time>}/ (result.txt, per-phase logs).
PLAN
  exit 0
fi

# ---- evidence and exit handling ----
if [ -n "$log_dir" ] && [ -e "$log_dir" ]; then
  [[ -d "$log_dir" && -z "$(ls -A -- "$log_dir")" ]] || die "--log-dir must be new or empty: $log_dir"
fi
umask 077
scratch=$(mktemp -d)
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
finished=0 mutated=0
base_sum="" base_digest="" base_ref="" up_sum="" up_digest="" up_ref="" end_sum="" end_digest=""
if [ -z "$log_dir" ]; then
  if [ "$mode" = mock ]; then log_dir=$scratch/logs
  else log_dir=output/upgrade-rollback/$(date -u +%Y%m%dT%H%M%SZ)-$$; fi
fi

finish() { # finish <result> <exit code> <reason>
  local scope="real guest over SSH"
  case "$mode" in
    check) scope="preflight only; no upgrade or rollback was run" ;;
    mock) scope="stub guest; proves nothing about a real host" ;;
  esac
  {
    echo "result=$1"; echo "exit_code=$2"; echo "reason=$3"
    echo "mode=$mode"; echo "scope=$scope"
    echo "started_utc=$started"; echo "finished_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "target=$target"; echo "stage_with=$stage_with"
    echo "baseline_checksum=$base_sum"; echo "baseline_digest=$base_digest"; echo "baseline_ref=$base_ref"
    echo "upgraded_checksum=$up_sum"; echo "upgraded_digest=$up_digest"; echo "upgraded_ref=$up_ref"
    echo "final_checksum=$end_sum"; echo "final_digest=$end_digest"
  } > "$log_dir/result.txt"
  finished=1
  note "result=$1 mode=$mode ($scope): $3"
  [ "$2" -ne 3 ] || echo "A HUMAN MUST LOOK: inspect the guest with 'bootc status' and 'oxpkg status' before retrying." >&2
  exit "$2"
}
# shellcheck disable=SC2317,SC2329 # Invoked by the EXIT trap.
on_exit() {
  local rc=$?
  trap - EXIT
  if [ "$finished" -eq 0 ]; then
    [ "$mutated" -eq 0 ] || rc=3
    (finish inconclusive "$rc" "interrupted or harness error") || true
  fi
  rm -rf "$scratch"
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
mkdir -p -- "$log_dir"

# ---- guest transport: guest <seconds>, script on stdin ----
poll=5
if [ "$mode" = mock ]; then
  poll=0.1 reboot_timeout=2
  mock=$scratch/guest
  mkdir -p "$mock/bin"
  # One stub, linked under each command name. PATH in the mock guest holds
  # only this directory, so no real host command can be reached.
  cat > "$mock/bin/stub" <<'STUB'
#!/bin/bash
set -eu
cmd=${0##*/} fail=$(< "$MOCK/fail")
get() { printf '%s' "$(< "$MOCK/$1")"; }
put() { printf '%s\n' "$2" > "$MOCK/$1"; }
dep() { # dep <base|next> <booted> <staged>: one JSON deployment
  local ref=mock.invalid/oxidation:base c=a hex
  [ "$1" = base ] || { ref=$(get target); c=b; }
  printf -v hex '%064d' 0; hex=${hex//0/$c}
  printf '{"checksum":"%s","booted":%s,"staged":%s,"container-image-reference":"ostree-unverified-registry:%s","container-image-reference-digest":"sha256:%s"}' "$hex" "$2" "$3" "$ref" "$hex"
}
unhealthy() {
  case "$fail/$(get boots)" in unhealthy-baseline/0|unhealthy-upgrade/1|unhealthy-rollback/2) return 0 ;; esac
  return 1
}
case "$cmd $*" in
  "cat /proc/sys/kernel/random/boot_id") printf 'mock-boot-%s\n' "$(get boots)" ;;
  "id -u") echo 1000 ;;
  "sudo -n "*)
    [ "$fail" != no-root ] || { echo "sudo: a password is required" >&2; exit 1; }
    shift; "$@" ;;
  "getenforce ") if [ "$fail" = permissive-baseline ]; then echo Permissive; else echo Enforcing; fi ;;
  "systemctl is-system-running") if unhealthy; then echo degraded; exit 1; fi; echo running ;;
  "systemctl --failed"*) if unhealthy; then echo "mock.service loaded failed failed Mock"; fi ;;
  "systemctl reboot")
    n=$(($(get boots) + 1)); put boots "$n"
    if [ -n "$(get staged)" ]; then
      if [ "$fail" != upgrade-not-booted ]; then put other "$(get booted)"; put booted "$(get staged)"; fi
      put staged ""
    elif [ -n "$(get queued)" ]; then
      if [ "$fail" != rollback-not-returned ]; then put other "$(get booted)"; put booted "$(get queued)"; fi
      put queued ""
    fi
    case "$fail/$n" in upgrade-no-return/1|rollback-no-return/2) put down 1 ;; esac ;;
  "rpm-ostree status --json")
    printf '{"deployments":['
    s=$(get staged); if [ -n "$s" ]; then dep "$s" false true; printf ','; fi
    dep "$(get booted)" true false
    o=$(get other); if [ -n "$o" ]; then printf ','; dep "$o" false false; fi
    printf ']}\n' ;;
  "bootc switch "*|"bootc upgrade"|"oxpkg update --apply")
    [ "$fail" != upgrade-refused ] || { echo "error: mock pull failed" >&2; exit 1; }
    if [ "$fail" = upgrade-noop ]; then echo "No changes"; else put staged next; echo "Queued for next boot"; fi ;;
  "bootc rollback"|"oxpkg rollback --apply")
    [ "$fail" != rollback-refused ] || { echo "error: mock rollback refused" >&2; exit 1; }
    if [ "$cmd" = oxpkg ] && unhealthy; then echo "refused: failed units" >&2; exit 1; fi
    put queued "$(get other)"; echo "Next boot: rollback deployment" ;;
  *) echo "mock guest: unexpected command: $cmd $*" >&2; exit 127 ;;
esac
STUB
  chmod 0700 "$mock/bin/stub"
  for c in cat id sudo getenforce systemctl rpm-ostree bootc oxpkg; do ln -s stub "$mock/bin/$c"; done
  for f in staged queued other; do echo > "$mock/$f"; done
  echo base > "$mock/booted"; echo 0 > "$mock/boots"
  echo "$mock_fail" > "$mock/fail"; echo "$target" > "$mock/target"
  [ "$mock_fail" != already-staged ] || echo next > "$mock/staged"
  guest() {
    [ ! -e "$mock/down" ] || { echo "mock guest is down" >&2; return 255; }
    timeout --foreground "$1" env -i PATH="$mock/bin" MOCK="$mock" /bin/sh -s
  }
else
  sshopts=(-F /dev/null -i "$identity" -o IdentitiesOnly=yes -o IdentityAgent=none
    -o BatchMode=yes -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
    -o PreferredAuthentications=publickey -o ConnectTimeout=5
    -o ServerAliveInterval=15 -o ServerAliveCountMax=4)
  if [ "$loopback" -eq 1 ]; then
    # A local VM gets a fresh host key per image: pin it for this run only.
    sshopts+=(-o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$scratch/known_hosts"
      -o GlobalKnownHostsFile=/dev/null)
  else
    sshopts+=(-o StrictHostKeyChecking=yes)
  fi
  sshopts+=(-p "$port" "$user@$host")
  guest() { timeout --foreground -k 5 "$1" ssh "${sshopts[@]}" 'sh -s'; }
fi

# ---- probe: read-only guest state into $log_dir/<phase>.state ----
# shellcheck disable=SC2016 # expands in the guest shell
probe_script='echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
if [ "$(id -u)" = 0 ] || sudo -n true 2>/dev/null; then echo root=yes; else echo root=no; fi
for c in bootc oxpkg; do if command -v "$c" >/dev/null 2>&1; then echo "$c=yes"; else echo "$c=no"; fi; done
echo "selinux=$(getenforce 2>/dev/null || echo unknown)"
echo "systemd=$(systemctl is-system-running 2>/dev/null)"
if f=$(systemctl --failed --no-legend --plain --no-pager 2>/dev/null); then
  printf "%s\n" "$f" | while read -r u _; do [ -z "$u" ] || echo "failed_unit=$u"; done
else echo "failed_unit=unverifiable"; fi
echo JSON
rpm-ostree status --json'
probe() { # probe <phase>: 0 and <phase>.state replaced, or 1 and .state untouched
  guest 60 <<< "$probe_script" > "$scratch/raw" 2> "$log_dir/$1.err" || return 1
  python3 -I - "$scratch/raw" > "$scratch/state" 2>> "$log_dir/$1.err" <<'PY' || return 1
import json, sys
text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
head, sep, body = text.partition("\nJSON\n")
if not sep:
    sys.exit("probe output has no JSON marker")
deployments = json.loads(body)["deployments"]
booted = [d for d in deployments if d.get("booted")]
if len(booted) != 1 or not booted[0].get("checksum"):
    sys.exit("guest does not report exactly one booted ostree deployment")
staged = [d for d in deployments if d.get("staged")]
out = head.splitlines()
for name, dep in (("booted", booted[0]), ("staged", staged[0] if staged else {})):
    for key, field in (("checksum", "checksum"), ("ref", "container-image-reference"),
                       ("digest", "container-image-reference-digest")):
        out.append(f"{name}_{key}={dep.get(field) or ''}")
for line in out:
    print("".join(c for c in line if c.isprintable()))
PY
  cp "$scratch/raw" "$log_dir/$1.raw" && mv "$scratch/state" "$log_dir/$1.state"
}
field() { sed -n "/^$2=/{s///p;q}" "$log_dir/$1.state"; }

health_err=""
healthy() { # healthy <phase>: sets health_err on failure
  local failed
  failed=$(sed -n 's/^failed_unit=//p' "$log_dir/$1.state" | tr '\n' ' ')
  health_err=""
  [ "$(field "$1" systemd)" = running ] || health_err="systemd is '$(field "$1" systemd)'"
  [ -z "$failed" ] || health_err="${health_err:+$health_err; }failed units: ${failed% }"
  [ "$(field "$1" selinux)" = Enforcing ] || health_err="${health_err:+$health_err; }SELinux is '$(field "$1" selinux)'"
  [ -z "$health_err" ]
}

# Guest-side: $S is empty for root, "sudo -n" otherwise.
# shellcheck disable=SC2016 # expands in the guest shell
as_root='if [ "$(id -u)" = 0 ]; then S=; else S="sudo -n"; fi; $S'

reboot_guest() { # reboot_guest <phase> <old boot id>: 0 once a new boot is up
  local deadline=$((SECONDS + reboot_timeout)) new=0
  # ssh may drop with 255 here; the boot id decides whether it rebooted.
  guest 60 <<< "$as_root systemctl reboot" > "$log_dir/$1-reboot.log" 2>&1 || true
  while [ "$SECONDS" -lt "$deadline" ]; do
    if probe "$1" && [ "$(field "$1" boot_id)" != "$2" ]; then
      new=1
      case "$(field "$1" systemd)" in ""|initializing|starting) ;; *) return 0 ;; esac
    fi
    sleep "$poll"
  done
  [ "$new" -eq 1 ] # up but never settled: the health gate reports it
}

# ---- 1. baseline ----
note "baseline: probing guest"
probe baseline || { sed 's/^/  /' "$log_dir/baseline.err" >&2; finish inconclusive 2 "refused: guest unreachable or not an OSTree deployment"; }
base_sum=$(field baseline booted_checksum); base_digest=$(field baseline booted_digest); base_ref=$(field baseline booted_ref)
base_boot=$(field baseline boot_id)
note "baseline: booted $base_sum ${base_digest:-(no digest)}"
refusals=()
healthy baseline || refusals+=("baseline unhealthy: $health_err")
[ -n "$base_boot" ] || refusals+=("no boot id")
[ "$(field baseline bootc)" = yes ] || refusals+=("bootc not found")
[ "$(field baseline root)" = yes ] || refusals+=("no root: log in as root or give the user passwordless sudo")
[ -z "$(field baseline staged_checksum)" ] || refusals+=("a staged deployment is already pending")
if [ "${#refusals[@]}" -gt 0 ]; then
  printf 'refused: %s\n' "${refusals[@]}" >&2
  printf -v why '%s; ' "${refusals[@]}"
  finish inconclusive 2 "refused: ${why%; }"
fi
[ "$mode" != check ] || finish pass 0 "guest is ready for --apply"

# ---- 2. stage ----
if [ "$stage_with" = switch ]; then stage_cmd="bootc switch --transport $transport $target"
elif [ "$(field baseline oxpkg)" = yes ]; then stage_cmd="oxpkg update --apply"
else stage_cmd="bootc upgrade"; fi
note "stage: $stage_cmd"
mutated=1 rc=0
guest "$stage_timeout" <<< "$as_root $stage_cmd" > "$log_dir/stage.log" 2>&1 || rc=$?
[ "$rc" -eq 0 ] || { note "stage: command exited $rc"; tail -n 5 "$log_dir/stage.log" | sed 's/^/  /' >&2; }
case "$rc" in 124|137|255) finish inconclusive 3 "stage command timed out or lost SSH; it may still be running" ;; esac
probe staged || finish inconclusive 3 "guest state unreadable after staging"
staged_sum=$(field staged staged_checksum); staged_digest=$(field staged staged_digest)
if [ -z "$staged_sum" ]; then
  [ "$rc" -ne 3 ] || finish fail 3 "$stage_cmd reported a failed or unverified compensating rollback"
  [ "$rc" -eq 0 ] || finish fail 1 "stage command failed (exit $rc); nothing is staged"
  finish fail 1 "no new deployment was staged"
fi
[ "$rc" -eq 0 ] || finish fail 3 "stage command failed (exit $rc) but a deployment is staged"
[ "$staged_sum" != "$base_sum" ] || finish fail 3 "staged deployment is identical to the baseline and still pending"
[ -z "$expect" ] || [ "$staged_digest" = "$expect" ] ||
  finish fail 3 "staged digest ${staged_digest:-unknown} is not $expect; it is still pending"
if [ "$stage_with" = upgrade ]; then
  case "$(field staged staged_ref)" in
    *[:/]"$target") ;;
    *) finish fail 3 "guest tracks $(field staged staged_ref), not $target; an upgrade is still pending" ;;
  esac
fi
note "stage: staged $staged_sum ${staged_digest:-(no digest)}"

# ---- 3-4. reboot into the upgrade ----
note "upgrade: rebooting (limit ${reboot_timeout}s)"
reboot_guest upgraded "$base_boot" || finish inconclusive 3 "guest did not come back on a new boot after the upgrade"
up_sum=$(field upgraded booted_checksum); up_digest=$(field upgraded booted_digest); up_ref=$(field upgraded booted_ref)
note "upgrade: booted $up_sum"
[ "$up_sum" != "$base_sum" ] || finish fail 1 "upgrade did not change the booted deployment"
[ "$up_sum" = "$staged_sum" ] || finish fail 3 "booted deployment is neither the baseline nor the staged one"
upgrade_err=""
healthy upgraded || { upgrade_err=$health_err; note "upgrade: unhealthy: $health_err; rolling back"; }

# ---- 5-7. rollback ----
if [ -z "$upgrade_err" ] && [ "$(field upgraded oxpkg)" = yes ]; then rollback_cmd="oxpkg rollback --apply"
else rollback_cmd="bootc rollback"; fi
note "rollback: $rollback_cmd"
rc=0
guest "$stage_timeout" <<< "$as_root $rollback_cmd" > "$log_dir/rollback.log" 2>&1 || rc=$?
[ "$rc" -eq 0 ] || { tail -n 5 "$log_dir/rollback.log" | sed 's/^/  /' >&2; finish fail 3 "$rollback_cmd failed (exit $rc)"; }
note "rollback: rebooting (limit ${reboot_timeout}s)"
reboot_guest final "$(field upgraded boot_id)" || finish inconclusive 3 "guest did not come back on a new boot after the rollback"
end_sum=$(field final booted_checksum); end_digest=$(field final booted_digest)
note "rollback: booted $end_sum"
[ "$end_sum" = "$base_sum" ] || finish fail 3 "rollback did not return to the baseline deployment"
healthy final || finish fail 3 "back on the baseline but unhealthy: $health_err"
[ -z "$upgrade_err" ] || finish fail 1 "upgraded deployment was unhealthy ($upgrade_err); rolled back to the baseline"
finish pass 0 "upgraded, rolled back to the baseline, healthy on every boot"
