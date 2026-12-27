#!/usr/bin/env python3
"""Oxidation Pure SELinux enforcing soak (QEMU).

Beta gate item 3 (docs/pure-selinux-gates.md): repeated
boot/SSH cycles with no new AVC classes and no permissive
domains. This runs the established single-boot gate
(scripts/pure-selinux-gate.py --strict-avc) N times against the
same proof bundle -- console getty login, SSH key login, guard,
firstboot, agent/web/SSH listening, crown-jewel denials -- and
aggregates the AVC inventory across boots. A boot that falls
back to permissive, fails any gate check, or produces an AVC
class the gate cannot explain fails the soak. An AVC class
that appears after the first boot also fails the soak, even if
explained: the class set must be stable, not merely clean on
the last boot.

With --compose, extra boots run the established in-guest
compose proof (scripts/pure-compose-qemu-proof.py: live pull,
oxctl compose up/ps/down x2, published ports, DNS A+AAAA,
named volumes, nft guard, SSH exec, SFTP, web token gate)
under the same enforcing default and harvest AVCs from its
serial log; any AVC there is unexplained (the compose proof
attempts no crown-jewel reads) and fails the soak.
--compose-boots N repeats that workload boot N times (the
longer enforcing soak: repeated compose up/down cycles across
boots, not just gate boots). Compose needs network for the
busybox pull unless OX_COMPOSE_PROOF_PULL=0 with a seeded store.

Usage: scripts/pure-selinux-soak.py [output/pure] [--boots N]
       [--compose] [--compose-boots N]
Env:   OX_PURE_MEM, OX_PURE_SSH_PORT (base; +1 per boot),
       OX_PURE_WEB_PORT, OX_PURE_AGENT_PORT (same offsetting).
Logs:  <bundle>/selinux-soak/boot-NN.log (gate output),
       boot-NN-serial.log, compose.log, compose-serial.log,
       summary.txt.
Exits non-zero if any boot or the compose run fails.
"""
import collections
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pure_serial_markers import marker_seen  # noqa: E402

ARGS = [arg for arg in sys.argv[1:] if not arg.startswith("--")]
BUNDLE = ARGS[0] if ARGS else "output/pure"
BOOTS = 10
if "--boots" in sys.argv:
    BOOTS = int(sys.argv[sys.argv.index("--boots") + 1])
COMPOSE = "--compose" in sys.argv
COMPOSE_BOOTS = 1
if "--compose-boots" in sys.argv:
    COMPOSE = True
    COMPOSE_BOOTS = int(sys.argv[sys.argv.index("--compose-boots") + 1])
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(BUNDLE, "selinux-soak")

# Same explained set as the gate's --strict-avc: the gate's own
# crown-jewel read attempts from the admin shell.
# admin_t -> web_token_t absent on purpose: admin-readable by
# design, so a denial there is unexplained (run-2355).
EXPLAINED = {
    ("admin_t", "ssh_host_key_t"),
    ("admin_t", "shadow_t"),
    ("admin_t", "ssh_conf_t"),
}
AVC_RE = re.compile(
    r"avc:\s+denied\s+\{\s*([^}]+)\}.*?scontext=\S+:(\w+_t)\s+"
    r"tcontext=\S+:(\w+_t)\s+tclass=(\w+)"
)


def avc_classes(text):
    """(total, Counter of (scontext, tcontext, tclass, perms))."""
    avcs = AVC_RE.findall(text)
    counts = collections.Counter(
        (scontext, tcontext, tclass, perms.strip())
        for perms, scontext, tcontext, tclass in avcs
    )
    return len(avcs), counts


def unexplained(counts):
    return {
        cls: n for cls, n in counts.items()
        if (cls[0], cls[1]) not in EXPLAINED
    }


def run_gate(boot):
    env = dict(os.environ)
    for name, base in (("OX_PURE_SSH_PORT", 12234),
                       ("OX_PURE_WEB_PORT", 19193),
                       ("OX_PURE_AGENT_PORT", 19210)):
        env[name] = str(int(env.get(name, base)) + boot)
    start = time.monotonic()
    proc = subprocess.run(
        [sys.executable, os.path.join(HERE, "pure-selinux-gate.py"),
         BUNDLE, "--strict-avc"],
        capture_output=True, text=True, env=env, timeout=600,
    )
    elapsed = time.monotonic() - start
    with open(os.path.join(OUT, f"boot-{boot:02d}.log"), "w") as handle:
        handle.write(proc.stdout)
        handle.write(proc.stderr)
    serial = os.path.join(BUNDLE, "selinux-gate.log")
    text = ""
    if os.path.isfile(serial):
        shutil.copyfile(
            serial, os.path.join(OUT, f"boot-{boot:02d}-serial.log"))
        with open(serial, errors="replace") as handle:
            text = handle.read()
    total, counts = avc_classes(text)
    enforcing = marker_seen(text, "selinux=enforcing") or \
        marker_seen(text, "SELINUX=enforcing")
    fallback = marker_seen(text, "permissive-fallback")
    ok = proc.returncode == 0 and enforcing and not fallback
    print(f"boot {boot + 1}/{BOOTS}: "
          f"{'PASS' if ok else 'FAIL'} "
          f"({elapsed:.0f}s, enforcing={enforcing}, "
          f"fallback_marker={fallback}, AVCs={total}, "
          f"classes={len(counts)}, "
          f"unexplained={sum(unexplained(counts).values())})")
    if not ok:
        tail = "\n".join((proc.stdout + proc.stderr).splitlines()[-20:])
        print(tail)
    return ok, total, counts


def run_compose(index=0):
    env = dict(os.environ)
    env.setdefault("OX_PURE_MEM", "1024")
    offset = BOOTS + 1 + index * 10
    env["OX_PURE_SSH_PORT"] = str(
        int(env.get("OX_PURE_SSH_PORT", 12234)) + offset)
    env["OX_PURE_WEB_PORT"] = str(
        int(env.get("OX_PURE_WEB_PORT", 19193)) + offset)
    env["OX_PURE_PUBLISH_PORT"] = str(
        int(env.get("OX_PURE_PUBLISH_PORT", 18080)) + offset)
    start = time.monotonic()
    proc = subprocess.run(
        [sys.executable,
         os.path.join(HERE, "pure-compose-qemu-proof.py"), BUNDLE],
        capture_output=True, text=True, env=env, timeout=900,
    )
    elapsed = time.monotonic() - start
    with open(os.path.join(OUT, f"compose-{index:02d}.log"), "w") as handle:
        handle.write(proc.stdout)
        handle.write(proc.stderr)
    # The compose proof streams its serial transcript to stdout
    # (it defines a serial log path but never writes it), so AVC
    # harvest reads stdout plus the serial file if one appears.
    serial = os.path.join(BUNDLE, "serial-compose.log")
    text = proc.stdout
    if os.path.isfile(serial):
        shutil.copyfile(
            serial, os.path.join(OUT, f"compose-{index:02d}-serial.log"))
        with open(serial, errors="replace") as handle:
            text += handle.read()
    total, counts = avc_classes(text)
    # The compose proof attempts no crown-jewel reads, so every
    # AVC on this boot is unexplained.
    enforcing = marker_seen(text, "SELINUX=enforcing")
    fallback = marker_seen(text, "permissive-fallback")
    ok = proc.returncode == 0 and enforcing and not fallback \
        and total == 0
    print(f"compose boot {index + 1}/{COMPOSE_BOOTS}: "
          f"{'PASS' if ok else 'FAIL'} "
          f"({elapsed:.0f}s, enforcing={enforcing}, "
          f"fallback_marker={fallback}, AVCs={total}, "
          f"classes={len(counts)})")
    for cls, n in counts.most_common():
        print(f"  {n:4d}  {cls[0]} -> {cls[1]}:{cls[2]} "
              f"{{ {cls[3]} }}")
    if not ok:
        tail = "\n".join((proc.stdout + proc.stderr).splitlines()[-20:])
        print(tail)
    return ok, total, counts


def main() -> int:
    for name in ("vmlinuz", "initramfs.cpio.zst", "proof-key",
                 "proof-console-password"):
        if not os.path.isfile(os.path.join(BUNDLE, name)):
            print(f"missing {BUNDLE}/{name}; run "
                  "scripts/pure-build-vm.sh first (proof build, "
                  "not keyless)")
            return 2
    os.makedirs(OUT, exist_ok=True)
    failures = []
    totals = 0
    aggregate = collections.Counter()
    first_classes = None
    for boot in range(BOOTS):
        ok, total, counts = run_gate(boot)
        totals += total
        aggregate.update(counts)
        if first_classes is None:
            first_classes = set(counts)
        elif set(counts) - first_classes:
            new = set(counts) - first_classes
            print(f"boot {boot + 1}: NEW AVC classes vs boot 1: "
                  + ", ".join(f"{s}->{t}:{c}" for s, t, c, _ in new))
            failures.append(f"boot {boot + 1} new AVC classes")
        if not ok:
            failures.append(f"boot {boot + 1}")
    compose_total = 0
    if COMPOSE:
        for index in range(COMPOSE_BOOTS):
            ok, total, counts = run_compose(index)
            compose_total += total
            aggregate.update(counts)
            if not ok:
                failures.append(f"compose boot {index + 1}")

    lines = [
        f"boots: {BOOTS} gate boots"
        + (f" + {COMPOSE_BOOTS} compose boots" if COMPOSE else ""),
        f"AVCs: {totals} gate + {compose_total} compose, "
        f"{len(aggregate)} classes aggregate",
    ]
    for cls, n in aggregate.most_common():
        mark = "" if (cls[0], cls[1]) in EXPLAINED else " UNEXPLAINED"
        lines.append(f"  {n:4d}  {cls[0]} -> {cls[1]}:{cls[2]} "
                     f"{{ {cls[3]} }}{mark}")
    verdict = "FAIL (" + "; ".join(failures) + ")" if failures \
        else "PASS"
    lines.append(f"SELINUX SOAK: {verdict}")
    summary = "\n".join(lines)
    print("\n" + summary)
    with open(os.path.join(OUT, "summary.txt"), "w") as handle:
        handle.write(summary + "\n")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
