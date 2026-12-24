#!/usr/bin/env python3
"""A/B benchmark: one change, two images, same VM, alternating order.

Use this to prove (or kill) a single fix: kdump off the boot path,
cockpit-issue made async, a package dropped. Baseline and candidate
must differ by exactly that one change. If they differ by more, the
result proves nothing and this script cannot tell; the --change text
is recorded verbatim in the output so a reader can judge.

  ./ab.py --change "kdump not armed below 8 GiB" \
      --out results/ab-kdump-2026-12-25 \
      baseline=/path/oxidation-before.qcow2 \
      candidate=/path/oxidation-after.qcow2

Method, same rules as the distro comparison (README.md):
- identical VM shape for both (run.py constants: 2 vCPU, 4 GiB,
  40 GiB disk, OVMF, user networking), one VM at a time
- first boot each: provisioning (cloud-init done) timed separately
- then N boots each, alternating which image goes first every round
  (A B, B A, A B, ...) so host drift hits both sides
- per boot: sshd banner, SSH works, boot finished, all from qemu
  start, reported separately, never merged
- full systemd-analyze blame + critical-chain log per boot
- one probe.sh run per image (idle RAM, per-process RSS, du,
  rpm/dpkg sizes) on the last boot
- image SHA-256 and byte size recorded for both sides
- verdict: median + every sample; under 10% difference on a timing
  is parity, not a win. No claim is written for you; AB.md states
  the numbers and the parity rule, and a human writes the claim.
"""
import argparse, json, statistics, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from run import VM, DISTROS, PROBE, median, parse_kv  # noqa: E402

PARITY_PCT = 10.0


def verdict(baseline, candidate):
    """Median delta in percent; negative means candidate is lower
    (faster/smaller). Under PARITY_PCT either way is parity."""
    if not baseline or not candidate:
        return {"baseline_median": median(baseline), "candidate_median": median(candidate),
                "delta_pct": None, "call": "no data"}
    b, c = statistics.median(baseline), statistics.median(candidate)
    delta = round((c - b) / b * 100, 1) if b else None
    if delta is None or abs(delta) < PARITY_PCT:
        call = "parity (under 10%)"
    elif delta < 0:
        call = "candidate lower"
    else:
        call = "candidate higher"
    return {"baseline_median": round(b, 3), "candidate_median": round(c, 3),
            "delta_pct": delta, "call": call,
            "baseline_samples": baseline, "candidate_samples": candidate}


def run_side_first_boot(vm):
    vm.prepare()
    print(f"[{vm.name}] first boot (provisioning)...", flush=True)
    first = vm.boot("first")
    t0 = time.monotonic()
    r = vm.ssh("cloud-init status --wait", timeout=900)
    first["cloud_init_done_s_from_qemu_start"] = round(
        first["ssh_true_s"] + (time.monotonic() - t0), 3)
    first["cloud_init_status"] = (r.stdout + r.stderr).strip()
    finished_s, state = vm.wait_boot_finished(vm._boot_t0)
    first["boot_finished_s"] = finished_s
    first["system_state_at_finish"] = state
    vm.result["first_boot"] = first
    print(f"[{vm.name}] first ssh {first['ssh_true_s']}s "
          f"cloud-init done {first['cloud_init_done_s_from_qemu_start']}s "
          f"finished {finished_s}s", flush=True)
    vm.poweroff()


def run_one_boot(vm, tag, probe=False):
    b = vm.boot(tag)
    finished_s, state = vm.wait_boot_finished(vm._boot_t0)
    b["boot_finished_s"] = finished_s
    b["system_state_at_finish"] = state
    b["systemd_analyze"] = vm.boot_detail(tag)
    if probe:
        r = vm.guest("probe-idle", PROBE)
        vm.result["probe_idle"] = parse_kv(r.stdout)
    print(f"[{vm.name}] {tag} banner {b['sshd_banner_s']}s ssh {b['ssh_true_s']}s "
          f"finished {finished_s}s ({state})", flush=True)
    vm.poweroff()
    return b


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("images", nargs=2, help="baseline=/path.qcow2 candidate=/path.qcow2")
    ap.add_argument("--change", required=True,
                    help="the one change between the images, in plain words")
    ap.add_argument("--out", required=True)
    ap.add_argument("--workdir", default=str(Path.home() / "bench-ab/work"))
    ap.add_argument("--boots", type=int, default=5)
    ap.add_argument("--user", default=DISTROS["oxidation"]["user"],
                    help="guest SSH user (default: oxidation)")
    ap.add_argument("--candidate-key-file", default="",
                    help="pre-authorized SSH key for candidate (ISO "
                         "installs with cloud-init off)")
    args = ap.parse_args()

    specs = {}
    for spec in args.images:
        name, _, path = spec.partition("=")
        if name not in ("baseline", "candidate") or not path:
            sys.exit("images must be baseline=/path and candidate=/path")
        specs[name] = path
    if specs["baseline"] == specs["candidate"]:
        sys.exit("baseline and candidate are the same path; that proves nothing")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    vms = {}
    for name in ("baseline", "candidate"):
        meta = {"label": f"{name} ({args.change})", "user": args.user, "pkg": "dnf"}
        if name == "candidate" and args.candidate_key_file:
            meta["key_file"] = args.candidate_key_file
        vms[name] = VM(name, specs[name], args.workdir, out, meta=meta)

    for name in ("baseline", "candidate"):
        run_side_first_boot(vms[name])

    boots = {"baseline": [], "candidate": []}
    for i in range(1, args.boots + 1):
        order = ("baseline", "candidate") if i % 2 == 1 else ("candidate", "baseline")
        for name in order:
            boots[name].append(run_one_boot(
                vms[name], f"boot{i}", probe=(i == args.boots)))

    result = {
        "change": args.change,
        "date": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "boots_per_side": args.boots,
        "order": "alternating, first side flips every round",
        "parity_rule": f"timing difference under {PARITY_PCT}% is parity",
        "sides": {},
        "verdicts": {},
    }
    for name in ("baseline", "candidate"):
        vm = vms[name]
        vm.result["boots"] = boots[name]
        result["sides"][name] = vm.result
        (out / f"{name}.json").write_text(json.dumps(vm.result, indent=2) + "\n")

    for metric in ("sshd_banner_s", "ssh_true_s", "boot_finished_s"):
        result["verdicts"][metric] = verdict(
            [b[metric] for b in boots["baseline"] if b.get(metric) is not None],
            [b[metric] for b in boots["candidate"] if b.get(metric) is not None])
    for key in ("mem_used_mib", "mem_available_mib", "rss_sum_mib"):
        def num(side):
            try:
                return [float(result["sides"][side].get("probe_idle", {})[key])]
            except (KeyError, ValueError):
                return []
        result["verdicts"][f"probe_{key}"] = verdict(num("baseline"), num("candidate"))
    result["verdicts"]["image_bytes"] = verdict(
        [result["sides"]["baseline"]["image_bytes"]],
        [result["sides"]["candidate"]["image_bytes"]])

    (out / "ab.json").write_text(json.dumps(result, indent=2) + "\n")

    lines = [f"# A/B result: {args.change}", "",
             f"Date: {result['date']}. {args.boots} boots per side, alternating "
             "order, identical VM (2 vCPU, 4 GiB RAM, 40 GiB disk). "
             f"Under {PARITY_PCT}% on a timing is parity. Raw JSON and full "
             "blame/critical-chain logs sit next to this file.", "",
             f"- Baseline image: `{specs['baseline']}` "
             f"({result['sides']['baseline']['image_bytes']} bytes, "
             f"sha256 `{result['sides']['baseline'].get('image_sha256','?')}`)",
             f"- Candidate image: `{specs['candidate']}` "
             f"({result['sides']['candidate']['image_bytes']} bytes, "
             f"sha256 `{result['sides']['candidate'].get('image_sha256','?')}`)",
             "", "| Metric | Baseline median | Candidate median | Delta | Call |",
             "|---|---:|---:|---:|---|"]
    for metric, v in result["verdicts"].items():
        delta = f"{v['delta_pct']}%" if v["delta_pct"] is not None else "—"
        lines.append(f"| {metric} | {v['baseline_median']} | "
                     f"{v['candidate_median']} | {delta} | {v['call']} |")
    lines += ["", "Samples, in run order:"]
    for metric in ("sshd_banner_s", "ssh_true_s", "boot_finished_s"):
        v = result["verdicts"][metric]
        lines.append(f"- {metric}: baseline {v.get('baseline_samples')} / "
                     f"candidate {v.get('candidate_samples')}")
    lines += ["", "First boot (provisioning) is in each side's JSON and is "
              "not part of the verdict: it happens once and rides cloud-init."]
    (out / "AB.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    print(f"\nwrote {out}/ab.json and {out}/AB.md")


if __name__ == "__main__":
    main()
