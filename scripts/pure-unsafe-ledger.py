#!/usr/bin/env python3
"""Count `unsafe` surface in Rust source trees for the Pure ledger.

Method (docs/pure-unsafe-ledger.md): lexical counts, not cargo-geiger.
For each directory given, walk *.rs files excluding tests/, benches/,
examples/, fuzz/, target/ and .git/ path components, and count:

  unsafe_blocks   occurrences of `unsafe {`
  unsafe_decls    `unsafe fn|impl|trait|extern` declarations
  allow_unsafe    `allow(unsafe_code)` / `allow(unsafe_op_in_unsafe_fn)`
  forbid_unsafe   `forbid(unsafe_code)` / `deny(unsafe_code)`
  rs_lines        total lines of counted .rs files
  c_lines         lines of *.c/*.h/*.S/*.s/*.asm in the same tree
                  (same exclusions) -- the named-C-exception meter

Known limits, stated in the ledger: comments and string literals can
inflate counts; `#[cfg(test)]` modules inside src/ are counted;
macro-generated unsafe is invisible. The numbers are an inventory
for review, not a proof. Oxidation's own crates are held to zero by
the workspace `unsafe_code = "deny"` lint, not by this script.

Usage:
  pure-unsafe-ledger.py DIR [DIR...]  -> JSON object per dir.
  pure-unsafe-ledger.py --check [--root DIR] [--baseline FILE]
      Growth gate (CI): recount Oxidation's own trees (crates/,
      boot/) under DIR (default: the checkout this script lives
      in) and fail if any gated count grew past
      scripts/pure-unsafe-ledger-baseline.json. Hard caps the
      baseline cannot raise: crates/ stays at 0 unsafe blocks and
      0 allow(unsafe_code); boot/ (the one documented exception)
      stays at <=1 of each. Also validates the baseline file
      itself (own + upstream sections present, counts sane), so a
      gutted baseline fails instead of passing vacuously.
  pure-unsafe-ledger.py --check-upstream NAME=DIR [NAME=DIR...]
      Pin-bump gate (manual, not CI): count each given upstream
      tree (a component's resolved dependency sources, laid out
      as one directory) and fail if its unsafe blocks or C lines
      grew past the baseline's recorded tree totals for NAME.
      CI does not run this: the pinned upstream sources are not
      in this repo, and fetching nine dependency trees on every
      run to recount mostly-generated bindings is not a sane
      cost. Run it when bumping a pin and update the baseline
      row + docs/pure-unsafe-ledger.md in the same change.
"""
import json
import os
import re
import sys

EXCLUDE_DIRS = {"tests", "benches", "examples", "fuzz", "target", ".git"}
BLOCK = re.compile(r"\bunsafe\s*\{")
DECL = re.compile(r"\bunsafe\s+(?:fn|impl|trait|extern)\b")
ALLOW = re.compile(r"allow\(\s*unsafe_(?:code|op_in_unsafe_fn)")
FORBID = re.compile(r"(?:forbid|deny)\(\s*unsafe_code")
C_EXTS = {".c", ".h", ".S", ".s", ".asm", ".cc", ".cpp", ".hpp"}


def count_tree(root):
    out = {"unsafe_blocks": 0, "unsafe_decls": 0, "allow_unsafe": 0,
           "forbid_unsafe": 0, "rs_lines": 0, "rs_files": 0,
           "c_lines": 0, "c_files": 0}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for name in filenames:
            path = os.path.join(dirpath, name)
            ext = os.path.splitext(name)[1]
            if ext not in C_EXTS and ext != ".rs":
                continue
            try:
                with open(path, encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            lines = text.count("\n") + (1 if text and not text.endswith("\n") else 0)
            if ext == ".rs":
                out["rs_files"] += 1
                out["rs_lines"] += lines
                out["unsafe_blocks"] += len(BLOCK.findall(text))
                out["unsafe_decls"] += len(DECL.findall(text))
                out["allow_unsafe"] += len(ALLOW.findall(text))
                out["forbid_unsafe"] += len(FORBID.findall(text))
            else:
                out["c_files"] += 1
                out["c_lines"] += lines
    return out


GATED_OWN_FIELDS = ("unsafe_blocks", "unsafe_decls", "allow_unsafe", "c_lines")
# Hard caps: editing the baseline cannot raise these. crates/ is
# zero-unsafe with no exceptions; boot/ carries the single
# documented UEFI exception.
OWN_HARD_CAPS = {
    "crates": {"unsafe_blocks": 0, "allow_unsafe": 0},
    "boot": {"unsafe_blocks": 1, "allow_unsafe": 1},
}


def load_baseline(path):
    with open(path, encoding="utf-8") as f:
        baseline = json.load(f)
    problems = []
    own = baseline.get("own")
    if not isinstance(own, dict) or set(own) != {"crates", "boot"}:
        problems.append("baseline: own section must hold exactly crates and boot")
        own = own if isinstance(own, dict) else {}
    for tree, recorded in own.items():
        for field in GATED_OWN_FIELDS:
            value = recorded.get(field) if isinstance(recorded, dict) else None
            if not isinstance(value, int) or value < 0:
                problems.append(f"baseline: own.{tree}.{field} missing or not a count")
    upstream = baseline.get("upstream")
    if not isinstance(upstream, dict) or not upstream:
        problems.append("baseline: upstream section missing or empty")
    else:
        for name, recorded in upstream.items():
            for field in ("own_blocks", "own_decls", "tree_blocks", "tree_c_lines"):
                value = recorded.get(field) if isinstance(recorded, dict) else None
                if not isinstance(value, int) or value < 0:
                    problems.append(
                        f"baseline: upstream.{name}.{field} missing or not a count")
            if not (isinstance(recorded, dict) and recorded.get("pin")):
                problems.append(f"baseline: upstream.{name}.pin missing")
    return baseline, problems


def check_own(root, baseline):
    problems = []
    for tree in ("crates", "boot"):
        path = os.path.join(root, tree)
        if not os.path.isdir(path):
            problems.append(f"{tree}/: not found under {root}")
            continue
        counted = count_tree(path)
        recorded = baseline["own"][tree]
        for field in GATED_OWN_FIELDS:
            if counted[field] > recorded[field]:
                problems.append(
                    f"{tree}/: {field} grew {recorded[field]} -> {counted[field]}"
                    " (update the baseline only as a reviewed change,"
                    " with the reason in the commit)")
            cap = OWN_HARD_CAPS[tree].get(field)
            if cap is not None and counted[field] > cap:
                problems.append(
                    f"{tree}/: {field}={counted[field]} breaks the hard cap {cap}"
                    " (zero unsafe in Oxidation code; boot's one exception"
                    " is the only allowance)")
        print(f"unsafe-ledger: {tree}/ blocks={counted['unsafe_blocks']}"
              f" decls={counted['unsafe_decls']} allow={counted['allow_unsafe']}"
              f" c_lines={counted['c_lines']} (baseline"
              f" {recorded['unsafe_blocks']}/{recorded['unsafe_decls']}/"
              f"{recorded['allow_unsafe']}/{recorded['c_lines']})")
    return problems


def check_upstream(pairs, baseline):
    problems = []
    for pair in pairs:
        name, sep, path = pair.partition("=")
        if not sep or not name or not path:
            problems.append(f"--check-upstream: expected NAME=DIR, got {pair!r}")
            continue
        recorded = baseline.get("upstream", {}).get(name)
        if recorded is None:
            problems.append(
                f"--check-upstream: {name} is not in the baseline;"
                " add its row (pin + counts) as a reviewed change first")
            continue
        if not os.path.isdir(path):
            problems.append(f"--check-upstream: {name}: not a directory: {path}")
            continue
        counted = count_tree(path)
        for field, key in (("unsafe_blocks", "tree_blocks"),
                           ("c_lines", "tree_c_lines")):
            if counted[field] > recorded[key]:
                problems.append(
                    f"{name}: {field} grew {recorded[key]} -> {counted[field]}"
                    f" past the baseline for pin {recorded['pin']}"
                    " (update the baseline row and the ledger doc"
                    " in the pin-bump change, saying why)")
        print(f"unsafe-ledger: {name} tree blocks={counted['unsafe_blocks']}"
              f" c_lines={counted['c_lines']} (baseline"
              f" {recorded['tree_blocks']}/{recorded['tree_c_lines']},"
              f" pin {recorded['pin']})")
    return problems


def main(argv):
    args = argv[1:]
    if args and args[0] in ("--check", "--check-upstream"):
        mode = args[0]
        args = args[1:]
        here = os.path.dirname(os.path.abspath(__file__))
        root = os.path.dirname(here)
        baseline_path = os.path.join(here, "pure-unsafe-ledger-baseline.json")
        pairs = []
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in ("--root", "--baseline"):
                if index + 1 >= len(args):
                    print(f"unsafe-ledger: {arg} needs a value", file=sys.stderr)
                    return 2
                if arg == "--root":
                    root = args[index + 1]
                else:
                    baseline_path = args[index + 1]
                index += 2
            elif mode == "--check-upstream" and "=" in arg:
                pairs.append(arg)
                index += 1
            else:
                print(f"unsafe-ledger: unexpected argument {arg!r}",
                      file=sys.stderr)
                return 2
        try:
            baseline, problems = load_baseline(baseline_path)
        except (OSError, ValueError) as exc:
            print(f"unsafe-ledger: cannot read baseline {baseline_path}: {exc}",
                  file=sys.stderr)
            return 1
        if mode == "--check":
            if pairs:
                print("unsafe-ledger: --check takes no NAME=DIR pairs",
                      file=sys.stderr)
                return 2
            if not problems:
                problems += check_own(root, baseline)
        else:
            if not pairs:
                print("unsafe-ledger: --check-upstream needs NAME=DIR pairs",
                      file=sys.stderr)
                return 2
            if not problems:
                problems += check_upstream(pairs, baseline)
        for problem in problems:
            print(f"unsafe-ledger: FAIL {problem}", file=sys.stderr)
        if problems:
            return 1
        print("unsafe-ledger: OK (no growth past baseline)")
        return 0
    if not args:
        print(__doc__.split("Usage:")[1].strip(), file=sys.stderr)
        return 2
    result = {}
    for root in args:
        result[root] = count_tree(root)
    json.dump(result, sys.stdout, indent=1, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
