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

Usage: pure-unsafe-ledger.py DIR [DIR...]  -> JSON object per dir.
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


def main(argv):
    result = {}
    for root in argv[1:]:
        result[root] = count_tree(root)
    json.dump(result, sys.stdout, indent=1, sort_keys=True)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
