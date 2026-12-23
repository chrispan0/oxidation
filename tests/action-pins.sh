#!/usr/bin/env bash
# Every third-party Action must be pinned to a full commit SHA, with
# the human-readable tag/branch kept as a trailing comment. Local
# actions (./...) are exempt; docker:// must pin @sha256:<digest>.
# Scans every *.yml/*.yaml under the root (default .github, so composite
# actions count too); tests/action-pins-negative.sh passes a fixture root.
# Extracts actual `uses` keys (any YAML spacing) and decodes quoted
# scalars, so `uses : x` or `uses: "x"` cannot skip pin validation.
set -euo pipefail
cd "$(dirname "$0")/.."
root=${1:-.github}
exec python3 -I - "$root" <<'PYEOF2'
import os, re, sys
root = sys.argv[1]
refs = []
for base, _dirs, names in os.walk(root):
    for name in sorted(names):
        if not name.endswith((".yml", ".yaml")):
            continue
        path = os.path.join(base, name)
        for line in open(path, encoding="utf-8", errors="replace"):
            if line.lstrip().startswith("#"):
                continue
            m = re.search(r'(?:^|[\s-])uses\s*:\s*(\S.*?)(?:\s+#.*)?$', line.rstrip("\n"))
            if not m:
                continue
            ref = m.group(1).strip()
            if len(ref) >= 2 and ref[0] == ref[-1] and ref[0] in "\"'":
                ref = ref[1:-1]
            refs.append((line.strip(), ref))
count = fail = 0
for line, ref in refs:
    if ref.startswith("./"):
        continue
    count += 1
    if ref.startswith("docker://"):
        pin = r"^docker://[^@\s]+@sha256:[0-9a-f]{64}$"
    else:
        pin = r"^[^@\s]+@[0-9a-f]{40}$"
    if not re.match(pin, ref):
        print(f"FAIL unpinned action: {line}")
        fail += 1
print(f"action-pins: {count} actions ({len(refs)} uses entries), {fail} unpinned")
sys.exit(0 if refs and fail == 0 else 1)
PYEOF2
