#!/usr/bin/env bash
# Scans the local lab and reports every expectation in lab/expected.txt that
# groma did not meet. Usage: lab/check.sh [path-to-groma]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
groma=${1:-groma}
out=$(mktemp --suffix=.json)
ports=$(awk '!/^#|^@|^$/ {print $1}' "$here/expected.txt" | paste -sd,)
"$groma" scan --ports "$ports" --fresh -o "$out" 127.0.0.1 >/dev/null 2>&1 || true
python3 - "$here/expected.txt" "$out" <<'PY'
import json, sys
exp, rep = sys.argv[1], json.load(open(sys.argv[2]))
ports = {f["port"]: f for f in rep["findings"] if f["type"] == "open_port"}
types = {(f["type"], f.get("port")) for f in rep["findings"]}
bad = 0
for line in open(exp):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    if line.startswith("@finding"):
        _, t, p = line.split()
        if (t, int(p)) not in types:
            print("MISSING finding", t, p); bad += 1
        continue
    p, svc, prod, ver = line.split()
    f = ports.get(int(p))
    if not f:
        print("MISSING port", p); bad += 1; continue
    if f.get("service") != svc or (prod != "-" and f.get("product") != prod) or (ver != "-" and f.get("version") != ver):
        print(f"MISMATCH {p}: want {svc} {prod} {ver}, got {f.get('service')} {f.get('product')} {f.get('version')}"); bad += 1
print("lab: OK" if not bad else f"lab: {bad} expectation(s) not met")
sys.exit(1 if bad else 0)
PY
