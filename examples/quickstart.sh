#!/usr/bin/env bash
# Generate a small corpus, batch-check it, and emit JSON.
set -euo pipefail
tmp="$(mktemp)"
head -n 10000 data/name_and_url.txt > "$tmp"
echo "## Checking 10,000 URLs"
blacklisturl check -q -f "$tmp"
echo
echo "## JSON summary"
blacklisturl check --format json -f "$tmp" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("checked", d["checked"], "flagged", sum(r["flagged"] for r in d["results"]))'
rm -f "$tmp"
