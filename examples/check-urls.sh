#!/usr/bin/env bash
# Batch-check a list of URLs and print only the flagged ones.
set -euo pipefail
if [[ $# -lt 1 ]]; then
  echo "usage: $0 urls.txt" >&2
  exit 2
fi
blacklisturl check -q -f "$1"
