#!/usr/bin/env python3
"""Reproducible performance measurement for blacklisturl.

Usage: python bench/bench.py [--max N]

Generates a corpus file from data/name_and_url.txt, then times
`blacklisturl check --offline -q -f` at several sizes. Prints a Markdown table.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
CORPUS = REPO / "data" / "name_and_url.txt"
CLI = shutil.which("blacklisturl") or str(REPO / ".venv" / "bin" / "blacklisturl")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--max", type=int, default=100_000)
    args = parser.parse_args()

    if not CORPUS.exists():
        print("missing data/name_and_url.txt", file=sys.stderr)
        return 1
    if not Path(CLI).exists():
        print("blacklisturl not installed; run `pip install -e .`", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        sizes = sorted({s for s in (1, 1_000, 20_000, args.max) if s <= args.max})
        print("| Workload | Wall time | Peak RSS | URLs/s |")
        print("|---|---:|---:|---:|")
        for size in sizes:
            path = tmpdir / f"n{size}.txt"
            with (
                path.open("w", encoding="utf-8") as fh,
                CORPUS.open(encoding="utf-8", errors="replace") as src,
            ):
                for i, line in enumerate(src):
                    if i >= size:
                        break
                    fh.write(line)
            subprocess.run(
                [CLI, "check", "--offline", "-q", "-f", str(path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            start = time.perf_counter()
            proc = subprocess.run(
                [CLI, "check", "--offline", "-q", "-f", str(path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            elapsed = time.perf_counter() - start
            if proc.returncode not in (0, 1):
                print(f"error: exit {proc.returncode} for n={size}", file=sys.stderr)
                return 1
            rss = "n/a"
            try:
                r = subprocess.run(
                    ["/usr/bin/time", "-f", "%M", CLI, "check", "--offline", "-q", "-f", str(path)],
                    capture_output=True,
                    text=True,
                )
                rss = (r.stderr.strip().splitlines() or ["n/a"])[-1]
            except FileNotFoundError:
                pass
            rate = f"{size / elapsed:,.0f}" if elapsed else "inf"
            label = "Cold start + check 1 URL" if size == 1 else f"Check {size:,} URLs"
            print(f"| {label} | {elapsed:.2f} s | {rss} KiB | {rate} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
