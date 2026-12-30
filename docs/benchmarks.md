# Benchmarks

Measured on the project's CI-class runner (AMD EPYC, 4 vCPU, Python 3.13),
bundled blocklist only. Every number is reproducible with
[`bench/bench.py`](https://github.com/hridaydutta123/blacklisturl/blob/main/bench/bench.py).

| Workload | Wall time | Peak RSS | Per URL |
|---|---:|---:|---:|
| Cold start + check 1 URL | **0.16 – 0.26 s** | 80 MiB | — |
| Check 20,000 URLs | **0.63 s** | 84 MiB | ~32k URLs/s |
| Check 100,000 URLs | **2.25 s** | 149 MiB | ~44k URLs/s |

Reproduce:

```sh
python bench/bench.py
python bench/bench.py --max 100000
```

The blocklist is pre-keyed at build time, so startup is one 1.6 MB gzip read
and one JSON parse — no per-entry normalisation. Memory stays bounded per
batch; reports are only kept until printed.

Online sources add their own latency (one HTTP round-trip per 500 URLs for
Safe Browsing, one submission + poll per URL for VirusTotal). Batch large
jobs and run them during off-peak quota windows.
