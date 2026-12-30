# Performance

Measured on the project's CI-class runner (AMD EPYC, 4 vCPU, Python 3.13),
bundled blocklist only. Every number is reproducible.

| Workload | Wall time | Peak RSS | Per URL |
|---|---:|---:|---:|
| Cold start + check 1 URL | **0.16 – 0.26 s** | 80 MiB | — |
| Check 20,000 URLs | **0.63 s** | 84 MiB | ~32k URLs/s |
| Check 100,000 URLs | **2.25 s** | 149 MiB | ~44k URLs/s |

Reproduce:

```sh
head -n 100000 data/name_and_url.txt > /tmp/urls.txt
time blacklisturl check --offline -q -f /tmp/urls.txt
```

The blocklist is pre-keyed at build time, so startup is one 1.6 MB gzip read
and one JSON parse — no per-entry normalisation. Memory stays bounded per
batch; reports are only kept until printed.

Online sources add their own latency (one HTTP round-trip per 500 URLs for
Safe Browsing, one submission + poll per URL for VirusTotal). Batch large jobs
and run them during off-peak quota windows.
