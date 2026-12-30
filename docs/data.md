# Data

The repository carries two research datasets from the original 2017 project:

| File | Rows | What |
|---|---:|---|
| `data/HiddenFraudulentURLs.csv` | 185,180 | Defacement/phishing sites, semicolon-separated |
| `data/FraudURL.csv` | 12 | Subset of the above, as shipped upstream |
| `data/name_and_url.txt` | 444,911 | `user<TAB>url` pairs — the original script's input format |

They ship as-is for provenance and bulk-check examples; see
[data/README.md](https://github.com/hridaydutta123/blacklisturl/blob/main/data/README.md) for schemas, counts and caveats. The
bundled blocklist shipped with the package is derived from them by
`scripts/build_blocklist.py` (pre-keyed so loading costs no per-entry
normalisation).

## Licence note

Only the blacklisturl code is MIT-licensed. The data files are carried over
without a new licence grant; redistributors should check whether their
jurisdiction requires separate terms.
