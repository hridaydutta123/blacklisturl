# Release notes

See [CHANGELOG.md](https://github.com/hridaydutta123/blacklisturl/blob/main/CHANGELOG.md).

## 1.0.0 — 2026-12-30

Complete rewrite of the 2017 `checkBlackListing.py` as a typed, tested Python
package. Highlights:

- Offline blocklist: 135,076 canonicalised URLs + 2,122 defaced hosts.
- OpenPhish feed (no key), Safe Browsing v4, VirusTotal v3, URLhaus (keys).
- Table / JSON / CSV output; exit codes 0 / 1 / 2.
- Key discovery: env > TOML config > legacy `apikeys.txt`.
- `ruff` + `mypy --strict`, 106 tests, CI + docs site.

The original script is preserved under `legacy/` for reference.
