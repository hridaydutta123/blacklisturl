# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-30

Complete rewrite of the 2017 script as a typed, tested Python package. The
original `checkBlackListing.py` is preserved under `legacy/` for reference.

### Added

- `blacklisturl` command with four sub-commands: `check`, `services`, `update`, `info`.
- **Offline blocklist** bundled with the package: 135,076 canonicalised
  defacement/phishing URLs and 2,122 defaced hosts, derived from the bundled
  research corpus by `scripts/build_blocklist.py` (pre-keyed, 1.6 MB gzip).
- **OpenPhish** community phishing feed, cached locally (`blacklisturl update`).
- **Google Safe Browsing v4**, **VirusTotal v3** and **abuse.ch URLhaus** as
  optional online sources; errors from one source never abort a run.
- URL canonicalisation before lookup: case, IDNA, default ports, fragments,
  tracking parameters, query-parameter order.
- `--follow-redirects`: resolves short links with a one-byte `Range` request
  and checks every hop of the redirect chain.
- Output formats `table` (coloured on a TTY), `json` and `csv`; `-q` to print
  only flagged URLs; `-o FILE` to write the report.
- Exit codes: `0` clean, `1` at least one listed, `2` error — script-friendly.
- Flexible input: positional URLs, `-f FILE` (repeatable, `-` for stdin), plain
  lines or the `name<TAB>url` corpus format, extra lists via `--list FILE`.
- Key discovery from environment variables, a TOML config file, or the legacy
  `apikeys.txt`; placeholders are ignored and keys never appear in output.
- Type hints throughout (`py.typed`), 106 tests, `ruff` + `mypy --strict`
  clean, CI, MkDocs documentation site, MIT license.

### Removed

- **Web-of-Trust** — the public API was discontinued.
- **PhishTank** — the `checkurl` endpoint is behind a bot challenge and the
  data feed is no longer served; unusable for scripts.
- **VirusTotal v2** — retired; replaced by v3.
- `eval()` on remote responses (replaced by JSON parsing).
- Appending to `finalUrlSpam.csv` (replaced by explicit output).

### Changed

- Python 2.7 → Python 3.11+.
- Default branch renamed `master` → `main`.
- Datasets moved to `data/` and documented.

[1.0.0]: https://github.com/hridaydutta123/blacklisturl/compare/22319c7...v1.0.0
