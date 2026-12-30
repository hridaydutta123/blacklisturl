# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-30

Initial release.

- Offline blocklist: 135,076 canonicalised defacement/phishing URLs plus 2,122 defaced hosts.
- Online sources: OpenPhish (no key), Google Safe Browsing v4, VirusTotal v3, abuse.ch URLhaus (keys).
- Table / JSON / CSV output; exit codes 0 / 1 / 2.
- Key discovery: environment variables, TOML config file, or legacy `apikeys.txt`.
- `ruff` + `mypy --strict`, 106 tests, CI, MkDocs documentation site, MIT license.

[1.0.0]: https://github.com/hridaydutta123/blacklisturl/releases/tag/v1.0.0
