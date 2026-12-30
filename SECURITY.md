# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 1.x (latest minor) | yes |
| < 1.0 (the 2017 `checkBlackListing.py`) | no — use `legacy/` at your own risk |

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub's private vulnerability reporting](https://github.com/hridaydutta123/blacklisturl/security/advisories/new)
("Security" tab → "Report a vulnerability"). You will get an acknowledgement
within a few days and a fix or an explanation in the next patch release.

This tool handles API keys and queries third-party services with URLs you
give it. Reports that matter most to us: key leakage in output or logs,
unexpected network requests in `--offline` mode, and injection through
crafted URLs.

## Design notes

- API keys are read from environment variables or a config file, are sent
  only to the service they belong to, and are never printed, logged, or
  included in error messages.
- `--offline` performs no network access at all.
- `--follow-redirects` is opt-in and never reads response bodies (a one-byte
  `Range` request); do not use it on URLs whose hosts you do not want to
  contact.
- Remote responses are parsed as JSON or plain text, never executed.
