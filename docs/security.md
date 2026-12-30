# Security

Please report vulnerabilities privately through
[GitHub's private vulnerability reporting](https://github.com/hridaydutta123/blacklisturl/security/advisories/new).

## Supported versions

| Version | Supported |
|---|---|
| latest 1.x | yes |
| earlier | no |

## Design notes

- API keys are sent only to the service they belong to; they are never printed,
  logged, or included in error messages.
- `--offline` performs no network access at all.
- `--follow-redirects` is opt-in and reads only headers (one-byte `Range`
  request); do not point it at hosts you do not want to contact.
- Remote responses are parsed as JSON or plain text — never executed.

See [SECURITY.md](https://github.com/hridaydutta123/blacklisturl/blob/main/SECURITY.md).
