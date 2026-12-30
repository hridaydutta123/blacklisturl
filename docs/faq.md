# FAQ

**Does it need API keys to do anything?**
No. The bundled blocklist and the cached OpenPhish feed work with no keys at
all. Keys unlock Safe Browsing, VirusTotal and URLhaus.

**Where do I put my keys?**
Run `blacklisturl services` — it creates `~/.config/blacklisturl/config.toml`
and prints the environment-variable names. Or set
`BLACKLISTURL_GOOGLE_SAFE_BROWSING_KEY`, `BLACKLISTURL_VIRUSTOTAL_KEY` and
`BLACKLISTURL_URLHAUS_KEY`.

**Are my keys ever printed?**
No. They are sent only to the service they belong to, and never appear in
output, logs, or error messages.

**Does `--offline` touch the network?**
No. It skips every network source. Cached feeds are still consulted.

**What does `--follow-redirects` actually do?**
It resolves short links with a one-byte `Range: bytes=0-0` request (the body is
never downloaded) and checks every hop of the redirect chain, not just the
landing page.

**Why is a host flagged but not the exact URL?**
Host-level entries cover sites defaced as a whole. Shared platforms (such as
`pastehtml.com` or `*.github.io`) stay at exact-URL granularity, so one phony
page does not condemn the whole host.

**Why is my clean URL flagged?**
The blocklist is a research corpus; some entries are stale. Use the online
sources for anything current, and open an issue if you see a clear false
positive.

**Can I use it as a library?**
Yes — see [library.md](library.md). `Checker` takes a list of `Service`
objects and returns `Report` objects.

**How do I run the tests?**
`pytest`. No network is used; canned responses come from `FakeAdapter` in
`tests/conftest.py`.
