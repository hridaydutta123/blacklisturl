# Sources

| Source | Key needed? | What it checks | Notes |
|---|---|---|---|
| `local` | No | Bundled blocklist: 135,076 canonicalised defacement/phishing URLs + 2,122 defaced hosts | Works completely offline |
| `openphish` | No | OpenPhish community phishing feed | Cached via `blacklisturl update`; 6 h freshness by default |
| `safebrowsing` | Yes | Google Safe Browsing v4: malware, social engineering, unwanted software, potentially harmful applications | Free key; batched, 500 URLs per call |
| `virustotal` | Yes | VirusTotal v3 URL analysis | Free tier; one submission + poll per URL |
| `urlhaus` | Yes | abuse.ch URLhaus malware URLs | Free auth key; threat + tags reported |

## Keys

Free of charge:
- Google Safe Browsing: Google Cloud console > APIs & Services > Credentials
- VirusTotal: https://www.virustotal.com/gui/my-apikey
- URLhaus: https://urlhaus.abuse.ch/api/

Configuration (precedence order):

1. Environment variables: `BLACKLISTURL_GOOGLE_SAFE_BROWSING_KEY`,
   `BLACKLISTURL_VIRUSTOTAL_KEY`, `BLACKLISTURL_URLHAUS_KEY`.
2. `~/.config/blacklisturl/config.toml` (or `$BLACKLISTURL_CONFIG`).
3. Legacy `apikeys.txt` in the current directory, same format as the 2017
   script.

Keys are never printed, logged, or included in error messages.

## Service errors

A source that cannot be consulted (bad key, quota, network outage) is
reported on that URL's record and never aborts the run or blocks other
sources. That is why `--offline` mode exists: skip everything networked and
still get a verdict from the bundled blocklist and cached feeds.
