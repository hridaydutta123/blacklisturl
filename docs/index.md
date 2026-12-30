# blacklisturl

Check URLs against an offline blocklist and online threat-intelligence services — from the command line, with keys or without.

```sh
pipx install git+https://github.com/hridaydutta123/blacklisturl
```

```console
$ blacklisturl check --offline --sources local \
    'http://WWW.Babinet.cz/index.html?utm_source=twitter' 'https://example.com/'
URL                                                  STATUS  DETAIL
-----------------------------------------------------------------
http://WWW.Babinet.cz/index.html?utm_source=twitter  LISTED  local: phishing URL listed
https://example.com/                                 clean   local: not listed
$ echo $?
1
```

| Source | Needs a key? | What it adds |
|---|---|---|
| `local` | no | 135,076 URLs + 2,122 defaced hosts (bundled blocklist) |
| `openphish` | no | OpenPhish community phishing feed (cached) |
| `safebrowsing` | yes | Google Safe Browsing v4 |
| `virustotal` | yes | VirusTotal v3 |
| `urlhaus` | yes | abuse.ch URLhaus |

See `blacklisturl services` after installation for where to add keys.
```
