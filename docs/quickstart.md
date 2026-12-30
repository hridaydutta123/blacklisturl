# Quick start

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

Exit codes: **0** clean, **1** listed, **2** error — blacklisturl is a drop-in
filter for shell pipelines.

Check a whole file (one URL per line, or the `name<TAB>url` corpus format),
printing only flagged URLs:

```console
$ blacklisturl check -q -f urls.txt
http://www.babinet.cz/index.html   LISTED  local: phishing URL listed
http://12com.net/                  LISTED  local: host listed (defacement)
```

Configure keys:

```toml
# ~/.config/blacklisturl/config.toml
[safebrowsing]
key = "..."
[virustotal]
key = "..."
[urlhaus]
key = "..."
```

Or via environment variables:
`BLACKLISTURL_GOOGLE_SAFE_BROWSING_KEY`, `BLACKLISTURL_VIRUSTOTAL_KEY`,
`BLACKLISTURL_URLHAUS_KEY`. See `blacklisturl services`.

Full command reference: [cli.md](cli.md) · sources: [sources.md](sources.md).
