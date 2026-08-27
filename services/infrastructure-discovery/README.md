# Infrastructure Discovery Engine

Asset Scan Pipeline — **Stage 4 / Infrastructure Discovery**.

Consumes the Asset Classification/Intelligence output and discovers what is
running on every **Live + Internet-Reachable** asset (root domain,
subdomains, resolved IPv4/IPv6).

Does **not**:
- CVE / vulnerability scanning
- Nuclei / Nikto / ZAP / Trivy
- SSL security analysis
- Secret detection

Those belong to the next phase (Vulnerability Intelligence).

## Pipeline (per asset)

1. **Masscan** + **Naabu** run **concurrently** — fast candidate port discovery
   (Top 100 / Top 1000 / Full / Custom ports, CIDR-capable).
2. **Port Correlation** — merge Masscan + Naabu candidates into one
   deduplicated port list. Every port tracks `scanner_sources` (which
   scanner(s) found it) and a `confidence` score (0.7 single-source, 0.99
   both agree).
3. **Nmap** — deep service/version/banner/TLS/OS detection, run **only**
   against the correlated port list (never a blind full scan). Ports Nmap
   confirms are bumped to `confidence=1.0` and gain `"nmap"` in
   `scanner_sources`. Optional safe/informational NSE scripts
   (`banner,http-title,ssl-cert` — never vuln/exploit categories) behind
   `ID_NMAP_SAFE_SCRIPTS_ENABLED`.
4. **HTTPX** — auto-detects HTTP/HTTPS services on the discovered ports.
5. **WhatWeb** + **Wappalyzer** (future plugin slot) — technology
   fingerprinting, **only** runs if HTTPX confirmed a live service.
6. **Gowitness** — screenshot capture, **only** runs if HTTPX confirmed a
   live service.

Every plugin implements `initialize()` / `execute()` / `normalize()` /
`cleanup()` and is independently replaceable via
`app/infrastructure/plugins/registry.py`. Raw scanner output is never
exposed — only normalized objects.

## Plugins (replaceable)

| Plugin | Purpose | Notes |
|--------|---------|-------|
| Masscan | Fast large-scale TCP port discovery | binary optional; requires resolved IP + raw-socket capability |
| Naabu | TCP port discovery (validates/extends Masscan) | binary optional |
| Nmap | Deep service/version/OS detection | binary optional; ports from correlated Masscan+Naabu list only |
| httpx | HTTP probing | binary preferred; Python fallback |
| WhatWeb | Technology fingerprinting | **v0.6.4** baked in; HTTP(S) URLs from httpx only; heuristic fallback if binary missing |
| Wappalyzer | Future plugin | skipped stub |
| gowitness | Screenshots | **v3.1.1** baked in; Chromium; HTTP(S) URLs from httpx only; files under `ID_SCREENSHOT_DIR` |

## Port object

```json
{
  "port": 443,
  "protocol": "tcp",
  "state": "open",
  "service": "https",
  "version": "nginx 1.18",
  "banner": null,
  "tls": true,
  "host_script_output": [],
  "scanner_sources": ["masscan", "naabu", "nmap"],
  "confidence": 1.0
}
```

## Asset selection

An asset is scanned when classification marked it `asset_state=Live` **and**
either `internet_reachable=true` or (when that flag is absent)
`exposure=External`. Internal/dead assets are skipped by default
(`ID_INCLUDE_INTERNAL`, `ID_INCLUDE_DEAD` opt back in).

## API

Gateway: `http://localhost:8000/api/v1/infrastructure`

- `POST /scan`
- `GET /jobs`, `/jobs/{id}`, `/jobs/{id}/report`
- `GET /jobs/{id}/assets/{asset_id}`
- `GET /jobs/{id}/ports`
- `GET /jobs/{id}/technologies`
- `WS /ws/jobs/{id}`

OpenAPI: `http://localhost:8009/docs`

## Key settings

| Env var | Default | Purpose |
|---|---|---|
| `ID_PORT_SCAN_MODE` | `top100` | `top100` \| `top1000` \| `full` \| `custom` |
| `ID_TOP_PORTS` | `100` | Port count for custom modes |
| `ID_CUSTOM_PORTS` | `` | Explicit port list/ranges |
| `ID_SCAN_RATE_LIMIT` | `500` | Naabu packets/sec |
| `ID_MASSCAN_RATE_LIMIT` | `1000` | Masscan packets/sec |
| `ID_PLUGIN_RETRIES` | `2` | Retries on plugin command timeout / empty failure |
| `ID_PLUGIN_RETRY_DELAY_SECONDS` | `1.0` | Base backoff between retries |
| `ID_NMAP_SAFE_SCRIPTS_ENABLED` | `false` | Enable safe/informational NSE scripts |
| `ID_INCLUDE_INTERNAL` | `false` | Also scan internal/non-reachable assets |
| `ID_INCLUDE_DEAD` | `false` | Also scan dead assets |
| `ID_ASSET_CONCURRENCY` | `4` | Concurrent assets scanned per job |

## Permissions

- `infrastructure:read`
- `infrastructure:write`
