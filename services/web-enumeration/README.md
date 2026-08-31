# Web Enumeration

Independent of DNS Asset Discovery. Probes live HTTP(S) hosts, discovers
common files/folders/paths, then finds API endpoints.

## Tools

| Tool | Role | Required? |
|------|------|-----------|
| Python httpx | Live HTTP probe fallback | Always (library) |
| ProjectDiscovery **httpx** binary | Richer live probe | Optional |
| Python path probe | Wordlist path checks | Always |
| **ffuf** binary | Faster path fuzzing | Optional |
| **Katana** | API crawling (JS/HTML) | Baked; skip if missing |
| **Kiterunner** (`kr`) | API route brute | Baked; skip if missing |
| OpenAPI parser | Swagger / OpenAPI 2–3 | Always (Python) |
| `data/wordlists/web-paths-small.txt` | Curated path list | Yes |
| `data/wordlists/api-routes-small.txt` | Small API route list | Yes (for Kiterunner) |

## API (via gateway)

`http://localhost:8000/api/v1/web-enum`

- `POST /scan`
- `GET /jobs`
- `GET /jobs/{id}`
- `GET /jobs/{id}/result`

## Permissions

- `webenum:read`
- `webenum:write`

## Notes

Does **not** modify or depend on the DNS discovery pipeline. Optional
`discovery_job_id` only *reads* resolved FQDNs from a finished discovery job.

API discovery runs only against already-live HTTP(S) URLs. Katana and
Kiterunner skip if their binaries are missing. Results land on
`WebEnumerationObject.api_endpoints` (`source`: `katana` | `kiterunner` |
`openapi`) and are not handed to Vulnerability Intelligence.
