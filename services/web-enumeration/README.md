# Web Enumeration

Independent of DNS Asset Discovery. Probes live HTTP(S) hosts and discovers
common files/folders/paths.

## Tools

| Tool | Role | Required? |
|------|------|-----------|
| Python httpx | Live HTTP probe fallback | Always (library) |
| ProjectDiscovery **httpx** binary | Richer live probe | Optional |
| Python path probe | Wordlist path checks | Always |
| **ffuf** binary | Faster path fuzzing | Optional |
| `data/wordlists/web-paths-small.txt` | Curated path list | Yes |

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
