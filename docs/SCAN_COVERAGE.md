# What Argus scans, and how

This is the coverage map for Sentinel Core (UI name: **Argus**): every stage, which tool runs in it, what that tool looks at, and what is off by default. For the service architecture, see [HOW_IT_WORKS.md](HOW_IT_WORKS.md). For enabling optional scanners, see [DEPLOYMENT.md](DEPLOYMENT.md). To OpenVAS-scan one VM on AWS, GCP, Azure, DigitalOcean, or Oracle Cloud, see [cloud-scans/README.md](cloud-scans/README.md).

---

## The short version

You give Argus a **target**: a domain, an IP, a URL, a CSV of hosts, or an AWS account. It then runs up to six stages:

| # | Stage | Question it answers | Touches the target? |
|--:|-------|---------------------|---------------------|
| 1 | Target Intelligence | Who owns this, and where is it hosted? | No (public records only) |
| 2 | Asset Discovery | What subdomains and IPs belong to it? | Mostly no (public sources, plus DNS) |
| 3 | Asset Classification | Which names are live, external, cloud, CDN, or dangling? | DNS only |
| 4 | Infrastructure Discovery | What ports, services, and websites are running? | **Yes**: port scans and HTTP requests |
| 5 | Web Enumeration (optional) | What paths and APIs do the websites expose? | **Yes**: crawling and path probes |
| 6 | Vulnerability Intelligence | What is actually wrong? | **Yes**: vulnerability scanners |

After stage 6, findings are enriched with public threat data (CVE details, known-exploited status, exploit likelihood), risk-scored, and turned into attack paths. AI analysis and Security Copilot are optional and work only on results already stored.

Two kinds of scanning exist throughout:

- **Passive / safe** (default): detection only. No exploit payloads, no brute force, no denial-of-service tests.
- **Active** (opt-in per scan, the "Active scan (intrusive)" checkbox): enables heavier checks such as OpenVAS, Nessus, Nuclei CVE templates, and the full ZAP attack scan. Each also needs a server-side switch.

---

## Ways to start a scan

| Entry point | What you give it | What runs |
|-------------|------------------|-----------|
| **Asset Scan** page (`/discovery`) | A domain or organization | All six stages, driven from the browser |
| **Scans** page / schedules | A domain | Same six stages, driven by the orchestrator in the background; can be one-time or recurring |
| **Vuln Intel** page | One URL / IP / domain, or a CSV of hosts | Stage 6 only |
| **AWS inventory API** | An AWS account (read-only keys) | Lists running EC2 instances, then stage 6 on their IPs |
| **AWS posture API** | An AWS account (read-only keys) | Prowler configuration checks on the account |

---

## Stage 1 — Target Intelligence (`:8006`)

Looks up public information about the target. Sends nothing to the target itself.

| Source | What it gives |
|--------|---------------|
| DNS | A, AAAA, MX, TXT, NS records and DNSSEC hints |
| WHOIS / RDAP | Registrar, dates, name servers, organization |
| ASN (BGPView) | Which network the IPs sit in, and who owns it |
| Certificate Transparency (crt.sh) | Certificates issued for the domain, which reveals subdomains |
| Organization | Known domains, IPs, ASNs, and brands grouped together |
| Cloud fingerprint | Matches the records above against AWS, Azure, Google Cloud, Cloudflare, Fastly, Akamai, DigitalOcean, Oracle and others |
| Passive OSINT (optional) | **Shodan** and **Censys** only when their API keys are set. Placeholders exist for urlscan, VirusTotal, SecurityTrails, ThreatFox, FOFA and BinaryEdge but are not wired |

Cloud detection here is a **label**, not a cloud scan. It means "this name points at AWS", not "Argus inspected the AWS account".

## Stage 2 — Asset Discovery (`:8007`)

Finds subdomains and the IPs they resolve to.

| Source | Needs a key? |
|--------|--------------|
| crt.sh, RapidDNS, Common Crawl, AlienVault OTX, urlscan | No (OTX and urlscan accept an optional key) |
| subfinder, amass, assetfinder, findomain | No (these are local tools that query public sources) |
| DNS brute force (wordlist of common names) | No |
| ASN enumeration, reverse DNS | No |
| Chaos, SecurityTrails | **Yes**, skipped when unset |
| Organization seed | Adds related domains only; no scanning |

## Stage 3 — Asset Classification (`:8008`)

Labels every discovered name using DNS and IP rules:

- **Live / Dead**: does it resolve?
- **External / Internal**: public or private IP?
- **Cloud provider, CDN, load balancer, reverse proxy**, from CNAME patterns
- **Dangling DNS**: a CNAME still pointing at a removed cloud resource (Azure, AWS, CloudFront, GitHub Pages, Heroku, Netlify, Vercel, and similar), which is a subdomain-takeover risk

Only names that are **Live and internet-reachable** move on to stage 4. Internal and dead names are kept in the inventory but not scanned, unless the include flags are turned on.

## Stage 4 — Infrastructure Discovery (`:8009`)

The first stage that sends real traffic to the hosts.

| Tool | What it does |
|------|--------------|
| **Masscan** | Very fast TCP port sweep to find candidate open ports |
| **Naabu** | Confirms those ports and finds ones Masscan missed |
| **Nmap** | Identifies the service and version on each open port |
| **httpx** | Checks which ports serve HTTP/HTTPS; records status, title, headers |
| **WhatWeb** | Fingerprints technologies (web server, framework, CMS) |
| **gowitness** | Takes a screenshot of each website |

The output is one row per host: ports, services, versions, technologies, URLs, screenshot. This drives which vulnerability scanners run in stage 6.

## Stage 5 — Web Enumeration (`:8010`, optional)

Finds content on the websites from stage 4.

| Tool | What it does |
|------|--------------|
| HTTP probe | Confirms which URLs are live |
| **Katana** | Crawls the site and collects API-looking endpoints |
| **Kiterunner** | Tries a small list of common API routes |
| Path probe (Python, optional **ffuf**) | Checks a wordlist of common paths |
| OpenAPI / Swagger parser | Fetches and reads API specs if exposed |

---

## Stage 6 — Vulnerability Intelligence (`:8011`)

### How Argus decides what to run on each host

Each host gets its own plan, based on what stage 4 found:

| If the host has... | These scanners are planned |
|--------------------|----------------------------|
| Any IP, open port, or website | Nessus, OpenVAS (still need active scan + server switch) |
| HTTPS (port 443/8443 or an https URL) | Nuclei, Nikto, testssl, sslscan, ZAP, secret scanners |
| HTTP (port 80/8080/8000/8888/3000 or an http URL) | Nuclei, Nikto, ZAP, secret scanners |
| An IP but no website | Nmap NSE |
| Port 22 open | Nmap NSE with SSH scripts |
| Port 445 open | Nmap NSE with SMB scripts |

Scanners not in the plan are recorded as `not_required_by_scan_plan`, so a skipped scanner always has a reason. You can also choose a subset of scanners for a scan.

### Order of execution

1. **Network and web scanners run first, in parallel**: Nmap NSE, Nessus, Nuclei, Nikto, ZAP, testssl, sslscan, secret scanners, API checks.
2. **OpenVAS runs after Nmap NSE**, scanning only the ports Nmap confirmed open. If Nmap found none, OpenVAS uses the ports from discovery, otherwise it is skipped.

### The scanners

| Scanner | Looks at | Default | What it finds |
|---------|----------|---------|---------------|
| **Nmap NSE** | Open ports and services | On | Service misconfigurations and known vulnerabilities, using safe scripts picked by service. No brute force, exploits, or DoS scripts |
| **Nuclei** | Websites | On | Exposed panels, misconfigurations, leaked files, default logins, takeovers, technology issues. **CVE templates only with active scan.** A second pass targets the detected technologies |
| **Nikto** | Websites | On | Outdated servers, dangerous files, default content, header problems |
| **ZAP baseline** | Websites | On (1 asset per bulk scan) | Passive web issues: missing security headers, cookie flags, information leaks. No attacks |
| **ZAP active** | Websites | **Off** | Full attack scan with SQL injection / XSS-style payloads. Needs `VI_PLUGIN_ZAP_ACTIVE_ENABLED=true` **and** active scan |
| **testssl** | HTTPS | On | Weak protocols and ciphers, certificate problems, known TLS vulnerabilities |
| **sslscan** | HTTPS | On | TLS versions and cipher configuration |
| **TruffleHog, Gitleaks, detect-secrets** | Pages fetched from the site | On | API keys, tokens, and passwords exposed in page content and JavaScript |
| **API security** | Endpoints found on the site | On | CORS misconfiguration, exposed HTTP methods, endpoints that work without auth, verbose errors. Read-only requests |
| **OpenVAS** | Open ports | **Off** | Broad network vulnerability tests (tens of thousands), with safe checks forced on and brute force, default-account and DoS families excluded. Needs `VI_PLUGIN_OPENVAS_ENABLED=true`, the `openvas` Compose profile, **and** active scan. Can log in over SSH to check installed packages when credentials are configured |
| **Nessus** | Open ports | **Off** | Same idea as OpenVAS, using a separate Nessus server you supply. Needs `VI_PLUGIN_NESSUS_ENABLED=true`, Nessus credentials, **and** active scan |

On this machine, OpenVAS is currently enabled in `.env`. Nessus and ZAP active are off.

### What happens to the findings

1. **Normalization**: every scanner's output becomes one shared finding format (severity, asset, evidence, references).
2. **De-duplication**: the same issue reported by two scanners is merged.
3. **Threat intelligence**, public sources by default:
   - **NVD**: CVE description and CVSS score
   - **CISA KEV**: is this CVE known to be exploited in the wild?
   - **EPSS**: probability it will be exploited
   - **MITRE**: weakness (CWE) and technique mapping
   - **AbuseIPDB, VirusTotal**: only when their keys are set
4. **Version matching**: compares detected product versions to a list of known-exploited CVEs. These are lower-confidence findings until a real scanner confirms the same CVE.
5. **Risk score**: combines severity, exploitability, and exposure.
6. **Attack surface**: rule-based attack paths per asset, mapped to MITRE ATT&CK, citing the findings each step relies on. No AI involved.

Results show on **Overview** and **Vuln Intel**, and can be exported as CSV or PDF.

### AI (optional, off by default)

- **AI Intelligence** writes an analysis of a completed scan.
- **Security Copilot** answers questions about stored findings.

Neither one scans anything. They only read what is already stored.

---

## AWS

Off by default (`VI_AWS_ENABLED=false`). Argus keeps running on your machine; AWS only needs a read-only IAM user or role with the `SecurityAudit` and `ViewOnlyAccess` policies. Nothing writes to AWS.

### EC2 inventory → host scan

- `GET /api/v1/vulnerability/aws/inventory` lists **running EC2 instances** in the chosen regions.
- `POST /api/v1/vulnerability/aws/scan` turns those instances into a host list and runs **stage 6** on them, exactly like a CSV scan.
- Public IPs are used by default. Private IPs (`AWS_PREFER_PRIVATE_IP=true`) only make sense if Argus runs inside that VPC.
- The instances' security groups must allow the scan traffic.

This covers EC2 only. It does not list Lambda, S3, RDS, ECS, or other services.

### Prowler posture scan

- `POST /api/v1/vulnerability/aws/posture` runs **Prowler** against the account; poll `GET .../aws/posture/{job_id}` for results.
- With `PROWLER_SERVICES` empty, it checks **all** services Prowler supports, including EC2 security groups, S3, IAM, Lambda, RDS, CloudTrail, KMS, encryption, and logging.
- Only failed checks are kept, keyed by resource ARN.
- Prowler is not in the default image. Build with `INSTALL_PROWLER=true` (adds about 2.8 GB).
- Results are saved as JSON, **not** in the scan database, so they do not appear on the scan pages or in AI analysis yet.

Lambda coverage means configuration checks (public function URLs, broad permissions, secrets in environment variables, logging). Argus does not download, invoke, or pentest Lambda code.

### Other clouds

GCP, Azure, DigitalOcean, and Oracle Cloud have no account login. A VM on those clouds can still be OpenVAS-scanned by public IP. Step-by-step guides: [cloud-scans/README.md](cloud-scans/README.md).

### Not covered

- Azure and Google Cloud accounts (only passive "hosted on" labels from stage 1/3)
- Kubernetes clusters, container images, and source code repositories

---

## Safety rails

- **Active scanning needs two switches**: the server flag for that scanner, and the per-scan "Active scan" checkbox. Either one off means the scanner is skipped with a reason.
- **Scan authorization**: each scan records who requested it, which hosts and CIDRs are allowed, and when that permission expires.
- **Safe defaults**: Nmap NSE uses safe scripts; OpenVAS forces safe checks and drops brute force, default accounts and DoS; ZAP runs baseline unless active is enabled.
- **Secrets**: scanner output is redacted before storage. Keys live in `.env`, never in the repository.

Only scan systems you own or have written permission to test.

---

## Known limits

- **Bare IPs start from guessed ports** (22, 80, 443, 8080, 8443). An unusual port such as Redis on 6379 is missed unless it appears in the CSV or URL (`http://host:6379`), or stage 4 discovered it.
- **Memory**: a large active scan with OpenVAS and Nuclei can exhaust an 8 GB Docker VM and kill the vulnerability service. Keep active bulk scans small.
- **ZAP** runs on at most one asset per bulk scan by default (`VI_PLUGIN_ZAP_MAX_ASSETS`).
- **Notifications** to Slack, email, or SIEM are stubs. In-app notifications are real.
- **Prowler results** are not in the scan database yet.
- **No UI for AWS** yet. Use the API.
