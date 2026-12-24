# Scan a DigitalOcean droplet with OpenVAS

OpenVAS does not log into DigitalOcean. It scans the droplet’s public IP. Nmap NSE runs first and finds the open ports; OpenVAS then tests only those ports.

Argus cannot list droplets from a DigitalOcean account. You enter the droplet IP yourself.

## 1. Prepare the droplet

Use a droplet you own.

1. Give it a **public IPv4 address**. Every normal droplet has one; a VPC-only droplet with no public IP cannot be reached from this Mac.
2. If a **DigitalOcean Cloud Firewall** is attached, add inbound TCP rules from **your current public IP** to the ports you want tested. For a first run, 22, 80, and 443 are enough. If no cloud firewall is attached, the droplet is reachable on whatever the guest OS allows.
3. Note the public IPv4 address, for example `164.x.x.x`.
4. Do not open the droplet to the whole internet unless this is a throwaway lab machine.

If the cloud firewall allows the ports but the scan still finds nothing, check the guest OS firewall (`ufw` is common on Ubuntu droplets).

## 2. Start Argus with OpenVAS

```bash
cd /Users/dheeraj/Projects/sentinel-core
docker compose --profile openvas up -d
```

Wait until `openvasd` is healthy. The first start can take several minutes while the vulnerability feed loads.

Open [http://localhost:3000](http://localhost:3000) and sign in.

## 3. Run the scan

### From the UI

1. Open **Vuln Intel**.
2. Choose a single target and enter the droplet IP, or `http://<public-ip>` if it serves a website.
3. Turn on **Active scan (intrusive)** and confirm.
4. Check **Include OpenVAS**. Leave Nessus off.
5. Start the scan.

The UI always keeps Nmap NSE, because OpenVAS needs it. With Active scan on, the UI also still runs the normal web scanners such as Nuclei and Nikto. It cannot do OpenVAS-only.

### OpenVAS + Nmap only, via the API

That is the closest “only OpenVAS” path. After login, the scan body is:

```json
{
  "target": "http://<public-ip>",
  "active_scan": true,
  "scanners": ["nmap_nse", "openvas"],
  "name": "digitalocean-droplet-openvas"
}
```

Use the URL form if the service is not on 80/443. A bare IP starts from guessed ports 22, 80, 443, 8080, and 8443 until Nmap confirms what is actually open.

## 4. What to expect

An OpenVAS scan of one host often takes several minutes, sometimes longer. Findings show on **Vuln Intel** with scanner `openvas`.

If OpenVAS is skipped, the usual reasons are: Active scan was off, Include OpenVAS was off, the cloud firewall or guest firewall blocked the scan, or Nmap found no open ports.
