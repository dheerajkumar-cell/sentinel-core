# Scan an AWS EC2 instance with OpenVAS

OpenVAS does not log into AWS. It scans the instance’s public IP. Nmap NSE runs first and finds the open ports; OpenVAS then tests only those ports.

This is a host scan of one EC2 instance. It is not the AWS inventory import, and it is not the Prowler account check.

## 1. Prepare the EC2 instance

Use an instance you own.

1. Give it a **public IPv4 address**. A private-only instance cannot be reached from this Mac.
2. In **EC2 → Security groups**, edit the group attached to the instance. Add inbound TCP rules from **your current public IP** to the ports you want tested. For a first run, 22, 80, and 443 are enough.
3. Note the public IPv4 address, for example `3.x.x.x`. The public DNS name also works if the instance has one.
4. Do not open the instance to the whole internet unless this is a throwaway lab machine.

If the security group allows the ports but the scan still finds nothing, check the instance OS firewall (`ufw`, `firewalld`, Windows Firewall) as well.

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
2. Choose a single target and enter the instance IP, or `http://<public-ip>` if it serves a website.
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
  "name": "aws-ec2-openvas"
}
```

Use the URL form if the service is not on 80/443. A bare IP starts from guessed ports 22, 80, 443, 8080, and 8443 until Nmap confirms what is actually open.

## 4. What to expect

An OpenVAS scan of one host often takes several minutes, sometimes longer. Findings show on **Vuln Intel** with scanner `openvas`.

If OpenVAS is skipped, the usual reasons are: Active scan was off, Include OpenVAS was off, the security group blocked the scan, or Nmap found no open ports.
