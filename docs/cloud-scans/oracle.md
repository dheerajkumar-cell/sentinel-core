# Scan an Oracle Cloud instance with OpenVAS

OpenVAS does not log into Oracle Cloud. It scans the instance’s public IP. Nmap NSE runs first and finds the open ports; OpenVAS then tests only those ports.

Argus cannot list Compute instances from an OCI tenancy. You enter the instance IP yourself.

## 1. Prepare the OCI instance

Use an instance you own.

1. Give it a **public IP address**. A private-only instance cannot be reached from this Mac.
2. Allow inbound TCP from **your current public IP** to the ports you want tested. Do this on the subnet **security list**, or on a **network security group** attached to the VNIC. For a first run, 22, 80, and 443 are enough.
3. Note the public IP, for example `129.x.x.x`.
4. Do not open the instance to the whole internet unless this is a throwaway lab machine.

Oracle Linux images often also run a host firewall (`firewalld` or iptables). If the VCN rules allow the ports but the scan still finds nothing, open the same ports on the instance itself.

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
  "name": "oci-instance-openvas"
}
```

Use the URL form if the service is not on 80/443. A bare IP starts from guessed ports 22, 80, 443, 8080, and 8443 until Nmap confirms what is actually open.

## 4. What to expect

An OpenVAS scan of one host often takes several minutes, sometimes longer. Findings show on **Vuln Intel** with scanner `openvas`.

If OpenVAS is skipped, the usual reasons are: Active scan was off, Include OpenVAS was off, the security list / NSG or host firewall blocked the scan, or Nmap found no open ports.
