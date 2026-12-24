# Scan a cloud VM with OpenVAS

These guides walk through an OpenVAS scan of **one virtual machine** on each major cloud. Argus stays on your machine. You do not install Argus inside the cloud account.

OpenVAS does not log into AWS, GCP, Azure, or any other provider. It only needs the VM’s **public IP**, and the VM firewall must allow the scan. Nmap NSE always runs first, because OpenVAS scans only the ports Nmap confirms are open.

| Provider | Guide | What you prepare |
|----------|--------|------------------|
| Amazon Web Services | [aws.md](aws.md) | EC2 instance, public IPv4, security group |
| Google Cloud | [gcp.md](gcp.md) | Compute Engine VM, external IP, VPC firewall |
| Microsoft Azure | [azure.md](azure.md) | Virtual machine, public IP, network security group |
| DigitalOcean | [digitalocean.md](digitalocean.md) | Droplet, public IPv4, cloud firewall |
| Oracle Cloud | [oracle.md](oracle.md) | Compute instance, public IP, security list or NSG |

## What these guides cover

- Host scan of a VM you own, using Nmap NSE and OpenVAS
- Optional UI path, which also still runs the normal web scanners
- API path limited to Nmap NSE + OpenVAS

## What they do not cover

- Listing every VM in the account. That exists today only for AWS EC2 (`POST /api/v1/vulnerability/aws/scan`). See [SCAN_COVERAGE.md](../SCAN_COVERAGE.md).
- Cloud configuration checks (IAM, buckets, serverless). AWS Prowler posture is separate and API-only.
- Private-only VMs with no public IP. Those cannot be reached from a laptop unless Argus itself runs inside that VPC or VNet.

Only scan machines you own or have written permission to test.
