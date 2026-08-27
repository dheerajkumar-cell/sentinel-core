#!/usr/bin/env python3
"""HTTP entry point: chain existing gateway APIs through Vulnerability Intelligence.

Mirrors the frontend discovery chain (Discovery → TI → Classification → Infra)
and adds the missing Infra → VI handoff via ``infrastructure_result``.

Does not redesign scan-orchestrator. Requires a running stack (gateway + stage
services) and a valid JWT.

Usage:
  export SENTINEL_TOKEN=...   # or SENTINEL_EMAIL + SENTINEL_PASSWORD
  export GATEWAY_URL=http://localhost:8000
  python scripts/run_asset_pipeline.py --target example.com
  python scripts/run_asset_pipeline.py --target example.com --sync-vi
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any, Optional


def _req(
    method: str,
    url: str,
    *,
    token: Optional[str] = None,
    body: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    data = None
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=120) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {url} -> {exc.code}: {detail}") from exc


def _login(gateway: str, email: str, password: str) -> str:
    body = _req(
        "POST",
        f"{gateway}/api/v1/auth/login",
        body={"email": email, "password": password},
    )
    token = body.get("access_token") or body.get("token")
    if not token:
        raise RuntimeError(f"login response missing token: {body}")
    return str(token)


def _poll(
    gateway: str,
    token: str,
    path: str,
    *,
    interval: float = 2.0,
    max_attempts: int = 180,
) -> dict[str, Any]:
    terminal = {"completed", "failed", "cancelled", "partial"}
    job: dict[str, Any] = {}
    for _ in range(max_attempts):
        job = _req("GET", f"{gateway}{path}", token=token)
        status = str(job.get("status") or "").lower()
        if status in terminal:
            return job
        time.sleep(interval)
    raise TimeoutError(f"timed out polling {path}: last={job}")


def run_pipeline(
    *,
    gateway: str,
    token: str,
    target: str,
    kind: str = "domain",
    organization_name: Optional[str] = None,
    sync_vi: bool = False,
    skip_intelligence: bool = False,
) -> dict[str, Any]:
    seed = {
        "value": target,
        "kind": kind,
        "organization_name": organization_name,
        "sync": False,
        "use_cache": False,
    }
    report: dict[str, Any] = {
        "entry_point": "scripts/run_asset_pipeline.py",
        "gateway": gateway,
        "target": {"value": target, "kind": kind},
        "stages": {},
    }

    # 1) Asset Discovery
    d_job = _req("POST", f"{gateway}/api/v1/discovery/scan", token=token, body=seed)
    d_done = _poll(gateway, token, f"/api/v1/discovery/jobs/{d_job['id']}")
    report["stages"]["discovery"] = {
        "job_id": d_done.get("id"),
        "status": d_done.get("status"),
        "has_result": bool(d_done.get("result")),
    }
    if d_done.get("status") == "failed" or not d_done.get("result"):
        report["success"] = False
        report["error"] = d_done.get("error_message") or "discovery failed"
        return report

    # 2) Target Intelligence (optional; UI always runs it)
    intel_profile = None
    if not skip_intelligence:
        i_job = _req(
            "POST", f"{gateway}/api/v1/intelligence/gather", token=token, body=seed
        )
        i_done = _poll(gateway, token, f"/api/v1/intelligence/jobs/{i_job['id']}")
        intel_profile = i_done.get("profile")
        report["stages"]["target_intelligence"] = {
            "job_id": i_done.get("id"),
            "status": i_done.get("status"),
            "has_profile": bool(intel_profile),
        }

    # 3) Classification
    c_body = {
        **seed,
        "discovery_result": d_done["result"],
        "intelligence_profile": intel_profile,
    }
    c_job = _req(
        "POST", f"{gateway}/api/v1/classification/classify", token=token, body=c_body
    )
    c_done = _poll(gateway, token, f"/api/v1/classification/jobs/{c_job['id']}")
    report["stages"]["classification"] = {
        "job_id": c_done.get("id"),
        "status": c_done.get("status"),
        "has_result": bool(c_done.get("result")),
    }
    if c_done.get("status") == "failed" or not c_done.get("result"):
        report["success"] = False
        report["error"] = c_done.get("error_message") or "classification failed"
        return report

    # 4) Infrastructure Discovery
    infra_body = {
        **seed,
        "classification_result": c_done["result"],
        "discovery_result": d_done["result"],
        "intelligence_profile": intel_profile,
    }
    infra_job = _req(
        "POST", f"{gateway}/api/v1/infrastructure/scan", token=token, body=infra_body
    )
    infra_done = _poll(
        gateway, token, f"/api/v1/infrastructure/jobs/{infra_job['id']}"
    )
    report["stages"]["infrastructure"] = {
        "job_id": infra_done.get("id"),
        "status": infra_done.get("status"),
        "has_result": bool(infra_done.get("result")),
    }
    if infra_done.get("status") == "failed" or not infra_done.get("result"):
        # Prefer /report when result blob shape differs
        try:
            report_obj = _req(
                "GET",
                f"{gateway}/api/v1/infrastructure/jobs/{infra_job['id']}/report",
                token=token,
            )
            infra_result = report_obj
            report["stages"]["infrastructure"]["has_result"] = True
        except RuntimeError:
            report["success"] = False
            report["error"] = infra_done.get("error_message") or "infrastructure failed"
            return report
    else:
        infra_result = infra_done["result"]
        try:
            infra_result = _req(
                "GET",
                f"{gateway}/api/v1/infrastructure/jobs/{infra_job['id']}/report",
                token=token,
            )
        except RuntimeError:
            pass

    # 5) Vulnerability Intelligence (P0 handoff)
    vi_accepted = _req(
        "POST",
        f"{gateway}/api/v1/vulnerability/scan",
        token=token,
        body={"infrastructure_result": infra_result, "sync": sync_vi},
    )
    scan_id = vi_accepted.get("scan_id") or vi_accepted.get("id")
    report["stages"]["vulnerability"] = {
        "scan_id": scan_id,
        "source": vi_accepted.get("source"),
        "accepted": vi_accepted,
    }
    if not scan_id:
        report["success"] = False
        report["error"] = "VI did not return scan_id"
        return report

    if sync_vi and vi_accepted.get("status") in {"completed", "failed"}:
        vi_done = vi_accepted
    else:
        vi_done = _poll(
            gateway,
            token,
            f"/api/v1/vulnerability/scan/{scan_id}",
            interval=3.0,
            max_attempts=240,
        )
    results = _req(
        "GET",
        f"{gateway}/api/v1/vulnerability/scan/{scan_id}/results",
        token=token,
    )
    report["stages"]["vulnerability"].update(
        {
            "status": vi_done.get("status"),
            "findings": len(results.get("findings") or []),
            "results_status": results.get("status"),
        }
    )
    report["success"] = str(vi_done.get("status") or "").lower() in {
        "completed",
        "partial",
    }
    report["results_preview"] = {
        "target": results.get("target"),
        "findings": len(results.get("findings") or []),
        "execution_summary": results.get("execution_summary"),
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--gateway", default=os.environ.get("GATEWAY_URL", "http://localhost:8000"))
    parser.add_argument("--target", required=True, help="Authorized domain/IP/CIDR to scan")
    parser.add_argument("--kind", default="domain")
    parser.add_argument("--organization-name", default=None)
    parser.add_argument("--token", default=os.environ.get("SENTINEL_TOKEN"))
    parser.add_argument("--email", default=os.environ.get("SENTINEL_EMAIL", "admin@sentinel.local"))
    parser.add_argument("--password", default=os.environ.get("SENTINEL_PASSWORD", "admin"))
    parser.add_argument("--sync-vi", action="store_true", help="Ask VI to run sync if supported")
    parser.add_argument("--skip-intelligence", action="store_true")
    parser.add_argument("--out", type=str, default=None)
    args = parser.parse_args()

    token = args.token
    if not token:
        token = _login(args.gateway.rstrip("/"), args.email, args.password)

    report = run_pipeline(
        gateway=args.gateway.rstrip("/"),
        token=token,
        target=args.target,
        kind=args.kind,
        organization_name=args.organization_name,
        sync_vi=args.sync_vi,
        skip_intelligence=args.skip_intelligence,
    )
    text = json.dumps(report, indent=2)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 0 if report.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())
