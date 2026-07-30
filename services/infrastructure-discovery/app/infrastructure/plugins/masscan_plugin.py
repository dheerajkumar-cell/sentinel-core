"""Masscan — very fast large-scale TCP port discovery (Step 1).

Identifies candidate open ports at high speed. Results are later validated
and merged with Naabu in the port-correlation step; Masscan output is never
exposed to callers as raw scanner data.

Supports single IPs, multiple resolved IPs, and CIDR targets.
"""

from __future__ import annotations

import re
from typing import Any

from app.infrastructure.plugins.base import InfraPlugin, PluginContext, PluginResult
from app.infrastructure.plugins.helpers import parse_json, run_cmd, which

_PORT_LINE_RE = re.compile(
    r'"port"\s*:\s*(\d+).*?"proto"\s*:\s*"(\w+)"', re.IGNORECASE
)


class MasscanPlugin(InfraPlugin):
    name = "masscan"
    version = "1.0.0"
    requires_binary = "masscan"

    def __init__(self, settings: Any) -> None:
        self._settings = settings

    def _port_spec(self) -> str:
        mode = getattr(self._settings, "port_scan_mode", "top100")
        if mode == "full":
            return "1-65535"
        if mode == "custom" and getattr(self._settings, "custom_ports", ""):
            return self._settings.custom_ports
        count = self._settings.port_count_for_mode() if hasattr(
            self._settings, "port_count_for_mode"
        ) else 100
        # Masscan has no "top ports" concept; approximate with the most
        # commonly exposed range plus a broader scan for top1000 modes.
        if count >= 1000:
            return "1-10000"
        return "1-1024,1433,1521,2049,3000,3306,3389,5000,5432,5900,6379,8000,8008,8080,8081,8443,8888,9000,9090,9200,9300,27017"

    def _targets(self, context: PluginContext) -> list[str]:
        targets: list[str] = []
        for cidr in context.cidrs or []:
            c = str(cidr).strip()
            if c and c not in targets:
                targets.append(c)
        for ip in context.ips or []:
            ip_s = str(ip).strip()
            if ip_s and ip_s not in targets:
                targets.append(ip_s)
        return targets

    def _parse_output(self, out: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        parsed = parse_json(out)
        if isinstance(parsed, list):
            for entry in parsed:
                if not isinstance(entry, dict):
                    continue
                for p in entry.get("ports") or []:
                    port = p.get("port")
                    if port is None:
                        continue
                    try:
                        rows.append(
                            {
                                "port": int(port),
                                "protocol": str(p.get("proto") or "tcp"),
                            }
                        )
                    except (TypeError, ValueError):
                        continue
        if rows:
            return rows
        # Fallback: masscan JSON can be truncated/malformed if the process was
        # killed mid-scan; regex-extract whatever port/proto pairs exist.
        for match in _PORT_LINE_RE.finditer(out):
            try:
                rows.append({"port": int(match.group(1)), "protocol": match.group(2)})
            except (TypeError, ValueError):
                continue
        return rows

    async def execute(self, context: PluginContext) -> PluginResult:
        result = PluginResult(plugin=self.name)
        binary = which("masscan")
        if not binary:
            result.skipped = True
            result.skipped_reason = "masscan binary not found"
            result.mark_done()
            return result

        # Masscan operates on IPs/CIDRs, not hostnames.
        targets = self._targets(context)
        if not targets:
            result.skipped = True
            result.skipped_reason = "no resolved IP/CIDR for masscan target"
            result.mark_done()
            return result

        args = [
            binary,
            *targets,
            "-p",
            self._port_spec(),
            "--rate",
            str(getattr(self._settings, "masscan_rate_limit", 1000)),
            "-oJ",
            "-",
        ]
        timeout = getattr(
            self._settings, "masscan_timeout_seconds", None
        ) or self._settings.plugin_timeout_seconds
        code, out, err = await run_cmd(
            args,
            timeout=timeout,
            retries=getattr(self._settings, "plugin_retries", 0),
            retry_delay_seconds=getattr(self._settings, "plugin_retry_delay_seconds", 1.0),
        )
        if not out.strip():
            # Common on hosts without CAP_NET_RAW / root — degrade gracefully
            # so Naabu still covers port discovery.
            result.skipped = True
            result.skipped_reason = (err[:200] or f"masscan exit {code}, no output")
            result.mark_done()
            return result

        rows = self._parse_output(out)
        seen: set[int] = set()
        unique: list[dict[str, Any]] = []
        for row in rows:
            if row["port"] in seen:
                continue
            seen.add(row["port"])
            unique.append(
                {
                    "port": row["port"],
                    "protocol": row["protocol"],
                    "state": "open",
                    "service": None,
                    "version": None,
                }
            )

        result.normalized = {
            "ports": unique,
            "open_ports": [p["port"] for p in unique],
            "targets": targets,
            "port_spec": self._port_spec(),
        }
        result.mark_done()
        return result
