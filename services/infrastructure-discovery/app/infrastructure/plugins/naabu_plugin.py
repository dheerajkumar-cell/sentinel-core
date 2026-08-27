"""Naabu — fast TCP port discovery plugin (Step 2).

Validates Masscan candidates and discovers additional ports Masscan may have
missed. Runs against hostnames and resolved IPs.
"""

from __future__ import annotations

from typing import Any

from app.infrastructure.plugins.base import InfraPlugin, PluginContext, PluginResult
from app.infrastructure.plugins.helpers import parse_json_lines, run_cmd, which


class NaabuPlugin(InfraPlugin):
    name = "naabu"
    version = "1.0.0"
    requires_binary = "naabu"

    def __init__(self, settings: Any) -> None:
        self._settings = settings

    def _hosts(self, context: PluginContext) -> list[str]:
        hosts: list[str] = []
        if context.hostname:
            hosts.append(context.hostname)
        for ip in context.ips or []:
            ip_s = str(ip).strip()
            if ip_s and ip_s not in hosts:
                hosts.append(ip_s)
        return hosts

    async def execute(self, context: PluginContext) -> PluginResult:
        result = PluginResult(plugin=self.name)
        binary = which("naabu")
        if not binary:
            result.skipped = True
            result.skipped_reason = "naabu binary not found"
            result.mark_done()
            return result

        hosts = self._hosts(context)
        if not hosts:
            result.skipped = True
            result.skipped_reason = "no hostname or IP for naabu"
            result.mark_done()
            return result

        mode = getattr(self._settings, "port_scan_mode", "top100")
        args = [
            binary,
            "-host",
            ",".join(hosts),
            "-silent",
            "-json",
            "-disable-update-check",
            "-scan-type",
            "connect",
            "-rate",
            str(self._settings.scan_rate_limit),
        ]

        if mode == "full":
            args += ["-p", "-"]
        elif mode == "custom" and self._settings.custom_ports:
            args += ["-p", self._settings.custom_ports]
        else:
            count = (
                self._settings.port_count_for_mode()
                if hasattr(self._settings, "port_count_for_mode")
                else self._settings.top_ports
            )
            args += ["-top-ports", str(count)]

        code, out, err = await run_cmd(
            args,
            timeout=self._settings.plugin_timeout_seconds,
            retries=getattr(self._settings, "plugin_retries", 0),
            retry_delay_seconds=getattr(self._settings, "plugin_retry_delay_seconds", 1.0),
        )
        if code not in (0, 1) and not out:
            result.error = err[:300] or f"naabu exit {code}"
            result.mark_done()
            return result

        open_ports: list[dict[str, Any]] = []
        for row in parse_json_lines(out):
            port = row.get("port") or row.get("Port")
            if port is None:
                continue
            try:
                p = int(port)
            except (TypeError, ValueError):
                continue
            open_ports.append(
                {
                    "port": p,
                    "protocol": str(row.get("protocol") or row.get("Protocol") or "tcp"),
                    "state": "open",
                    "service": None,
                    "version": None,
                }
            )

        # Deduplicate
        seen: set[int] = set()
        unique = []
        for p in open_ports:
            if p["port"] in seen:
                continue
            seen.add(p["port"])
            unique.append(p)

        result.normalized = {
            "ports": unique,
            "open_ports": [p["port"] for p in unique],
            "closed_ports": [],
            "filtered_ports": [],
            "scan_time_seconds": None,
            "mode": mode,
            "hosts": hosts,
        }
        result.mark_done()
        return result
