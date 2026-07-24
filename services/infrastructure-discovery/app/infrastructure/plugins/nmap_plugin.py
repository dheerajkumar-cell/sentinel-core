"""Nmap — service/version detection on discovered ports."""

from __future__ import annotations

import re
from typing import Any
from xml.etree import ElementTree

from app.infrastructure.plugins.base import InfraPlugin, PluginContext, PluginResult
from app.infrastructure.plugins.helpers import run_cmd, which


class NmapPlugin(InfraPlugin):
    name = "nmap"
    version = "1.0.0"
    requires_binary = "nmap"

    def __init__(self, settings: Any) -> None:
        self._settings = settings

    async def execute(self, context: PluginContext) -> PluginResult:
        result = PluginResult(plugin=self.name)
        binary = which("nmap")
        if not binary:
            result.skipped = True
            result.skipped_reason = "nmap binary not found"
            result.mark_done()
            return result

        ports = context.open_ports
        if not ports:
            result.skipped = True
            result.skipped_reason = "no confirmed open ports from masscan/naabu correlation"
            result.mark_done()
            return result

        target = context.ips[0] if context.ips else context.hostname
        port_list = ",".join(str(p) for p in sorted(set(ports))[:200])
        args = [
            binary,
            "-Pn",
            "-sV",
            "--version-light",
            "-oX",
            "-",
            "-p",
            port_list,
        ]
        if getattr(self._settings, "nmap_safe_scripts_enabled", False):
            # Informational-only NSE scripts (banner grab, HTTP title, TLS
            # cert details). Explicitly avoids "vuln"/"exploit" categories —
            # this phase performs no vulnerability scanning.
            args += ["--script", "banner,http-title,ssl-cert"]
        args.append(target)
        code, out, err = await run_cmd(
            args,
            timeout=self._settings.plugin_timeout_seconds,
            retries=getattr(self._settings, "plugin_retries", 0),
            retry_delay_seconds=getattr(self._settings, "plugin_retry_delay_seconds", 1.0),
        )
        if not out.strip():
            result.error = err[:300] or f"nmap exit {code}"
            result.mark_done()
            return result

        services: list[dict[str, Any]] = []
        os_guess = None
        try:
            root = ElementTree.fromstring(out)
        except ElementTree.ParseError:
            result.error = "failed to parse nmap XML"
            result.mark_done()
            return result

        for host in root.findall("host"):
            for port_el in host.findall("./ports/port"):
                try:
                    port_id = int(port_el.get("portid") or 0)
                except ValueError:
                    continue
                proto = port_el.get("protocol") or "tcp"
                state_el = port_el.find("state")
                state = (state_el.get("state") if state_el is not None else None) or "unknown"
                svc_el = port_el.find("service")
                service = svc_el.get("name") if svc_el is not None else None
                product = svc_el.get("product") if svc_el is not None else None
                version = svc_el.get("version") if svc_el is not None else None
                tunnel = svc_el.get("tunnel") if svc_el is not None else None
                ver = " ".join(x for x in [product, version] if x).strip() or None
                banner = None
                if svc_el is not None and svc_el.get("extrainfo"):
                    banner = svc_el.get("extrainfo")
                script_output = [
                    f"{s.get('id')}: {(s.get('output') or '').strip()[:300]}"
                    for s in port_el.findall("./script")
                    if s.get("id")
                ]
                services.append(
                    {
                        "port": port_id,
                        "protocol": proto,
                        "state": state if state in {"open", "closed", "filtered"} else "unknown",
                        "service": service,
                        "version": ver,
                        "banner": banner,
                        "tls": tunnel == "ssl" or (service or "").lower() in {"https", "ssl", "tls"},
                        "host_script_output": script_output,
                    }
                )

            os_el = host.find("./os/osmatch")
            if os_el is not None and os_el.get("name"):
                os_guess = os_el.get("name")

        # Best-effort OS from service banners if missing
        if not os_guess:
            for s in services:
                blob = f"{s.get('service') or ''} {s.get('version') or ''} {s.get('banner') or ''}".lower()
                if "ubuntu" in blob:
                    os_guess = "Linux (Ubuntu)"
                    break
                if "windows" in blob:
                    os_guess = "Windows"
                    break
                if re.search(r"\bcisco\b", blob):
                    os_guess = "Cisco IOS"
                    break

        result.normalized = {
            "ports": services,
            "operating_system": os_guess,
        }
        result.mark_done()
        return result
