"""Plugin registry for infrastructure scanners."""

from __future__ import annotations

from typing import Any

from app.infrastructure.plugins.base import InfraPlugin
from app.infrastructure.plugins.gowitness_plugin import GowitnessPlugin
from app.infrastructure.plugins.httpx_plugin import HttpxPlugin
from app.infrastructure.plugins.masscan_plugin import MasscanPlugin
from app.infrastructure.plugins.naabu_plugin import NaabuPlugin
from app.infrastructure.plugins.nmap_plugin import NmapPlugin
from app.infrastructure.plugins.whatweb_plugin import WappalyzerPlugin, WhatWebPlugin


def build_plugins(settings: Any) -> list[InfraPlugin]:
    """Ordered pipeline plugins (replaceable independently).

    The orchestrator drives explicit sequencing/concurrency (Masscan + Naabu
    run concurrently, Nmap only after port correlation, WhatWeb/Wappalyzer/
    Gowitness only after HTTPX succeeds) — this list only controls plugin
    discovery/metadata ordering, not execution order.
    """
    return [
        MasscanPlugin(settings),
        NaabuPlugin(settings),
        NmapPlugin(settings),
        HttpxPlugin(settings),
        WhatWebPlugin(settings),
        WappalyzerPlugin(),
        GowitnessPlugin(settings),
    ]
