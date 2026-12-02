#!/usr/bin/env python3
"""Fit a Gaussian per service/package on the graphify code graph.

Each symbol is embedded from its 1- and 2-hop neighbour-area mix (plus a
small own-area prior). Runtime edges that graphify cannot see — frontend
gateway clients and the API gateway route table — are added so HTTP
neighbours sit close in the space.

Each area is then a Gaussian N(μ, Σ). Closeness is 2-Wasserstein distance
(closed form for Gaussians). The HTML explorer is a graphify-style node
view: service hubs plus top symbols, click for neighbours, search, zoom.

    python3 scripts/build_gaussian_space.py
    python3 scripts/build_graph_dashboard.py   # picks up the new view card

Requires numpy (used for PCA / covariance / Wasserstein). Install with:
    python3 -m pip install numpy
"""

from __future__ import annotations

import argparse
import collections
import html
import json
import math
import sys
from pathlib import Path
from typing import Any

try:
    import numpy as np
except ImportError:  # pragma: no cover - env-specific
    np = None  # type: ignore[assignment]


# HTTP neighbours the AST graph does not record.
API_PREFIX_TO_AREA: dict[str, str] = {
    "/api/v1/auth": "services/auth-service",
    "/api/v1/scans": "services/scan-orchestrator",
    "/api/v1/dashboard": "services/dashboard-backend",
    "/api/v1/schedules": "services/scheduler",
    "/api/v1/notifications": "services/notification-service",
    "/api/v1/intelligence": "services/target-intelligence",
    "/api/v1/discovery": "services/asset-discovery",
    "/api/v1/classification": "services/asset-classification",
    "/api/v1/infrastructure": "services/infrastructure-discovery",
    "/api/v1/web-enum": "services/web-enumeration",
    "/api/v1/vulnerability": "services/vulnerability-intelligence",
}

FRONTEND_CLIENT_FILES = (
    "frontend/src/lib/api.ts",
    "frontend/src/lib/reports.ts",
)
GATEWAY_ROUTE_FILES = (
    "services/api-gateway/app/core/routes.py",
    "services/api-gateway/app/main.py",
)

SKIP_AREAS = {
    "(unattributed)",
    "README.md",
    "requirements.txt",
}
# Fit Gaussians only for the deployable "repos" — not docs/scripts/k8s glue.
GAUSSIAN_AREAS_PREFIX = ("services/", "packages/")
GAUSSIAN_AREAS_EXACT = {"frontend"}
MIN_MEMBERS = 5
FEATURE_HOPS = 2
OWN_AREA_WEIGHT = 0.35
GAUSSIAN_DIM = 8
RIDGE = 1e-3
RUNTIME_EDGE_WEIGHT = 2.5
SYMBOLS_PER_AREA = 18
SYMBOL_JITTER = 0.55

PALETTE = [
    "#5eb8d6",
    "#e8a54b",
    "#7dcea0",
    "#d97b7b",
    "#9b8fd8",
    "#d4c05e",
    "#5c9eed",
    "#e07a5f",
    "#81b29a",
    "#c9ada7",
    "#f2cc8f",
    "#8ab4d4",
    "#e07a9f",
    "#4ecdc4",
    "#c08457",
]


def classify_area(source_file: str) -> str:
    """Bucket a node's source path into a service / package / app area."""
    if not source_file:
        return "(unattributed)"
    parts = source_file.split("/")
    head = parts[0]
    if head == "services" and len(parts) > 1:
        return f"services/{parts[1]}"
    if head == "packages" and len(parts) > 1:
        return f"packages/{parts[1]}"
    if head in {"frontend", "tests", "docs", "infrastructure", "scripts", "alembic"}:
        return head
    return head


def is_gaussian_area(area: str) -> bool:
    return area.startswith(GAUSSIAN_AREAS_PREFIX) or area in GAUSSIAN_AREAS_EXACT


def display_name(area: str) -> str:
    if area.startswith("services/"):
        return area.split("/", 1)[1]
    if area.startswith("packages/"):
        return area.split("/", 1)[1]
    return area


def load_graph(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def pick_hub(area: str, nodes: list[dict[str, Any]], degree: dict[str, float]) -> str | None:
    members = [n for n in nodes if classify_area(n.get("source_file") or "") == area]
    if not members:
        return None
    for node in members:
        src = node.get("source_file") or ""
        if src.endswith("app/main.py") or src.endswith("src/lib/api.ts"):
            return str(node["id"])
    return max(members, key=lambda n: (degree.get(str(n["id"]), 0.0), str(n["id"])))["id"]


def add_runtime_edges(
    nodes: list[dict[str, Any]],
    links: list[dict[str, Any]],
) -> int:
    """Connect frontend clients and the gateway to the services they call."""
    degree: dict[str, float] = collections.defaultdict(float)
    for link in links:
        w = float(link.get("weight") or 1.0)
        degree[str(link.get("source"))] += w
        degree[str(link.get("target"))] += w

    hubs = {
        area: pick_hub(area, nodes, degree)
        for area in set(API_PREFIX_TO_AREA.values())
    }
    hubs = {area: hid for area, hid in hubs.items() if hid}

    def hubs_in_files(files: tuple[str, ...]) -> list[str]:
        """One node per client file — enough to pull the area, not smear it."""
        chosen: list[str] = []
        for path in files:
            members = [n for n in nodes if n.get("source_file") == path]
            if not members:
                continue
            chosen.append(
                max(members, key=lambda n: (degree.get(str(n["id"]), 0.0), str(n["id"])))["id"]
            )
        return chosen

    sources = hubs_in_files(FRONTEND_CLIENT_FILES) + hubs_in_files(GATEWAY_ROUTE_FILES)
    added = 0
    for src in sources:
        for area, hub in hubs.items():
            if src == hub:
                continue
            links.append(
                {
                    "source": src,
                    "target": hub,
                    "relation": "http_client",
                    "weight": RUNTIME_EDGE_WEIGHT,
                    "confidence": "INFERRED",
                    "_origin": "runtime-map",
                    "context": f"http -> {area}",
                }
            )
            added += 1
    return added


def build_adjacency(
    links: list[dict[str, Any]],
) -> dict[str, dict[str, float]]:
    adj: dict[str, dict[str, float]] = collections.defaultdict(dict)
    for link in links:
        src, tgt = str(link.get("source")), str(link.get("target"))
        if not src or not tgt or src == tgt:
            continue
        weight = float(link.get("weight") or 1.0)
        adj[src][tgt] = adj[src].get(tgt, 0.0) + weight
        adj[tgt][src] = adj[tgt].get(src, 0.0) + weight
    return adj


def hop_area_mix(
    node_id: str,
    adj: dict[str, dict[str, float]],
    area_of: dict[str, str],
    vocab: list[str],
    hops: int,
) -> list[float]:
    """Weighted distribution over neighbour areas at 1..hops."""
    index = {area: i for i, area in enumerate(vocab)}
    dim = len(vocab)
    out = [0.0] * (dim * hops)
    frontier: dict[str, float] = {node_id: 1.0}
    seen = {node_id}
    for hop in range(hops):
        nxt: dict[str, float] = collections.defaultdict(float)
        mix = [0.0] * dim
        for current, mass in frontier.items():
            for nb, weight in adj.get(current, {}).items():
                if nb in seen and hop > 0:
                    continue
                contrib = mass * weight
                nxt[nb] += contrib
                area = area_of.get(nb)
                if area in index:
                    mix[index[area]] += contrib
        total = sum(mix)
        if total > 0:
            mix = [v / total for v in mix]
        out[hop * dim : (hop + 1) * dim] = mix
        seen.update(nxt)
        frontier = nxt
        if not frontier:
            break
    return out


def node_features(
    node_ids: list[str],
    adj: dict[str, dict[str, float]],
    area_of: dict[str, str],
    vocab: list[str],
) -> "np.ndarray":
    if np is None:
        raise RuntimeError("numpy is required")
    index = {area: i for i, area in enumerate(vocab)}
    dim = len(vocab)
    rows = []
    for nid in node_ids:
        mix = hop_area_mix(nid, adj, area_of, vocab, FEATURE_HOPS)
        own = [0.0] * dim
        area = area_of.get(nid)
        if area in index:
            own[index[area]] = OWN_AREA_WEIGHT
        rows.append(mix + own)
    return np.asarray(rows, dtype=float)


def pca_project(X: "np.ndarray", dim: int) -> tuple["np.ndarray", "np.ndarray", "np.ndarray"]:
    """Return (projected, components[d_out, d_in], mean)."""
    X = np.nan_to_num(np.asarray(X, dtype=float), nan=0.0, posinf=0.0, neginf=0.0)
    mean = X.mean(axis=0)
    centered = X - mean
    std = centered.std(axis=0)
    std = np.where(std < 1e-9, 1.0, std)
    centered = centered / std
    if X.shape[0] < 2 or X.shape[1] == 0:
        k = min(dim, max(X.shape[1], 1))
        comps = np.zeros((k, X.shape[1] or 1))
        return np.zeros((X.shape[0], k)), comps, mean
    with np.errstate(divide="ignore", over="ignore", invalid="ignore"):
        _, _, vt = np.linalg.svd(centered, full_matrices=False)
        k = min(dim, int(vt.shape[0]), X.shape[1])
        comps = vt[:k]
        projected = centered @ comps.T
    return np.nan_to_num(projected, nan=0.0, posinf=0.0, neginf=0.0), comps, mean


def sqrtm_psd(cov: "np.ndarray") -> "np.ndarray":
    sym = (cov + cov.T) * 0.5
    with np.errstate(divide="ignore", over="ignore", invalid="ignore"):
        vals, vecs = np.linalg.eigh(sym)
        vals = np.clip(vals, 0.0, None)
        out = (vecs * np.sqrt(vals)) @ vecs.T
    return np.nan_to_num(out, nan=0.0, posinf=0.0, neginf=0.0)


def wasserstein2(mu_a: "np.ndarray", cov_a: "np.ndarray", mu_b: "np.ndarray", cov_b: "np.ndarray") -> float:
    """2-Wasserstein distance between two Gaussians (closed form)."""
    mean_term = float(np.sum((mu_a - mu_b) ** 2))
    sa = sqrtm_psd(cov_a)
    inner = sqrtm_psd(sa @ cov_b @ sa)
    cov_term = float(np.trace(cov_a + cov_b - 2.0 * inner))
    return math.sqrt(max(mean_term + cov_term, 0.0))


def fit_gaussians(
    Z: "np.ndarray",
    labels: list[str],
) -> dict[str, dict[str, Any]]:
    fitted: dict[str, dict[str, Any]] = {}
    dim = Z.shape[1]
    for area in sorted(set(labels)):
        idx = [i for i, lab in enumerate(labels) if lab == area]
        if len(idx) < MIN_MEMBERS:
            continue
        members = Z[idx]
        mu = members.mean(axis=0)
        if len(idx) == 1:
            cov = np.eye(dim) * RIDGE
        else:
            cov = np.cov(members, rowvar=False)
            if cov.ndim == 0:
                cov = np.array([[float(cov)]])
            cov = np.atleast_2d(cov) + np.eye(dim) * RIDGE
        radius = float(np.sqrt(max(np.trace(cov), 0.0)))
        fitted[area] = {
            "mean": mu,
            "cov": cov,
            "n": len(idx),
            "radius": radius,
            "indices": idx,
        }
    return fitted


def classical_mds(areas: list[str], distances: dict[tuple[str, str], float]) -> "np.ndarray":
    """2D classical MDS so map distances match 2-Wasserstein."""
    n = len(areas)
    dist = np.zeros((n, n), dtype=float)
    for i, a in enumerate(areas):
        for j, b in enumerate(areas):
            if i != j:
                dist[i, j] = distances[(a, b)]
    d2 = dist ** 2
    centering = np.eye(n) - np.ones((n, n)) / n
    gram = -0.5 * centering @ d2 @ centering
    vals, vecs = np.linalg.eigh((gram + gram.T) * 0.5)
    order = np.argsort(vals)[::-1][:2]
    vals = np.clip(vals[order], 0.0, None)
    return vecs[:, order] * np.sqrt(vals)


def pairwise_distances(fitted: dict[str, dict[str, Any]]) -> dict[tuple[str, str], float]:
    areas = list(fitted)
    dist: dict[tuple[str, str], float] = {}
    for i, a in enumerate(areas):
        for b in areas[i + 1 :]:
            d = wasserstein2(fitted[a]["mean"], fitted[a]["cov"], fitted[b]["mean"], fitted[b]["cov"])
            dist[(a, b)] = d
            dist[(b, a)] = d
    return dist


def build_payload(
    graph: dict[str, Any],
    *,
    include_runtime_edges: bool,
) -> dict[str, Any]:
    if np is None:
        raise SystemExit(
            "numpy is required. This machine has python3 (not python). Install with:\n"
            "  python3 -m pip install numpy"
        )

    nodes: list[dict[str, Any]] = graph.get("nodes", [])
    links: list[dict[str, Any]] = list(graph.get("links", []))
    runtime_added = add_runtime_edges(nodes, links) if include_runtime_edges else 0

    area_of = {
        str(n["id"]): classify_area(n.get("source_file") or "") for n in nodes
    }
    adj = build_adjacency(links)
    vocab = sorted(
        {
            area
            for area in area_of.values()
            if area not in SKIP_AREAS
        }
    )
    embed_ids = [str(n["id"]) for n in nodes if area_of[str(n["id"])] in vocab]
    if len(embed_ids) < MIN_MEMBERS:
        raise SystemExit("not enough attributed nodes to fit Gaussians")

    X = node_features(embed_ids, adj, area_of, vocab)
    Z, _, _ = pca_project(X, GAUSSIAN_DIM)
    labels = [area_of[nid] for nid in embed_ids]
    # Neighbour features still see docs/tests; only deployable areas become blobs.
    fit_labels = [lab if is_gaussian_area(lab) else "" for lab in labels]
    fitted = fit_gaussians(Z, fit_labels)
    fitted.pop("", None)
    distances = pairwise_distances(fitted)

    ellipses = []
    for area, g in fitted.items():
        nearest = sorted(
            (
                (other, distances[(area, other)])
                for other in fitted
                if other != area
            ),
            key=lambda row: row[1],
        )[:3]
        ellipses.append(
            {
                "area": area,
                "label": display_name(area),
                "n": g["n"],
                "radius": float(g["radius"]),
                "nearest": [{"area": display_name(a), "id": a, "w2": d} for a, d in nearest],
            }
        )

    ordered = sorted(ellipses, key=lambda e: e["label"])
    coords = classical_mds([e["area"] for e in ordered], distances)
    peak_radius = max((e["radius"] for e in ordered), default=1.0)
    colors = {e["area"]: PALETTE[i % len(PALETTE)] for i, e in enumerate(ordered)}
    for i, e in enumerate(ordered):
        e["x"] = float(coords[i, 0])
        e["y"] = float(coords[i, 1])
        # Circles in MDS space: size encodes 8D spread (√tr Σ), not a 2D slice.
        size = 0.35 + 0.85 * (e["radius"] / peak_radius)
        e["rx"] = size
        e["ry"] = size
        e["angle"] = 0.0
        e["color"] = colors[e["area"]]

    xs = [e["x"] for e in ordered]
    ys = [e["y"] for e in ordered]
    pad = 1.2
    min_x, max_x = min(xs) - pad, max(xs) + pad
    min_y, max_y = min(ys) - pad, max(ys) + pad
    span_x = max(max_x - min_x, 1e-6)
    span_y = max(max_y - min_y, 1e-6)
    span = max(span_x, span_y)
    mid_x = (min_x + max_x) / 2
    mid_y = (min_y + max_y) / 2
    for e in ordered:
        e["cx"] = 0.5 + (e["x"] - mid_x) / span
        e["cy"] = 0.5 + (e["y"] - mid_y) / span

    area_list = [e["area"] for e in ordered]
    matrix = []
    for a in area_list:
        row = []
        for b in area_list:
            row.append(0.0 if a == b else round(distances[(a, b)], 4))
        matrix.append(row)

    closest_pairs = sorted(
        (
            {
                "a": display_name(a),
                "b": display_name(b),
                "a_id": a,
                "b_id": b,
                "w2": distances[(a, b)],
            }
            for i, a in enumerate(area_list)
            for b in area_list[i + 1 :]
        ),
        key=lambda row: row["w2"],
    )

    return {
        "nodes_embedded": len(embed_ids),
        "areas": len(ordered),
        "runtime_edges": runtime_added,
        "gaussian_dim": GAUSSIAN_DIM,
        "feature_dim": int(X.shape[1]),
        "commit": graph.get("built_at_commit") or "unknown",
        "include_runtime_edges": include_runtime_edges,
        "ellipses": ordered,
        "matrix": matrix,
        "area_ids": area_list,
        "area_labels": [display_name(a) for a in area_list],
        "closest_pairs": closest_pairs[:12],
        "farthest_pairs": list(reversed(closest_pairs[-8:])),
        "layout": "classical-mds",
        "graph": _explorer_graph(
            ordered, fitted, distances, area_list, embed_ids, Z, adj, nodes, area_of
        ),
    }


def _explorer_graph(
    ordered: list[dict[str, Any]],
    fitted: dict[str, dict[str, Any]],
    distances: dict[tuple[str, str], float],
    area_list: list[str],
    embed_ids: list[str],
    Z: "np.ndarray",
    adj: dict[str, dict[str, float]],
    nodes: list[dict[str, Any]],
    area_of: dict[str, str],
) -> dict[str, Any]:
    """Area hubs + top symbols, placed in MDS space, with W2 + code edges."""
    meta = {str(n["id"]): n for n in nodes}
    explorer_nodes: list[dict[str, Any]] = []
    sampled: list[str] = []

    for entry in ordered:
        area = entry["area"]
        gauss = fitted[area]
        explorer_nodes.append(
            {
                "id": f"area:{area}",
                "kind": "area",
                "label": entry["label"],
                "area": area,
                "color": entry["color"],
                "x": entry["x"],
                "y": entry["y"],
                "n": entry["n"],
                "radius": entry["radius"],
                "nearest": entry["nearest"],
            }
        )
        member_ids = [embed_ids[i] for i in gauss["indices"]]
        ranked = sorted(
            member_ids,
            key=lambda nid: (-sum(adj.get(nid, {}).values()), nid),
        )
        keep = ranked[:SYMBOLS_PER_AREA]
        sampled.extend(keep)
        local = Z[gauss["indices"]]
        xy, _, _ = pca_project(local, 2)
        idx_of = {embed_ids[i]: j for j, i in enumerate(gauss["indices"])}
        peak = float(np.max(np.abs(xy))) + 1e-6
        for nid in keep:
            info = meta.get(nid, {})
            j = idx_of[nid]
            explorer_nodes.append(
                {
                    "id": nid,
                    "kind": "symbol",
                    "label": info.get("label") or nid,
                    "area": area,
                    "color": entry["color"],
                    "x": entry["x"] + float(xy[j, 0]) / peak * SYMBOL_JITTER,
                    "y": entry["y"] + float(xy[j, 1]) / peak * SYMBOL_JITTER,
                    "n": 1,
                    "file": info.get("source_file") or "",
                    "loc": info.get("source_location") or "",
                    "degree": round(float(sum(adj.get(nid, {}).values())), 2),
                }
            )

    sampled_set = set(sampled)
    links: list[dict[str, Any]] = []
    for nid in sampled:
        links.append(
            {
                "source": nid,
                "target": f"area:{area_of[nid]}",
                "relation": "member_of",
                "weight": 0.35,
            }
        )
    for i, area_a in enumerate(area_list):
        for area_b in area_list[i + 1 :]:
            w2 = distances[(area_a, area_b)]
            links.append(
                {
                    "source": f"area:{area_a}",
                    "target": f"area:{area_b}",
                    "relation": "wasserstein",
                    "w2": round(w2, 4),
                    "weight": 1.0 / (1.0 + w2),
                }
            )
    seen: set[tuple[str, str]] = set()
    for src in sampled:
        for tgt, weight in adj.get(src, {}).items():
            if tgt not in sampled_set:
                continue
            pair = (src, tgt) if src < tgt else (tgt, src)
            if pair in seen:
                continue
            seen.add(pair)
            links.append(
                {
                    "source": src,
                    "target": tgt,
                    "relation": "code",
                    "weight": float(min(weight, 4.0)),
                    "cross": area_of[src] != area_of[tgt],
                }
            )
    return {"nodes": explorer_nodes, "links": links}


_EXPLORER_TEMPLATE = Path(__file__).with_name("gaussian_space_explorer.html")


def render_html(payload: dict[str, Any], project: str) -> str:
    """Embed the explorer graph into the graphify-style HTML shell."""
    template = _EXPLORER_TEMPLATE.read_text()
    data = {
        "commit": payload.get("commit"),
        "nodes_embedded": payload.get("nodes_embedded"),
        "areas": payload.get("areas"),
        "runtime_edges": payload.get("runtime_edges"),
        "gaussian_dim": payload.get("gaussian_dim"),
        "graph": payload.get("graph") or {"nodes": [], "links": []},
    }
    return (
        template.replace("__PROJECT__", html.escape(project))
        .replace("__GAUSSIAN_DATA__", json.dumps(data, separators=(",", ":")))
    )


def _render_web_index(payload: dict[str, Any], project: str) -> str:
    """Landing page for the standalone Gaussian web UI."""
    closest = payload.get("closest_pairs") or []
    near = ""
    if closest:
        top = closest[0]
        near = (
            f'{html.escape(str(top["a"]))} ↔ {html.escape(str(top["b"]))} '
            f'(W2 {float(top["w2"]):.2f})'
        )
    graph = payload.get("graph") or {}
    n_nodes = len(graph.get("nodes") or [])
    n_links = len(graph.get("links") or [])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(project)} — Code space</title>
<style>
  :root {{
    --bg: #10181d; --panel: #152d36; --line: rgba(255,255,255,.07);
    --text: #e8f2f6; --muted: #8aa4ae; --faint: #5e7680; --accent: #3da8d0; --accent-2: #00729c;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; min-height: 100vh; color: var(--text);
    font: 15px/1.5 "Segoe UI", "Helvetica Neue", Inter, Roboto, sans-serif;
    background:
      radial-gradient(900px 500px at 12% -10%, rgba(0,114,156,.28), transparent 50%),
      var(--bg);
  }}
  .wrap {{ max-width: 760px; margin: 0 auto; padding: 72px 24px 80px; }}
  .mark {{
    width: 28px; height: 28px; border-radius: 8px; background: var(--accent-2);
    box-shadow: 0 0 0 4px rgba(0,114,156,.22); margin-bottom: 22px;
  }}
  .kicker {{ color: var(--faint); font-size: 11px; letter-spacing: .14em; text-transform: uppercase; margin: 0 0 10px; }}
  h1 {{ margin: 0 0 12px; font-size: 34px; letter-spacing: -.03em; font-weight: 650; }}
  p {{ color: var(--muted); max-width: 54ch; margin: 0 0 28px; }}
  .stats {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 22px; }}
  .stat {{ background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 14px 16px; }}
  .stat .l {{ color: var(--faint); font-size: 10px; letter-spacing: .1em; text-transform: uppercase; }}
  .stat .v {{ font-size: 22px; font-weight: 650; margin-top: 4px; }}
  a.go {{
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    padding: 18px 20px; border-radius: 14px; text-decoration: none; color: inherit;
    background: var(--panel); border: 1px solid var(--line);
  }}
  a.go:hover {{ border-color: var(--accent-2); }}
  a.go .t {{ font-size: 16px; font-weight: 650; }}
  a.go .d {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  a.go .cta {{
    flex: 0 0 auto; background: var(--accent-2); color: #f4fbff;
    border-radius: 999px; padding: 8px 14px; font-size: 13px; font-weight: 600;
  }}
  .foot {{ margin-top: 28px; color: var(--faint); font-size: 12px; }}
  code {{ color: var(--accent); }}
</style>
</head>
<body>
<div class="wrap">
  <div class="mark"></div>
  <p class="kicker">{html.escape(project)}</p>
  <h1>See how the codebase sits together.</h1>
  <p>Each service is a node in Wasserstein space. Click through imports, search symbols, and see which subsystems actually sit close.</p>
  <div class="stats">
    <div class="stat"><div class="l">Nodes</div><div class="v">{n_nodes:,}</div></div>
    <div class="stat"><div class="l">Edges</div><div class="v">{n_links:,}</div></div>
    <div class="stat"><div class="l">Services</div><div class="v">{payload.get("areas", 0)}</div></div>
  </div>
  <a class="go" href="gaussian-space.html">
    <div>
      <div class="t">Open the explorer</div>
      <div class="d">{near or "Interactive map of services and hub symbols"}</div>
    </div>
    <span class="cta">Launch</span>
  </a>
  <p class="foot">Open these files directly, or run <code>python3 -m http.server 8090 -d web</code></p>
</div>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--graph", default="graphify-out/graph.json")
    parser.add_argument("--output-html", default=None)
    parser.add_argument("--output-json", default=None)
    parser.add_argument("--project", default="Sentinel Core")
    parser.add_argument(
        "--no-runtime-edges",
        action="store_true",
        help="embed the import graph only (frontend stays isolated)",
    )
    args = parser.parse_args()

    graph_path = Path(args.graph)
    if not graph_path.is_file():
        print(
            f"graph not found: {graph_path}\n"
            "Build it first:  graphify extract . --code-only",
            file=sys.stderr,
        )
        return 1

    payload = build_payload(
        load_graph(graph_path),
        include_runtime_edges=not args.no_runtime_edges,
    )

    html_body = render_html(payload, args.project)
    html_path = Path(args.output_html) if args.output_html else graph_path.parent / "gaussian-space.html"
    json_path = Path(args.output_json) if args.output_json else graph_path.parent / "gaussian-space.json"
    html_path.parent.mkdir(parents=True, exist_ok=True)
    html_path.write_text(html_body)

    web_dir = Path(__file__).resolve().parents[1] / "web"
    web_dir.mkdir(parents=True, exist_ok=True)
    web_html = web_dir / "gaussian-space.html"
    web_html.write_text(html_body)
    (web_dir / "index.html").write_text(_render_web_index(payload, args.project))

    serialisable = dict(payload)
    json_path.write_text(json.dumps(serialisable, indent=2))

    print(
        f"wrote {html_path}, {web_html}, {web_dir / 'index.html'} — "
        f"{payload['nodes_embedded']:,} symbols, {payload['areas']} Gaussians, "
        f"{payload['runtime_edges']} HTTP edges"
    )
    if payload["closest_pairs"]:
        top = payload["closest_pairs"][0]
        print(f"closest: {top['a']} ↔ {top['b']}  W2={top['w2']:.3f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
