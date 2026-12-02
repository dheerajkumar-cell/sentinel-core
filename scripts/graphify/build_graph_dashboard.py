#!/usr/bin/env python3
"""Render a browsable dashboard for the graphify code knowledge graph.

Reads ``graphify-out/graph.json`` (produced by ``graphify extract`` /
``graphify update``) and writes ``graphify-out/index.html`` — a landing page
that links the generated graph views and summarises the graph itself:
subsystem communities, node counts per service, edge-type mix, and the
most-connected symbols.

Regenerate after the graph changes:

    graphify update .                          # refresh graph.json (local, no API cost)
    python3 scripts/graphify/build_graph_dashboard.py    # refresh index.html
    python -m http.server 8090 -d graphify-out # serve at http://localhost:8090
"""

from __future__ import annotations

import argparse
import collections
import html
import json
import sys
from pathlib import Path
from typing import Any

# Views graphify emits, in the order they are most useful for orientation.
VIEWS: list[tuple[str, str, str, str]] = [
    (
        "graph.html",
        "Interactive graph",
        "Force-directed explorer. Click a node for its neighbours, filter by "
        "edge type, search by symbol name.",
        "what touches what",
    ),
    (
        "sentinel-core-callflow.html",
        "Architecture &amp; call flow",
        "Mermaid diagrams per subsystem with call tables, plus zoom and pan.",
        "tracing a request path",
    ),
    (
        "GRAPH_TREE.html",
        "Collapsible tree",
        "Repo hierarchy from services down to individual symbols, with a "
        "per-symbol edge inspector.",
        "orientation by folder",
    ),
    (
        "gaussian-space.html",
        "Gaussian code space",
        "Graphify-style explorer in Wasserstein space. Click a service or "
        "symbol for neighbours, search, filter edges, zoom and pan.",
        "how close subsystems sit",
    ),
    (
        "GRAPH_REPORT.md",
        "Graph report",
        "Written summary: hubs, communities, surprising connections and "
        "suggested questions.",
        "a broad read-through",
    ),
]

CLI_EXAMPLES: list[tuple[str, str]] = [
    ("what a symbol connects to", 'graphify explain "PipelineWorker"'),
    (
        "how two symbols reach each other (add --undirected if no directed path)",
        'graphify path "PipelineWorker" "VulnerabilityOrchestrator" --undirected',
    ),
    (
        "scoped subgraph for a plain question",
        'graphify query "how does a scan get dispatched" --budget 2000',
    ),
    ("what breaks if this changes", 'graphify affected "Settings"'),
    ("the architectural hubs", "graphify god-nodes --top 15"),
    ("refresh after editing code (local, no API cost)", "graphify update ."),
    ("rebuild this dashboard", "python3 scripts/graphify/build_graph_dashboard.py"),
    ("Gaussian space (how close services sit)", "python3 scripts/graphify/build_gaussian_space.py"),
    ("serve it over http", "python3 -m http.server 8090 -d graphify-out"),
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


def summarise(graph: dict[str, Any]) -> dict[str, Any]:
    """Derive the dashboard's counts from a graphify graph.json payload."""
    nodes: list[dict[str, Any]] = graph.get("nodes", [])
    links: list[dict[str, Any]] = graph.get("links", [])

    communities: collections.Counter[str] = collections.Counter()
    areas: collections.Counter[str] = collections.Counter()
    for node in nodes:
        name = node.get("community_name") or f"Community {node.get('community')}"
        communities[name] += 1
        areas[classify_area(node.get("source_file", ""))] += 1

    relations: collections.Counter[str] = collections.Counter()
    degree: collections.Counter[str] = collections.Counter()
    labels: dict[str, str] = {n.get("id", ""): n.get("label", "") for n in nodes}
    for link in links:
        relations[link.get("relation") or "(untyped)"] += 1
        for endpoint in ("source", "target"):
            node_id = link.get(endpoint)
            if node_id:
                degree[node_id] += 1

    hubs = [
        (labels.get(node_id) or node_id, count)
        for node_id, count in degree.most_common(15)
    ]
    # graphify tags each edge EXTRACTED (explicit in source) or INFERRED (resolved).
    inferred = sum(
        1 for link in links if str(link.get("confidence", "")).upper() == "INFERRED"
    )

    return {
        "nodes": len(nodes),
        "edges": len(links),
        "communities": len({n.get("community") for n in nodes}),
        "files": len({n.get("source_file") for n in nodes if n.get("source_file")}),
        "inferred": inferred,
        "commit": graph.get("built_at_commit") or "unknown",
        "top_communities": communities.most_common(24),
        "areas": areas.most_common(),
        "relations": relations.most_common(),
        "hubs": hubs,
    }


def bar_rows(rows: list[tuple[str, int]], total: int) -> str:
    """Render label/bar/count rows scaled to the largest value."""
    if not rows:
        return '<p class="muted">No data.</p>'
    peak = max(count for _, count in rows) or 1
    out = []
    for label, count in rows:
        width = count / peak * 100
        share = f"{count / total * 100:.1f}%" if total else ""
        out.append(
            '<div class="row">'
            f'<div class="row-label" title="{html.escape(label)}">{html.escape(label)}</div>'
            f'<div class="track"><div class="fill" style="width:{width:.1f}%"></div></div>'
            f'<div class="row-num">{count:,}<span class="share">{share}</span></div>'
            "</div>"
        )
    return "\n".join(out)


def render(stats: dict[str, Any], project: str, existing: set[str]) -> str:
    """Build the dashboard HTML."""
    view_cards = []
    for filename, title, blurb, best_for in VIEWS:
        if filename not in existing:
            continue
        view_cards.append(
            f'<a class="card" href="{filename}">'
            f'<div class="card-t">{title}</div>'
            f'<div class="card-d">{blurb}</div>'
            f'<div class="card-m">Best for {best_for}</div>'
            "</a>"
        )
    views_html = "\n".join(view_cards) or '<p class="muted">No generated views found.</p>'

    hub_items = "\n".join(
        f'<li><code>{html.escape(label)}</code><span class="e">{count} edges</span></li>'
        for label, count in stats["hubs"]
    )
    cli_items = "\n".join(
        f'<div class="cli"><span class="c"># {html.escape(intent)}</span>\n'
        f"<span class=\"cmd\">{html.escape(command)}</span></div>"
        for intent, command in CLI_EXAMPLES
    )

    extracted_pct = 100 - (
        stats["inferred"] / stats["edges"] * 100 if stats["edges"] else 0
    )
    stat_cards = [
        ("Nodes", f"{stats['nodes']:,}"),
        ("Edges", f"{stats['edges']:,}"),
        ("Communities", f"{stats['communities']:,}"),
        ("Files parsed", f"{stats['files']:,}"),
        ("Extracted", f"{extracted_pct:.0f}%"),
        ("Inferred", f"{stats['inferred']:,}"),
    ]
    stats_html = "\n".join(
        f'<div class="stat"><div class="k">{k}</div><div class="v">{v}</div></div>'
        for k, v in stat_cards
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(project)} — Code Knowledge Graph</title>
<style>
  :root {{
    --accent: #00729c;
    --panel: #152d36;
    --panel-2: #1f2e33;
    --border: #2b3d45;
    --text: #e7eef1;
    --muted: #93a8b1;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 2.5rem 1.5rem 4rem;
    background: #0e171c; color: var(--text);
    font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  h1 {{ margin: 0 0 .35rem; font-size: 1.75rem; letter-spacing: -.015em; }}
  .sub {{ color: var(--muted); margin: 0 0 2rem; max-width: 70ch; }}
  h2 {{
    font-size: .78rem; text-transform: uppercase; letter-spacing: .09em;
    color: var(--muted); margin: 2.5rem 0 1rem; font-weight: 600;
  }}
  h2:first-of-type {{ margin-top: 0; }}
  .muted {{ color: var(--muted); }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(148px, 1fr)); gap: .75rem; }}
  .stat {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: .85rem 1rem; }}
  .stat .k {{ color: var(--muted); font-size: .72rem; text-transform: uppercase; letter-spacing: .06em; }}
  .stat .v {{ font-size: 1.5rem; font-weight: 600; margin-top: .2rem; }}
  .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(288px, 1fr)); gap: 1rem; }}
  a.card {{
    display: block; background: var(--panel-2); border: 1px solid var(--border);
    border-radius: 12px; padding: 1.15rem 1.25rem; text-decoration: none; color: inherit;
    transition: border-color .15s, transform .15s, background .15s;
  }}
  a.card:hover {{ border-color: var(--accent); background: var(--panel); transform: translateY(-2px); }}
  .card-t {{ font-weight: 600; font-size: 1.02rem; margin-bottom: .3rem; }}
  .card-d {{ color: var(--muted); font-size: .87rem; }}
  .card-m {{ color: var(--accent); font-size: .73rem; margin-top: .6rem; letter-spacing: .03em; }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 1.1rem 1.25rem; }}
  .cols {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 1rem; align-items: start; }}
  .row {{ display: grid; grid-template-columns: minmax(120px, 34%) 1fr auto; gap: .7rem; align-items: center; padding: .2rem 0; }}
  .row-label {{ font-size: .855rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  .track {{ background: #10202700; border-radius: 4px; height: 9px; overflow: hidden; box-shadow: inset 0 0 0 1px var(--border); }}
  .fill {{ height: 100%; background: linear-gradient(90deg, #155269, var(--accent)); border-radius: 4px; }}
  .row-num {{ font-size: .8rem; font-variant-numeric: tabular-nums; color: var(--text); min-width: 92px; text-align: right; }}
  .row-num .share {{ color: var(--muted); margin-left: .45rem; }}
  ol.hubs {{ margin: 0; padding-left: 1.4rem; columns: 2; column-gap: 2.5rem; }}
  ol.hubs li {{ margin-bottom: .32rem; }}
  ol.hubs code {{ color: var(--accent); background: rgba(0,114,156,.13); padding: .08rem .35rem; border-radius: 4px; }}
  ol.hubs .e {{ color: var(--muted); font-size: .8rem; margin-left: .45rem; }}
  .cli {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .84rem; margin-bottom: .8rem; }}
  .cli .c {{ color: var(--muted); display: block; }}
  .cli .cmd {{ color: #8fd7f0; }}
  footer {{ color: var(--muted); font-size: .82rem; margin-top: 3rem; border-top: 1px solid var(--border); padding-top: 1.2rem; }}
  footer code {{ color: var(--accent); }}
  @media (max-width: 640px) {{ ol.hubs {{ columns: 1; }} }}
</style>
</head>
<body>
<div class="wrap">

  <h1>{html.escape(project)} — Code Knowledge Graph</h1>
  <p class="sub">Every file, class, function and doc is a node; every import, call,
  inherit and reference is an edge. Parsed locally with tree-sitter, clustered into
  named subsystems.</p>

  <div class="stats">
{stats_html}
  </div>

  <h2>Views</h2>
  <div class="cards">
{views_html}
  </div>

  <h2>Subsystems (Leiden communities, by size)</h2>
  <div class="panel">
{bar_rows(stats["top_communities"], stats["nodes"])}
  </div>

  <div class="cols" style="margin-top:1rem">
    <div>
      <h2>Where the code lives</h2>
      <div class="panel">
{bar_rows(stats["areas"], stats["nodes"])}
      </div>
    </div>
    <div>
      <h2>How nodes relate</h2>
      <div class="panel">
{bar_rows(stats["relations"], stats["edges"])}
      </div>
    </div>
  </div>

  <h2>Architectural hubs (most connected)</h2>
  <div class="panel">
    <ol class="hubs">
{hub_items}
    </ol>
  </div>

  <h2>Query it from the terminal</h2>
  <div class="panel">
{cli_items}
  </div>

  <footer>
    Built from commit <code>{html.escape(str(stats["commit"])[:12])}</code>.
    Code was parsed locally — nothing left this machine.
    After changing code run <code>graphify update .</code> then
    <code>python3 scripts/graphify/build_graph_dashboard.py</code> and reload.
  </footer>

</div>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--graph",
        default="graphify-out/graph.json",
        help="path to graphify graph.json (default: graphify-out/graph.json)",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="output HTML path (default: <graph dir>/index.html)",
    )
    parser.add_argument(
        "--project", default="Sentinel Core", help="project name shown in the header"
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

    graph = json.loads(graph_path.read_text())
    stats = summarise(graph)

    out_path = Path(args.output) if args.output else graph_path.parent / "index.html"
    existing = {p.name for p in out_path.parent.iterdir() if p.is_file()}
    out_path.write_text(render(stats, args.project, existing))

    print(
        f"wrote {out_path} — {stats['nodes']:,} nodes, {stats['edges']:,} edges, "
        f"{stats['communities']:,} communities"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
