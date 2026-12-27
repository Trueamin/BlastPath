"""Multi-format remediation & diagram exporters: DOT, Mermaid, Markdown, CSV, JSON & SARIF."""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict


def export_mermaid(analysis: Dict[str, Any]) -> str:
    topo = analysis["topology"]
    top_edges = set(analysis["paths"][0]["edges"]) if analysis["paths"] else set()
    lines = ["flowchart LR"]
    lines.append("  classDef entry fill:#1d1b31,stroke:#60a5fa,stroke-width:2px,color:#e2e8f0;")
    lines.append("  classDef crown fill:#2d0e1a,stroke:#ff3b5c,stroke-width:2.5px,color:#ffe4e6;")
    lines.append("  classDef mid fill:#120d16,stroke:#3d2f4a,stroke-width:1.5px,color:#e2e8f0;")
    for n in topo["nodes"]:
        cls = "entry" if n["is_entry"] else ("crown" if n["is_crown"] else "mid")
        safe_lbl = n["label"].replace('"', "'")
        lines.append(f'  {n["id"]}["{safe_lbl}"]:::{cls}')
    for idx, e in enumerate(topo["edges"]):
        arrow = "-. PATCHED .->" if e["patched"] else f'-->|"{e["id"]} p={e["prob"]}"|'
        lines.append(f"  {e['src']} {arrow} {e['dst']}")
        if e["patched"]:
            lines.append(f"  linkStyle {idx} stroke:#34d399,stroke-width:2px,stroke-dasharray:5 5;")
        elif e["id"] in top_edges:
            lines.append(f"  linkStyle {idx} stroke:#ff3b5c,stroke-width:3px;")
    return "\n".join(lines) + "\n"


def export_graphviz_dot(analysis: Dict[str, Any]) -> str:
    topo = analysis["topology"]
    top_edges = set(analysis["paths"][0]["edges"]) if analysis["paths"] else set()
    lines = [
        "digraph BlastPath {",
        '  rankdir=LR; bgcolor="#09070b";',
        '  node [shape=box, style="filled,rounded", fontname="monospace", fontsize=10, color="#3d2f4a", fillcolor="#120d16", fontcolor="#e2e8f0"];',
        '  edge [fontname="monospace", fontsize=8, fontcolor="#9ca3af"];',
    ]
    for n in topo["nodes"]:
        if n["is_entry"]:
            col, fc = "#60a5fa", "#0f172a"
        elif n["is_crown"]:
            col, fc = "#ff3b5c", "#2d0e1a"
        else:
            col, fc = "#523d66", "#140e1a"
        lines.append(f'  "{n["id"]}" [label="{n["label"]}", color="{col}", fillcolor="{fc}"];')
    for e in topo["edges"]:
        if e["patched"]:
            lines.append(f'  "{e["src"]}" -> "{e["dst"]}" [label="{e["id"]} PATCHED", color="#34d399", style="dashed"];')
        elif e["id"] in top_edges:
            lines.append(f'  "{e["src"]}" -> "{e["dst"]}" [label="{e["id"]} p={e["prob"]}", color="#ff3b5c", penwidth=2.6];')
        else:
            lines.append(f'  "{e["src"]}" -> "{e["dst"]}" [label="{e["id"]} p={e["prob"]}", color="#6b7280"];')
    lines.append("}")
    return "\n".join(lines) + "\n"


def export_remediation_csv(analysis: Dict[str, Any]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["step", "edge_id", "src", "dst", "label", "mitre", "patch_hours", "before_pct", "after_pct", "drop_pct", "roi_per_hour", "remediation"])
    opt = analysis.get("optimizer") or {}
    for p in opt.get("patches", []):
        w.writerow([
            p["step"], p["edge_id"], p["src"], p["dst"], p["label"], p["mitre"],
            p["patch_cost"], p["before_pct"], p["after_pct"], p["drop_pct"], p["roi_per_hour"], p["remediation"],
        ])
    return buf.getvalue().encode("utf-8")


def export_markdown_report(analysis: Dict[str, Any]) -> str:
    m = analysis["metrics"]
    topo = analysis["topology"]
    opt = analysis.get("optimizer") or {}
    lines = [
        f"# BlastPath Attack-Path & Defense Report — {topo['name']}",
        "",
        f"> Crafted by **Trueamin** | Risk Level: **{m['risk_level']}** | Monte Carlo Breach Prob: **{m['breach_pct']}%**",
        "",
        "## Executive Metrics",
        "",
        f"- **Nodes / Active Edges:** {m['node_count']} nodes, {m['active_edges']} active edges ({m['patched_edges']} patched)",
        f"- **Top K-Shortest Paths Found:** {m['paths_found']} (strongest single path: **{m['top_path_pct']}%**)",
        f"- **Max-Flow / Min-Cut Capacity:** {m['max_flow_capacity']} ({m['min_cut_size']} bottleneck edges)",
        f"- **Average Hops to Compromise:** {m['avg_hops']}",
        "",
    ]
    if opt and opt.get("patches"):
        lines.append(f"## Optimal Patch Plan (Budget: {opt['budget_hours']}h → Used: {opt['hours_used']}h)")
        lines.append(f"Reduces Monte Carlo breach probability from **{opt['baseline_breach_pct']}% → {opt['residual_breach_pct']}%** (Δ **-{opt['absolute_drop_pct']}%** / {opt['relative_reduction_pct']}% relative drop).")
        lines.append("")
        lines.append("| # | Edge | Pivot | MITRE | Hours | Δ Risk | Remediation |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- |")
        for p in opt["patches"]:
            lines.append(f"| {p['step']} | `{p['edge_id']}` | `{p['src']} → {p['dst']}` | `{p['mitre']}` | {p['patch_cost']}h | -{p['drop_pct']}% | {p['remediation']} |")
        lines.append("")
    lines.append("## Top Attack Chains (Yen's K-Shortest)")
    for p in analysis["paths"][:5]:
        lines.append(f"- **#{p['rank']} ({p['joint_pct']}%):** `{' → '.join(p['nodes'])}` *(MITRE: {', '.join(p['mitre_chain'])})*")
    return "\n".join(lines) + "\n"


def export_sarif(analysis: Dict[str, Any]) -> bytes:
    """Export SARIF 2.1.0 compatible findings for GitHub Code Scanning / security pipelines."""
    results = []
    cands = analysis.get("choke_points", [])[:10]
    if not cands:
        for e in analysis["topology"]["edges"]:
            if e.get("patched"):
                results.append({
                    "ruleId": e.get("mitre") or f"BP-{e['id']}",
                    "level": "note",
                    "message": {
                        "text": f"Remediated attack edge {e['src']} -> {e['dst']} ({e['label']}). Applied fix: {e['remediation']}"
                    },
                    "properties": {
                        "edge_id": e["id"],
                        "patched": True,
                        "patch_cost_hours": e["patch_cost"],
                    },
                })
    for c in cands:
        lvl = "error" if c["choke_score"] >= 55 or c["in_min_cut"] else "warning"
        results.append({
            "ruleId": c["mitre"] or f"BP-{c['id']}",
            "level": lvl,
            "message": {
                "text": f"High-value attack edge {c['src']} -> {c['dst']} ({c['label']}). Choke score {c['choke_score']}/100, MC traffic {c['mc_heat_pct']}%. Fix: {c['remediation']}"
            },
            "properties": {
                "edge_id": c["id"],
                "in_min_cut": c["in_min_cut"],
                "patch_cost_hours": c["patch_cost"],
                "exploit_prob": c["prob"],
            },
        })
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "BlastPath",
                    "informationUri": "https://github.com/Trueamin",
                    "version": "1.0.0",
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2).encode("utf-8")
