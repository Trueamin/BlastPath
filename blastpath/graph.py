"""Directed weighted attack-graph data model for BlastPath (zero external dependencies)."""

from __future__ import annotations

import copy
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

NODE_TYPES = {
    "internet", "waf", "host", "workstation", "server", "service",
    "identity", "role", "secret", "ci_runner", "k8s", "plc", "crown_jewel",
}

EDGE_KINDS = {
    "exploit", "cred_reuse", "kerberoast", "assume_role", "ssh_key",
    "lateral", "read_secret", "exfil", "admin_to", "supply_chain", "modbus", "phish",
}


@dataclass
class Node:
    id: str
    label: str
    kind: str = "host"
    tier: int = 1                # Layer column (0 = Internet .. 5 = Crown Jewels)
    zone: str = "internal"       # external | dmz | corp | ad | cloud | ot | crown
    value: int = 20              # Asset criticality score (1..100)
    is_entry: bool = False
    is_crown: bool = False
    os_or_tech: str = ""
    compromised_default: bool = False
    x: Optional[float] = None    # Normalized layout coords (0..1000, 0..520)
    y: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "kind": self.kind,
            "tier": self.tier,
            "zone": self.zone,
            "value": self.value,
            "is_entry": self.is_entry,
            "is_crown": self.is_crown,
            "os_or_tech": self.os_or_tech,
            "x": self.x,
            "y": self.y,
        }


@dataclass
class Edge:
    id: str
    src: str
    dst: str
    kind: str = "lateral"
    label: str = ""
    prob: float = 0.5            # Single-step exploit/pivot success probability (0.01..0.99)
    patch_cost: float = 4.0      # Engineering hours to remediate/break this vector
    mitre: str = ""              # MITRE ATT&CK technique ID
    remediation: str = ""        # Actionable defense fix
    patched: bool = False

    def __post_init__(self) -> None:
        self.prob = max(0.01, min(0.99, float(self.prob)))
        self.patch_cost = max(0.5, float(self.patch_cost))

    @property
    def cost(self) -> float:
        """Additive Dijkstra weight: minimizing sum(-ln(p)) maximizes joint probability prod(p)."""
        return -math.log(self.prob)

    @property
    def capacity(self) -> int:
        """Integer flow capacity (1..99) for Edmonds-Karp max-flow / min-cut."""
        return max(1, min(99, int(round(self.prob * 100))))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "src": self.src,
            "dst": self.dst,
            "kind": self.kind,
            "label": self.label,
            "prob": round(self.prob, 3),
            "cost": round(self.cost, 4),
            "capacity": self.capacity,
            "patch_cost": round(self.patch_cost, 1),
            "mitre": self.mitre,
            "remediation": self.remediation,
            "patched": self.patched,
        }


@dataclass
class AttackGraph:
    id: str
    name: str
    description: str
    nodes: Dict[str, Node] = field(default_factory=dict)
    edges: Dict[str, Edge] = field(default_factory=dict)

    def add_node(self, node: Node) -> None:
        self.nodes[node.id] = node

    def add_edge(self, edge: Edge) -> None:
        if edge.src not in self.nodes or edge.dst not in self.nodes:
            raise ValueError(f"Edge {edge.id} references missing node ({edge.src} -> {edge.dst}).")
        self.edges[edge.id] = edge

    def entries(self) -> List[str]:
        return sorted(nid for nid, n in self.nodes.items() if n.is_entry)

    def crowns(self) -> List[str]:
        return sorted(nid for nid, n in self.nodes.items() if n.is_crown)

    def outgoing(self, node_id: str, include_patched: bool = False) -> List[Edge]:
        return [
            e for e in self.edges.values()
            if e.src == node_id and (include_patched or not e.patched)
        ]

    def set_patched(self, edge_ids: Set[str], state: bool = True) -> int:
        changed = 0
        for eid in edge_ids:
            if eid in self.edges and self.edges[eid].patched != state:
                self.edges[eid].patched = state
                changed += 1
        return changed

    def toggle_edge(self, edge_id: str) -> bool:
        if edge_id not in self.edges:
            raise KeyError(f"Unknown edge: {edge_id}")
        self.edges[edge_id].patched = not self.edges[edge_id].patched
        return self.edges[edge_id].patched

    def patch_node_edges(self, node_id: str, state: bool = True) -> int:
        """Harden/isolate a non-entry/non-crown node by patching all incoming edges."""
        if node_id not in self.nodes:
            raise KeyError(f"Unknown node: {node_id}")
        cnt = 0
        for e in self.edges.values():
            if e.dst == node_id and e.patched != state:
                e.patched = state
                cnt += 1
        return cnt

    def patched_edge_ids(self) -> List[str]:
        return sorted(eid for eid, e in self.edges.items() if e.patched)

    def clone(self) -> "AttackGraph":
        return copy.deepcopy(self)

    def ensure_layout(self) -> None:
        """Assign layered x/y coordinates if any node lacks explicit positions."""
        by_tier: Dict[int, List[Node]] = {}
        for n in self.nodes.values():
            by_tier.setdefault(n.tier, []).append(n)
        max_tier = max(by_tier.keys(), default=1)
        for tier, nlist in sorted(by_tier.items()):
            nlist.sort(key=lambda x: x.id)
            x_val = 75.0 + (850.0 * tier / max(1, max_tier))
            cnt = len(nlist)
            for idx, nd in enumerate(nlist):
                if nd.x is None or nd.y is None:
                    nd.x = round(x_val, 1)
                    nd.y = round(80.0 + (360.0 * (idx + 0.5) / max(1, cnt)), 1)

    def to_dict(self) -> Dict[str, Any]:
        self.ensure_layout()
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "entries": self.entries(),
            "crowns": self.crowns(),
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [e.to_dict() for e in self.edges.values()],
            "patched_edges": self.patched_edge_ids(),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AttackGraph":
        if not isinstance(data, dict):
            raise ValueError("Topology JSON must be an object.")
        gid = str(data.get("id") or "custom").strip()[:48] or "custom"
        gname = str(data.get("name") or "Custom Topology").strip()[:80]
        gdesc = str(data.get("description") or "Imported attack-path graph.").strip()[:300]
        g = cls(id=gid, name=gname, description=gdesc)
        raw_nodes = data.get("nodes")
        raw_edges = data.get("edges")
        if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list) or len(raw_nodes) < 2:
            raise ValueError("Topology must include 'nodes' (>=2) and 'edges' arrays.")
        if len(raw_nodes) > 120 or len(raw_edges) > 400:
            raise ValueError("Topology exceeds safe interactive limits (max 120 nodes / 400 edges).")
        for rn in raw_nodes:
            if not isinstance(rn, dict) or not rn.get("id"):
                continue
            kind = str(rn.get("kind") or "host")
            g.add_node(Node(
                id=str(rn["id"])[:48],
                label=str(rn.get("label") or rn["id"])[:48],
                kind=kind if kind in NODE_TYPES else "host",
                tier=max(0, min(8, int(rn.get("tier") or 1))),
                zone=str(rn.get("zone") or "internal")[:24],
                value=max(1, min(100, int(rn.get("value") or 20))),
                is_entry=bool(rn.get("is_entry")),
                is_crown=bool(rn.get("is_crown")),
                os_or_tech=str(rn.get("os_or_tech") or "")[:64],
                x=float(rn["x"]) if rn.get("x") is not None else None,
                y=float(rn["y"]) if rn.get("y") is not None else None,
            ))
        for idx, re_ in enumerate(raw_edges):
            if not isinstance(re_, dict) or not re_.get("src") or not re_.get("dst"):
                continue
            kind = str(re_.get("kind") or "lateral")
            g.add_edge(Edge(
                id=str(re_.get("id") or f"e{idx+1}")[:48],
                src=str(re_["src"]),
                dst=str(re_["dst"]),
                kind=kind if kind in EDGE_KINDS else "lateral",
                label=str(re_.get("label") or kind)[:60],
                prob=float(re_.get("prob") if re_.get("prob") is not None else 0.5),
                patch_cost=float(re_.get("patch_cost") if re_.get("patch_cost") is not None else 4.0),
                mitre=str(re_.get("mitre") or "")[:24],
                remediation=str(re_.get("remediation") or "Restrict access / apply patch")[:160],
                patched=bool(re_.get("patched", False)),
            ))
        if not g.entries() or not g.crowns():
            raise ValueError("Topology must mark at least one entry node (is_entry) and one crown jewel (is_crown).")
        g.ensure_layout()
        return g
