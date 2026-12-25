import json
from pathlib import Path
from typing import Any


def load_graph_export(path: str | Path) -> dict[str, list[dict[str, Any]]]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []

    if isinstance(raw, dict) and ("nodes" in raw or "edges" in raw):
        for n in raw.get("nodes", []):
            nodes.append({
                "id": n.get("id") or n.get("objectid") or n.get("name"),
                "label": n.get("label", "ADObject"),
                "name": n.get("name", ""),
                "domain": n.get("domain", ""),
                "high_value": bool(n.get("high_value", False)),
                "enabled": bool(n.get("enabled", True)),
                "has_spn": bool(n.get("has_spn", False)),
            })
        for e in raw.get("edges", []):
            edges.append({
                "src": e.get("src") or e.get("source"),
                "dst": e.get("dst") or e.get("target"),
                "type": e.get("type", "RELATED_TO"),
                "weight": float(e.get("weight", 1.0)),
            })
        return {"nodes": nodes, "edges": edges}

    items = raw.get("data", raw) if isinstance(raw, dict) else raw
    for item in items:
        props = item.get("Properties", {})
        oid = item.get("ObjectIdentifier") or props.get("objectid") or props.get("name")
        if not oid:
            continue
        kind = item.get("Kind") or ("User" if "SPNTargets" in item or "HasSPN" in props else "Group")
        label_map = {
            "User": "ADUser",
            "Group": "ADGroup",
            "Computer": "ADComputer",
            "Domain": "ADDomain",
        }
        nodes.append({
            "id": oid,
            "label": label_map.get(kind, "ADObject"),
            "name": props.get("name") or props.get("samaccountname") or oid,
            "domain": props.get("domain", ""),
            "high_value": bool(props.get("highvalue", False)),
            "enabled": bool(props.get("enabled", True)),
            "has_spn": bool(props.get("hasspn", False)),
        })

        for ace in item.get("Aces", []):
            principal = ace.get("PrincipalSID")
            right = ace.get("RightName", "GENERIC_ALL")
            if principal:
                edges.append({
                    "src": principal,
                    "dst": oid,
                    "type": right.upper().replace(" ", "_"),
                    "weight": 2.0 if right in {"GenericAll", "WriteDacl", "Owns"} else 1.0,
                })

    return {"nodes": nodes, "edges": edges}
