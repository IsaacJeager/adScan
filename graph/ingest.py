import json
from pathlib import Path
from typing import Any



def _normalize_adscan_payload(data: dict[str, Any]) -> dict[str, list[dict[str, Any]]] | None:
    if isinstance(data.get("nodes"), list) and isinstance(data.get("edges"), list):
        domain = data.get("domain") or ""
        nodes: list[dict[str, Any]] = []
        for n in data["nodes"]:
            if not isinstance(n, dict):
                continue
            node_id = str(n.get("id") or n.get("name") or n.get("label") or n.get("objectId") or "").strip()
            if not node_id:
                continue
            high_val = bool(
                n.get("highvalue")
                or n.get("is_high_value")
                or n.get("isTierZero")
                or n.get("tier0_inherited")
                or n.get("privilege_tier") == 0
            )
            nodes.append({
                "id": node_id,
                "name": str(n.get("name") or n.get("label") or node_id),
                "kind": str(n.get("kind") or "Node"),
                "domain": domain,
                "high_value": high_val,
            })
        edges: list[dict[str, Any]] = []
        for e in data["edges"]:
            if not isinstance(e, dict):
                continue
            src_id = str(e.get("source") or e.get("from") or "").strip()
            dst_id = str(e.get("target") or e.get("to") or "").strip()
            rel = str(e.get("relation") or e.get("edge_type") or e.get("kind") or "RELATED_TO").strip()
            if src_id and dst_id:
                edges.append({
                    "source": src_id,
                    "target": dst_id,
                    "type": rel,
                    "status": e.get("status"),
                })
        return {"nodes": nodes, "edges": edges}

    if isinstance(data.get("paths"), list):
        domain = data.get("domain") or ""
        seen_nodes: dict[str, dict[str, Any]] = {}
        edges = []
        for item in data["paths"]:
            if not isinstance(item, dict):
                continue
            p_nodes = item.get("nodes") or []
            p_kinds = item.get("node_kinds") or []
            p_rels = item.get("relations") or []
            is_hv = bool(item.get("is_high_value") or item.get("is_tier_zero"))
            for idx, raw_n in enumerate(p_nodes):
                nid = str(raw_n).strip()
                if not nid:
                    continue
                kind = str(p_kinds[idx]) if idx < len(p_kinds) else "Node"
                hv = is_hv and idx == len(p_nodes) - 1
                if nid not in seen_nodes:
                    seen_nodes[nid] = {"id": nid, "name": nid, "kind": kind, "domain": domain, "high_value": hv}
                elif hv:
                    seen_nodes[nid]["high_value"] = True
            for idx in range(len(p_nodes) - 1):
                s = str(p_nodes[idx]).strip()
                t = str(p_nodes[idx + 1]).strip()
                rel = str(p_rels[idx]) if idx < len(p_rels) else "ATTACK_STEP"
                if s and t:
                    edges.append({"source": s, "target": t, "type": rel})
        return {"nodes": list(seen_nodes.values()), "edges": edges}

    return None

def load_graph_export(path: str | Path) -> dict[str, list[dict[str, Any]]]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        norm = _normalize_adscan_payload(raw)
        if norm is not None:
            nodes = []
            for n in norm["nodes"]:
                kind = n.get("kind", "ADObject")
                label_map = {
                    "User": "ADUser",
                    "Group": "ADGroup",
                    "Computer": "ADComputer",
                    "Domain": "ADDomain",
                }
                nodes.append({
                    "id": n["id"],
                    "label": label_map.get(kind, kind if kind.startswith("AD") else "ADObject"),
                    "name": n["name"],
                    "domain": n["domain"],
                    "high_value": bool(n["high_value"]),
                    "enabled": True,
                    "has_spn": False,
                })
            edges = [
                {
                    "src": e["source"],
                    "dst": e["target"],
                    "type": e["type"],
                    "weight": 2.0 if e["type"] in {"GENERIC_ALL", "WRITEDACL", "WRITE_OWNER", "OWNS", "DCSYNC", "FORCE_CHANGE_PASSWORD", "ADD_MEMBER", "ADD_KEY_CREDENTIAL_LINK", "ALLOWED_TO_ACT", "GPO_ABUSE", "CAN_ENROLL_ESC1", "CAN_ENROLL_ESC2", "CAN_ENROLL_ESC3", "CAN_MODIFY_TEMPLATE_ESC4", "CAN_ENROLL_ESC9", "CAN_ENROLL_ESC15", "ADCS_ESCALATES_TO_DOMAIN"} else 1.0,
                }
                for e in norm["edges"]
            ]
            return {"nodes": nodes, "edges": edges}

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
