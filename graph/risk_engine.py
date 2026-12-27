from __future__ import annotations

import math
from collections import deque
from typing import Any, Dict, List, Optional, Set, Tuple

# Коэффициенты эксплуатируемости векторов (Exploitability)
EDGE_EXPLOITABILITY: Dict[str, float] = {
    "DCSYNC": 1.5,
    "SHARES_PASSWORD_WITH": 1.5,
    "CAN_ENROLL_ESC1": 1.5,
    "CAN_ENROLL_ESC2": 1.35,
    "CAN_ENROLL_ESC3": 1.35,
    "CAN_MODIFY_TEMPLATE_ESC4": 1.45,
    "CAN_ENROLL_ESC9": 1.35,
    "CAN_ENROLL_ESC15": 1.35,
    "ADCS_ESCALATES_TO_DOMAIN": 1.5,
    "CAN_ASREP_ROAST": 1.4,
    "UNCONSTRAINED_DELEGATION": 1.4,
    "GENERIC_ALL": 1.3,
    "WRITEDACL": 1.3,
    "WRITE_OWNER": 1.25,
    "OWNS": 1.2,
    "GPO_ABUSE": 1.35,
    "ADD_MEMBER": 1.3,
    "ADD_KEY_CREDENTIAL_LINK": 1.3,
    "FORCE_CHANGE_PASSWORD": 1.2,
    "ALLOWED_TO_ACT": 1.25,
    "ALLOWED_TO_DELEGATE": 1.2,
    "CAN_KERBEROAST": 1.15,
    "CAN_RDP": 1.0,
    "MEMBER_OF": 0.9,
}

BASE_EDGE_WEIGHT: Dict[str, float] = {
    "DCSYNC": 2.5,
    "SHARES_PASSWORD_WITH": 2.5,
    "CAN_ENROLL_ESC1": 2.5,
    "CAN_ENROLL_ESC2": 2.1,
    "CAN_ENROLL_ESC3": 2.1,
    "CAN_MODIFY_TEMPLATE_ESC4": 2.3,
    "CAN_ENROLL_ESC9": 2.1,
    "CAN_ENROLL_ESC15": 2.1,
    "ADCS_ESCALATES_TO_DOMAIN": 2.5,
    "GENERIC_ALL": 2.0,
    "WRITEDACL": 2.0,
    "WRITE_OWNER": 1.8,
    "OWNS": 1.8,
    "GPO_ABUSE": 2.0,
    "ADD_MEMBER": 2.0,
    "ADD_KEY_CREDENTIAL_LINK": 2.0,
    "FORCE_CHANGE_PASSWORD": 1.8,
    "ALLOWED_TO_ACT": 2.0,
    "UNCONSTRAINED_DELEGATION": 2.0,
    "CAN_ASREP_ROAST": 1.8,
    "CAN_KERBEROAST": 1.5,
    "ALLOWED_TO_DELEGATE": 1.5,
    "CAN_RDP": 1.0,
    "MEMBER_OF": 1.0,
}


def _cvss_roundup(val: float) -> float:
    int_input = round(val * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def compute_cvss_v31(edges: List[str], source_name: str = "", hops: int = 1) -> Dict[str, Any]:
    """Точный расчёт CVSS v3.1 Base Score (FIRST.org) для пути эскалации к Tier Zero."""
    exploit_edges = [rel for rel in edges if rel != "MEMBER_OF"]
    is_unauth = source_name.startswith("[Unauthenticated") or ("CAN_ASREP_ROAST" in edges)

    av = "N"
    ac = "H" if hops >= 3 else "L"
    pr = "N" if is_unauth else ("L" if exploit_edges else "H")
    ui = "N"
    scope = "C" if exploit_edges else "U"
    c_m, i_m, a_m = "H", "H", "H"

    av_w = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[av]
    ac_w = {"L": 0.77, "H": 0.44}[ac]
    pr_w = ({"N": 0.85, "L": 0.68, "H": 0.50} if scope == "C" else {"N": 0.85, "L": 0.62, "H": 0.27})[pr]
    ui_w = {"N": 0.85, "R": 0.62}[ui]
    cia_w = {"H": 0.56, "L": 0.22, "N": 0.0}

    iss = 1.0 - ((1.0 - cia_w[c_m]) * (1.0 - cia_w[i_m]) * (1.0 - cia_w[a_m]))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av_w * ac_w * pr_w * ui_w
    if impact <= 0:
        base = 0.0
    elif scope == "U":
        base = _cvss_roundup(min(impact + exploitability, 10.0))
    else:
        base = _cvss_roundup(min(1.08 * (impact + exploitability), 10.0))

    if base >= 9.0:
        sev = "critical"
    elif base >= 7.0:
        sev = "high"
    elif base >= 4.0:
        sev = "medium"
    elif base > 0.0:
        sev = "low"
    else:
        sev = "none"

    vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{scope}/C:{c_m}/I:{i_m}/A:{a_m}"
    return {"cvss_score": base, "cvss_vector": vector, "cvss_severity": sev}


def score_attack_path(edges: List[str], source_name: str = "", hops: Optional[int] = None) -> Dict[str, Any]:
    """
    Многофакторная оценка риска пути к Tier Zero (шкала 0..10):
    учитывает базовый импакт цели (Tier Zero), максимальный вектор эксплуатации,
    неавторизованный вход и строгое затухание с ростом длины цепочки.
    """
    h = hops if hops is not None else max(len(edges), 1)
    exploit_edges = [rel for rel in edges if rel != "MEMBER_OF"]
    is_unauth = source_name.startswith("[Unauthenticated") or ("CAN_ASREP_ROAST" in edges)
    hop_decay = 0.93 ** max(h - 1, 0)

    if exploit_edges:
        max_vec = max(
            BASE_EDGE_WEIGHT.get(rel, 1.0) * EDGE_EXPLOITABILITY.get(rel, 1.0)
            for rel in exploit_edges
        )
        extra_vec_bonus = min(1.0, 0.35 * max(len(exploit_edges) - 1, 0))
        unauth_bonus = 1.8 if is_unauth else 0.0
        base_score = 5.5 + max_vec + extra_vec_bonus + unauth_bonus
        entry_mult = 1.4 if is_unauth else 1.0
    else:
        base_score = 4.8
        entry_mult = 1.0

    weighted = round(min(10.0, base_score * hop_decay), 2)
    if weighted >= 7.5:
        sev = "critical"
    elif weighted >= 4.5:
        sev = "high"
    elif weighted >= 2.0:
        sev = "medium"
    else:
        sev = "low"

    cvss = compute_cvss_v31(edges, source_name=source_name, hops=h)
    if exploit_edges:
        parts = [f"5.5(T0)", f"{round(max_vec, 2)}(vec)"]
        if extra_vec_bonus > 0:
            parts.append(f"{round(extra_vec_bonus, 2)}(multi)")
        if unauth_bonus > 0:
            parts.append(f"{unauth_bonus}(unauth)")
        formula = f"min(10, ({' + '.join(parts)}) × 0.93^{max(h - 1, 0)}) = {weighted}"
    else:
        formula = f"4.8(member) × 0.93^{max(h - 1, 0)} = {weighted}"

    return {
        "weighted_risk": weighted,
        "severity": sev,
        "entry_multiplier": entry_mult,
        "hop_decay": round(hop_decay, 3),
        "risk_formula": formula,
        "cvss_score": cvss["cvss_score"],
        "cvss_vector": cvss["cvss_vector"],
        "cvss_severity": cvss["cvss_severity"],
    }


def compute_paths_from_topology(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    max_hops: int = 6,
) -> List[Dict[str, Any]]:
    node_map = {n["id"]: n for n in nodes}
    adj: Dict[str, List[Dict[str, Any]]] = {}
    for e in edges:
        adj.setdefault(e["from_id"], []).append(e)

    tz_ids = {nid for nid, n in node_map.items() if n.get("high_value")}
    results: List[Dict[str, Any]] = []

    for src_id, src_node in node_map.items():
        if src_id in tz_ids:
            continue
        queue = deque([(src_id, [src_node["label"]], [])])
        visited = {src_id}
        while queue:
            curr, p_nodes, p_edges = queue.popleft()
            if len(p_edges) >= max_hops:
                continue
            for edge in adj.get(curr, []):
                nxt = edge["to_id"]
                if nxt in visited or nxt not in node_map:
                    continue
                nxt_node = node_map[nxt]
                new_nodes = p_nodes + [nxt_node["label"]]
                new_edges = p_edges + [edge["relation"]]
                if nxt in tz_ids:
                    scored = score_attack_path(new_edges, source_name=src_node["label"], hops=len(new_edges))
                    results.append(
                        {
                            "source": src_node["label"],
                            "target": nxt_node["label"],
                            "hops": len(new_edges),
                            "nodes": new_nodes,
                            "edges": new_edges,
                            "weighted_risk": scored["weighted_risk"],
                            "severity": scored["severity"],
                        }
                    )
                visited.add(nxt)
                queue.append((nxt, new_nodes, new_edges))

    results.sort(key=lambda x: (-x["weighted_risk"], x["hops"], x["source"]))
    return results


def compute_security_score(paths: List[Dict[str, Any]], risk_edges_count: int) -> int:
    penalty = len(paths) * 8 + sum(p.get("weighted_risk", 1.0) for p in paths) * 1.5 + risk_edges_count * 3
    if penalty <= 0:
        return 100
    return max(1, min(100, int(round(100.0 * math.exp(-penalty / 150.0)))))


def compute_blast_radius(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    max_hops: int = 6,
    limit: int = 15,
) -> List[Dict[str, Any]]:
    """
    Для каждого непривилегированного узла вычисляет радиус поражения:
    сколько всего объектов AD и сколько узлов Tier Zero достижимо из него.
    """
    node_map = {n["id"]: n for n in nodes}
    adj: Dict[str, List[Dict[str, Any]]] = {}
    for e in edges:
        adj.setdefault(e["from_id"], []).append(e)

    total_non_self = max(len(nodes) - 1, 1)
    tz_total = max(sum(1 for n in nodes if n.get("high_value")), 1)
    rows: List[Dict[str, Any]] = []

    for src_id, src_node in node_map.items():
        if src_node.get("high_value"):
            continue
        if src_id not in adj:
            continue

        visited: Set[str] = {src_id}
        queue = deque([(src_id, 0)])
        reachable_tz: List[str] = []
        risk_vectors: Set[str] = set()

        while queue:
            curr, depth = queue.popleft()
            if depth >= max_hops:
                continue
            for edge in adj.get(curr, []):
                nxt = edge["to_id"]
                if edge["relation"] != "MEMBER_OF":
                    risk_vectors.add(edge["relation"])
                if nxt in visited or nxt not in node_map:
                    continue
                visited.add(nxt)
                if node_map[nxt].get("high_value"):
                    reachable_tz.append(node_map[nxt]["label"])
                queue.append((nxt, depth + 1))

        reachable_total = len(visited) - 1
        if reachable_total == 0:
            continue
        tz_pct = round(len(reachable_tz) / tz_total * 100.0, 1)
        domain_pct = round(reachable_total / total_non_self * 100.0, 1)
        vector_weight = sum(
            BASE_EDGE_WEIGHT.get(v, 1.0) * EDGE_EXPLOITABILITY.get(v, 1.0)
            for v in risk_vectors
        )
        is_unauth_entry = src_id.startswith("entrypoint:")
        entry_mult = 1.4 if is_unauth_entry else 1.0
        unauth_foothold_bonus = 2.0 if (is_unauth_entry and reachable_total > 0) else 0.0
        impact_score = round(
            min(
                10.0,
                len(reachable_tz) * 3.0
                + vector_weight * entry_mult
                + unauth_foothold_bonus
                + domain_pct * 0.05,
            ),
            2,
        )

        rows.append(
            {
                "node_id": src_id,
                "name": src_node["label"],
                "reachable_objects": reachable_total,
                "domain_coverage_pct": domain_pct,
                "reachable_tier_zero": len(reachable_tz),
                "tier_zero_pct": tz_pct,
                "tier_zero_targets": sorted(reachable_tz)[:5],
                "risk_vectors": sorted(risk_vectors),
                "impact_score": impact_score,
            }
        )

    rows.sort(key=lambda r: (-r["reachable_tier_zero"], -r["impact_score"], -r["reachable_objects"]))
    return rows[:limit]


def simulate_what_if(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    remove_from: Optional[str] = None,
    remove_relation: Optional[str] = None,
    remove_to: Optional[str] = None,
    remove_node: Optional[str] = None,
    max_hops: int = 6,
) -> Dict[str, Any]:
    """
    Виртуально удаляет выбранное ребро или узел и пересчитывает метрики защищённости
    без изменения данных в Neo4j.
    """
    node_map = {n["id"]: n for n in nodes}

    before_paths = compute_paths_from_topology(nodes, edges, max_hops=max_hops)
    before_risk_edges = sum(1 for e in edges if e["relation"] != "MEMBER_OF")
    score_before = compute_security_score(before_paths, before_risk_edges)

    filtered_nodes = []
    removed_node_ids: Set[str] = set()
    for n in nodes:
        if remove_node and (n["label"] == remove_node or n["id"] == remove_node):
            removed_node_ids.add(n["id"])
            continue
        filtered_nodes.append(n)

    filtered_edges = []
    removed_edges_count = 0
    for e in edges:
        if e["from_id"] in removed_node_ids or e["to_id"] in removed_node_ids:
            removed_edges_count += 1
            continue
        src_name = node_map.get(e["from_id"], {}).get("label", e["from_id"])
        dst_name = node_map.get(e["to_id"], {}).get("label", e["to_id"])
        match_edge = (
            (remove_from or remove_relation or remove_to)
            and (not remove_from or src_name == remove_from or e["from_id"] == remove_from)
            and (not remove_relation or e["relation"] == remove_relation)
            and (not remove_to or dst_name == remove_to or e["to_id"] == remove_to)
        )
        if match_edge:
            removed_edges_count += 1
            continue
        filtered_edges.append(e)

    after_paths = compute_paths_from_topology(filtered_nodes, filtered_edges, max_hops=max_hops)
    after_risk_edges = sum(1 for e in filtered_edges if e["relation"] != "MEMBER_OF")
    score_after = compute_security_score(after_paths, after_risk_edges)

    before_cnt = len(before_paths)
    after_cnt = len(after_paths)
    eliminated = max(before_cnt - after_cnt, 0)
    reduction_pct = round((eliminated / before_cnt) * 100.0, 1) if before_cnt > 0 else 0.0

    return {
        "simulated_action": (
            f"Удалить узел '{remove_node}'"
            if remove_node
            else f"Удалить связь '{remove_from or '*'} -[{remove_relation or '*'}]-> {remove_to or '*'}'"
        ),
        "removed_edges_count": removed_edges_count,
        "security_score_before": score_before,
        "security_score_after": score_after,
        "security_score_delta": score_after - score_before,
        "paths_before": before_cnt,
        "paths_after": after_cnt,
        "paths_eliminated": eliminated,
        "paths_reduction_pct": reduction_pct,
    }
