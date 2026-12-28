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


EXPOSURE_BASE_SCORE: Dict[str, float] = {
    "EXPOSED_WINRM_HTTP": 3.8,
    "EXPOSED_RDP_DC": 3.8,
    "LDAPS_UNAVAILABLE": 3.6,
    "WEAK_TLS_LDAPS": 5.2,
    "DNS_AXFR_ALLOWED": 5.5,
    "SMB_SIGNING_DISABLED": 5.8,
    "SMBV1_ENABLED": 6.2,
    "OUTDATED_TOMCAT": 4.2,
    "EXPOSED_TOMCAT_MANAGER": 6.0,
    "SERVICE_VERSION_DISCLOSURE": 3.0,
    "POTENTIAL_SERVICE_CVE": 4.4,
}
HIGH_EXPOSURE_EDGES = {"WEAK_TLS_LDAPS", "DNS_AXFR_ALLOWED", "SMB_SIGNING_DISABLED", "SMBV1_ENABLED", "EXPOSED_TOMCAT_MANAGER"}


def compute_cvss_v31(edges: List[str], source_name: str = "", hops: int = 1) -> Dict[str, Any]:
    """Точный расчёт CVSS v3.1 Base Score (FIRST.org) для пути эскалации к Tier Zero."""
    exploit_edges = [rel for rel in edges if rel != "MEMBER_OF"]
    is_unauth = source_name.startswith("[Unauthenticated") or ("CAN_ASREP_ROAST" in edges)

    is_exposure_only = bool(exploit_edges) and all(rel in EXPOSURE_BASE_SCORE for rel in exploit_edges)
    av = "N"
    if is_exposure_only:
        if any(rel in HIGH_EXPOSURE_EDGES for rel in exploit_edges):
            ac, pr, ui, scope = "H", "N", "N", "U"
            c_m, i_m, a_m = "H", "H", "N"
        else:
            ac, pr, ui, scope = "H", "L", "N", "U"
            c_m, i_m, a_m = "L", "L", "N"
    else:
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

    is_exposure_only = bool(exploit_edges) and all(rel in EXPOSURE_BASE_SCORE for rel in exploit_edges)
    if is_exposure_only:
        base_score = max(EXPOSURE_BASE_SCORE[rel] for rel in exploit_edges)
        entry_mult = 1.0
    elif exploit_edges:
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
    if is_exposure_only:
        formula = f"{round(base_score, 2)}(exposure) × 0.93^{max(h - 1, 0)} = {weighted}"
    elif exploit_edges:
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
        seen_tz_paths: Set[Tuple[Tuple[str, ...], Tuple[str, ...]]] = set()
        while queue:
            curr, p_nodes, p_edges = queue.popleft()
            if len(p_edges) >= max_hops:
                continue
            for edge in adj.get(curr, []):
                nxt = edge["to_id"]
                if nxt not in node_map:
                    continue
                nxt_node = node_map[nxt]
                new_nodes = p_nodes + [nxt_node["label"]]
                new_edges = p_edges + [edge["relation"]]
                if nxt in tz_ids:
                    sig = (tuple(new_nodes), tuple(new_edges))
                    if sig in seen_tz_paths:
                        continue
                    seen_tz_paths.add(sig)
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
                    continue
                if nxt in visited:
                    continue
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
        if risk_vectors and all(v in EXPOSURE_BASE_SCORE for v in risk_vectors):
            is_unauth_entry = src_id.startswith("entrypoint:") or src_id == "unauth_net"
            entry_mult = 1.0
            unauth_foothold_bonus = 0.0
            vector_weight = sum(EXPOSURE_BASE_SCORE[v] for v in risk_vectors)
            max_exp = max(EXPOSURE_BASE_SCORE[v] for v in risk_vectors)
            breadth_bonus = min(0.8, 0.2 * max(len(risk_vectors) - 1, 0))
            raw_impact = min(6.9, max_exp + breadth_bonus)
        else:
            vector_weight = sum(
                BASE_EDGE_WEIGHT.get(v, 1.0) * EDGE_EXPLOITABILITY.get(v, 1.0)
                for v in risk_vectors
            )
            is_unauth_entry = src_id.startswith("entrypoint:")
            entry_mult = 1.4 if is_unauth_entry else 1.0
            unauth_foothold_bonus = 2.0 if (is_unauth_entry and reachable_total > 0) else 0.0
            raw_impact = min(
                10.0,
                len(reachable_tz) * 3.0
                + vector_weight * entry_mult
                + unauth_foothold_bonus
                + domain_pct * 0.05,
            )
        impact_score = round(
            raw_impact,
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


# Операционная стоимость устранения связи c(e) для задачи Weighted Minimum Cut / Hitting Set
EDGE_REMEDIATION_COST: Dict[str, float] = {
    "CAN_ASREP_ROAST": 1.0,
    "CAN_KERBEROAST": 1.2,
    "CAN_ENROLL_ESC1": 1.2,
    "CAN_ENROLL_ESC2": 1.3,
    "CAN_ENROLL_ESC3": 1.3,
    "CAN_MODIFY_TEMPLATE_ESC4": 1.4,
    "CAN_ENROLL_ESC9": 1.3,
    "CAN_ENROLL_ESC15": 1.3,
    "SHARES_PASSWORD_WITH": 1.5,
    "FORCE_CHANGE_PASSWORD": 1.8,
    "ADD_MEMBER": 2.0,
    "ADD_KEY_CREDENTIAL_LINK": 2.0,
    "ALLOWED_TO_ACT": 2.2,
    "ALLOWED_TO_DELEGATE": 2.2,
    "UNCONSTRAINED_DELEGATION": 2.5,
    "GENERIC_ALL": 2.5,
    "WRITEDACL": 2.5,
    "WRITE_OWNER": 2.5,
    "OWNS": 2.5,
    "GPO_ABUSE": 2.8,
    "DCSYNC": 3.0,
    "CAN_RDP": 2.0,
    "MEMBER_OF": 5.0,
        "ANONYMOUS_LDAP_READ": 1.0,
    "DNS_AXFR_ALLOWED": 1.0,
    "SMBV1_ENABLED": 1.2,
    "EXPOSED_TOMCAT_MANAGER": 1.4,
    "OUTDATED_TOMCAT": 2.0,
    "SERVICE_VERSION_DISCLOSURE": 1.6,
    "POTENTIAL_SERVICE_CVE": 1.8,
    "SMB_SIGNING_DISABLED": 1.3,
    "ADCS_ESC8_HTTP": 1.4,
    "EXPOSED_WINRM_HTTP": 1.5,
    "EXPOSED_RDP_DC": 1.5,
    "WEAK_TLS_LDAPS": 1.6,
    "LDAPS_UNAVAILABLE": 1.8,
    "ADCS_ESCALATES_TO_DOMAIN": 99.0,  # служебное ребро (устраняется через CAN_ENROLL_ESC*)
}


def compute_optimal_remediation_plan(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    max_hops: int = 6,
    max_steps: int = 10,
) -> Dict[str, Any]:
    """
    Жадный алгоритм взвешенного минимального разреза (Weighted Hitting Set / Min-Cut)
    с пересчётом обходных путей на каждом шаге: находит минимальную последовательность
    удаления рёбер, снижающую число путей к Tier Zero до 0 с минимальной стоимостью c(e).
    """
    node_map = {n["id"]: n for n in nodes}

    def _clean_paths(cur_edges: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        raw = compute_paths_from_topology(nodes, cur_edges, max_hops=max_hops)
        return [p for p in raw if not str((p.get("nodes") or [""])[0]).startswith("ADCS:")]

    working_edges = list(edges)
    initial_paths = _clean_paths(working_edges)
    ignored_risk = {"MEMBER_OF", "ADCS_ESCALATES_TO_DOMAIN"}
    initial_risk_edges = sum(1 for e in working_edges if e.get("relation") not in ignored_risk)
    initial_score = compute_security_score(initial_paths, initial_risk_edges)
    initial_count = len(initial_paths)

    steps: List[Dict[str, Any]] = []
    current_paths = initial_paths
    total_cost = 0.0

    for step_idx in range(1, max_steps + 1):
        if not current_paths:
            break

        # Подсчёт суммарного риска путей, проходящих через каждое ребро (from, rel, to)
        edge_risk_sum: Dict[Tuple[str, str, str], float] = {}
        edge_path_cnt: Dict[Tuple[str, str, str], int] = {}

        for pt in current_paths:
            p_nodes = pt.get("nodes") or []
            p_edges = pt.get("edges") or []
            p_risk = float(pt.get("weighted_risk", pt.get("risk_score", 1.0)) or 1.0)
            seen_in_path: Set[Tuple[str, str, str]] = set()
            for u, rel, v in zip(p_nodes, p_edges, p_nodes[1:]):
                key = (str(u), str(rel), str(v))
                if key in seen_in_path:
                    continue
                seen_in_path.add(key)
                edge_risk_sum[key] = edge_risk_sum.get(key, 0.0) + p_risk
                edge_path_cnt[key] = edge_path_cnt.get(key, 0) + 1

        if not edge_risk_sum:
            break

        # Выбор ребра e* = argmax (sum R(p) / c(e))
        best_key = max(
            edge_risk_sum.keys(),
            key=lambda k: (
                edge_risk_sum[k] / EDGE_REMEDIATION_COST.get(k[1], 2.5),
                edge_path_cnt[k],
            ),
        )
        u_name, rel, v_name = best_key
        cost = EDGE_REMEDIATION_COST.get(rel, 2.5)
        efficiency = round(edge_risk_sum[best_key] / cost, 2)

        # Удаляем выбранное ребро из графа и пересчитываем пути (учитывая обходные маршруты)
        before_cnt = len(current_paths)
        next_edges = []
        removed_now = 0
        for e in working_edges:
            s_lbl = node_map.get(e["from_id"], {}).get("label", e["from_id"])
            t_lbl = node_map.get(e["to_id"], {}).get("label", e["to_id"])
            if s_lbl == u_name and e.get("relation") == rel and t_lbl == v_name:
                removed_now += 1
                continue
            next_edges.append(e)

        if removed_now == 0:
            break

        working_edges = next_edges
        next_paths = _clean_paths(working_edges)
        after_cnt = len(next_paths)
        eliminated = max(before_cnt - after_cnt, 0)
        rem_risk_edges = sum(1 for e in working_edges if e.get("relation") not in ignored_risk)
        next_score = compute_security_score(next_paths, rem_risk_edges)
        total_cost = round(total_cost + cost, 2)

        cum_elim = max(initial_count - after_cnt, 0)
        cum_pct = round((cum_elim / initial_count) * 100.0, 1) if initial_count > 0 else 100.0

        steps.append(
            {
                "step": step_idx,
                "from_node": u_name,
                "relation": rel,
                "to_node": v_name,
                "operational_cost": cost,
                "efficiency_ratio": efficiency,
                "paths_eliminated": eliminated,
                "paths_remaining": after_cnt,
                "cumulative_reduction_pct": cum_pct,
                "projected_security_score": next_score,
                "projected_compromise_prob": compute_noisy_or_risk(next_paths),
            }
        )
        current_paths = next_paths

    final_score = steps[-1]["projected_security_score"] if steps else initial_score
    initial_prob = compute_noisy_or_risk(initial_paths)
    final_prob = compute_noisy_or_risk(current_paths)
    exact_cut = compute_exact_min_cut(nodes, edges, initial_paths)
    c_opt = exact_cut["exact_min_cut_cost"]
    approx_ratio = round(total_cost / c_opt, 3) if c_opt > 0 and len(current_paths) == 0 else None

    return {
        "algorithm": "Iterative Weighted Minimum Cut (Greedy Hitting Set) + Exact Edmonds-Karp Bound",
        "formula": "e* = argmax_e ( sum_{p in P(e)} R(p) / c(e) ); P_T0 = 1 - prod(1 - prod p(e))",
        "initial_paths": initial_count,
        "remaining_paths": len(current_paths),
        "initial_security_score": initial_score,
        "projected_security_score": final_score,
        "initial_compromise_prob": initial_prob,
        "projected_compromise_prob": final_prob,
        "exact_min_cut_cost": c_opt,
        "exact_min_cut_edges": exact_cut["exact_min_cut_edges"],
        "approximation_ratio": approx_ratio,
        "total_steps": len(steps),
        "total_operational_cost": total_cost,
        "full_mitigation_achieved": len(current_paths) == 0,
        "steps": steps,
    }


# Вероятность успешной эксплуатации ребра p(e) in (0, 1] для модели Probabilistic Attack Graph / Noisy-OR
EDGE_EXPLOIT_PROB: Dict[str, float] = {
    "MEMBER_OF": 1.00,
    "ADCS_ESCALATES_TO_DOMAIN": 0.98,
    "DCSYNC": 0.95,
    "CAN_ENROLL_ESC1": 0.90,
    "CAN_ENROLL_ESC2": 0.85,
    "CAN_ENROLL_ESC3": 0.85,
    "CAN_MODIFY_TEMPLATE_ESC4": 0.85,
    "CAN_ENROLL_ESC9": 0.80,
    "CAN_ENROLL_ESC15": 0.80,
    "GENERIC_ALL": 0.85,
    "WRITEDACL": 0.82,
    "WRITE_OWNER": 0.80,
    "OWNS": 0.80,
    "ADD_MEMBER": 0.85,
    "FORCE_CHANGE_PASSWORD": 0.80,
    "ADD_KEY_CREDENTIAL_LINK": 0.82,
    "SHARES_PASSWORD_WITH": 0.88,
    "ALLOWED_TO_ACT": 0.78,
    "ALLOWED_TO_DELEGATE": 0.75,
    "UNCONSTRAINED_DELEGATION": 0.75,
    "GPO_ABUSE": 0.78,
    "CAN_RDP": 0.70,
    "CAN_ASREP_ROAST": 0.65,
        "ANONYMOUS_LDAP_READ": 0.90,
    "ADCS_ESC8_HTTP": 0.85,
    "SMBV1_ENABLED": 0.80,
    "EXPOSED_TOMCAT_MANAGER": 0.72,
    "OUTDATED_TOMCAT": 0.45,
    "SERVICE_VERSION_DISCLOSURE": 0.35,
    "POTENTIAL_SERVICE_CVE": 0.40,
    "SMB_SIGNING_DISABLED": 0.78,
    "DNS_AXFR_ALLOWED": 0.75,
    "WEAK_TLS_LDAPS": 0.65,
    "LDAPS_UNAVAILABLE": 0.60,
    "EXPOSED_WINRM_HTTP": 0.55,
    "EXPOSED_RDP_DC": 0.50,
    "CAN_KERBEROAST": 0.55,
}


def compute_noisy_or_risk(paths: List[Dict[str, Any]]) -> float:
    """
    Вероятность компрометации Tier Zero по модели Noisy-OR:
    P_T0 = 1 - prod_{pi in P} (1 - prod_{e in pi} p(e))
    """
    if not paths:
        return 0.0
    survive_prob = 1.0
    for pt in paths:
        p_edges = pt.get("edges") or []
        if not p_edges:
            continue
        path_prob = 1.0
        for rel in p_edges:
            path_prob *= EDGE_EXPLOIT_PROB.get(str(rel), 0.60)
        survive_prob *= max(0.0, 1.0 - path_prob)
    return round(1.0 - survive_prob, 4)


def compute_exact_min_cut(
    nodes: List[Dict[str, Any]],
    edges: List[Dict[str, Any]],
    active_paths: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Точный минимальный взвешенный S-T разрез (теорема Форда-Фалкерсона, алгоритм Эдмондса-Карпа).
    Даёт глобальную нижнюю границу стоимости полного отсечения Tier Zero (C*_min)
    и оптимальный набор рёбер E*_cut.
    """
    from collections import deque

    if not active_paths:
        return {"exact_min_cut_cost": 0.0, "exact_min_cut_edges": []}

    label_to_id = {n.get("label", n["id"]): n["id"] for n in nodes}
    id_to_label = {n["id"]: n.get("label", n["id"]) for n in nodes}

    sources: Set[str] = set()
    targets: Set[str] = set()
    for pt in active_paths:
        p_nodes = pt.get("nodes") or []
        if len(p_nodes) >= 2:
            s_id = label_to_id.get(p_nodes[0], p_nodes[0])
            t_id = label_to_id.get(p_nodes[-1], p_nodes[-1])
            sources.add(s_id)
            targets.add(t_id)

    sources -= targets
    if not sources or not targets:
        return {"exact_min_cut_cost": 0.0, "exact_min_cut_edges": []}

    S, T = "__SUPER_SOURCE__", "__SUPER_SINK__"
    INF = 1e9

    # Граф остаточных пропускных способностей: cap[u][v]
    cap: Dict[str, Dict[str, float]] = {}
    edge_meta: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}

    def _add_cap(u: str, v: str, c: float) -> None:
        cap.setdefault(u, {})
        cap.setdefault(v, {})
        cap[u][v] = cap[u].get(v, 0.0) + c
        cap[v].setdefault(u, 0.0)

    for s in sources:
        _add_cap(S, s, INF)
    for t in targets:
        _add_cap(t, T, INF)

    for e in edges:
        u = e["from_id"]
        v = e["to_id"]
        rel = str(e.get("relation", ""))
        cost = EDGE_REMEDIATION_COST.get(rel, 2.5)
        _add_cap(u, v, cost)
        edge_meta.setdefault((u, v), []).append({"relation": rel, "cost": cost})

    # Алгоритм Эдмондса-Карпа (BFS по кратчайшему увеличивающему пути)
    max_flow = 0.0
    while True:
        parent: Dict[str, str] = {S: S}
        q = deque([S])
        while q and T not in parent:
            u = q.popleft()
            for v, rem in cap.get(u, {}).items():
                if v not in parent and rem > 1e-9:
                    parent[v] = u
                    q.append(v)
        if T not in parent:
            break
        bottleneck = INF
        cur = T
        while cur != S:
            prev = parent[cur]
            bottleneck = min(bottleneck, cap[prev][cur])
            cur = prev
        cur = T
        while cur != S:
            prev = parent[cur]
            cap[prev][cur] -= bottleneck
            cap[cur][prev] += bottleneck
            cur = prev
        max_flow += bottleneck

    # Восстановление рёбер минимального разреза: из достижимых от S в недостижимые
    reachable: Set[str] = {S}
    q = deque([S])
    while q:
        u = q.popleft()
        for v, rem in cap.get(u, {}).items():
            if v not in reachable and rem > 1e-9:
                reachable.add(v)
                q.append(v)

    cut_edges: List[Dict[str, Any]] = []
    for (u, v), metas in edge_meta.items():
        if u in reachable and v not in reachable:
            for m in metas:
                cut_edges.append({
                    "from_node": id_to_label.get(u, u),
                    "relation": m["relation"],
                    "to_node": id_to_label.get(v, v),
                    "operational_cost": m["cost"],
                })

    return {
        "exact_min_cut_cost": round(max_flow, 2),
        "exact_min_cut_edges": cut_edges,
    }
