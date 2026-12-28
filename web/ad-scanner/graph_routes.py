import math
import json
import os
from collections import Counter, deque
from pathlib import Path
from typing import Any, Dict, List

import html
from datetime import datetime, timezone
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from graph.ingest import load_graph_export
from graph.neo4j_client import Neo4jGraphClient
from graph.risk_engine import compute_optimal_remediation_plan

router = APIRouter(prefix="/api/graph", tags=["graph"])
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
NON_SNAPSHOT_JSON_FILES = {
    "latest_inventory.json",
    "service_advisories.json",
    "latest_web_findings.json",
}

# Справочник MITRE ATT&CK и безопасных рекомендаций для администратора
MITRE_REMEDIATION: Dict[str, Dict[str, str]] = {
    "SHARES_PASSWORD_WITH": {
        "mitre_id": "T1078.002",
        "mitre_name": "Valid Accounts: Domain Accounts (Password Reuse)",
        "remediation": "Сбросить пароли всех затронутых учёток, внедрить политику уникальных паролей и разделение Tier 0 / Tier 1 / Tier 2.",
    },
    "EXPOSED_WINRM_HTTP": {
        "mitre_id": "T1021.006",
        "mitre_name": "Remote Services: Windows Remote Management (HTTP 5985)",
        "remediation": "Ограничить доступ к WinRM (5985/5986) через Windows Firewall только для PAW/Tier 0 и перевести WinRM на HTTPS (5986).",
    },
    "EXPOSED_RDP_DC": {
        "mitre_id": "T1021.001",
        "mitre_name": "Remote Services: Remote Desktop Protocol on DC",
        "remediation": "Ограничить TCP 3389 на контроллере домена через Windows Firewall только для административных станций (PAW) и включить NLA.",
    },
    "SMB_SIGNING_DISABLED": {
        "mitre_id": "T1557.001",
        "mitre_name": "Adversary-in-the-Middle: SMB Signing Not Required (NTLM Relay)",
        "remediation": "Включить GPO: Microsoft network server: Digitally sign communications (always) = Enabled.",
    },
    "SERVICE_VERSION_DISCLOSURE": {
        "mitre_id": "T1592.002",
        "mitre_name": "Gather Victim Host Information: Software Version Disclosure",
        "remediation": "Отключить вывод версии в HTTP-заголовках/баннерах (ServerTokens, showServerInfo='false') и контролировать доступ к порту.",
    },
    "POTENTIAL_SERVICE_CVE": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application: Potential Version-Matched Vulnerability",
        "remediation": "Подтвердить применимость CVE с учётом бэкпортированных патчей и обновить ПО по официальному бюллетеню вендора.",
    },
    "OUTDATED_TOMCAT": {
        "mitre_id": "T1592.002",
        "mitre_name": "Gather Victim Host Information: Legacy Apache Tomcat / Version Disclosure",
        "remediation": "Перейти на актуальную ветку Apache Tomcat 10.1.x / 11.0.x, скрыть версию (showServerInfo='false') и сверять патч-уровень по бюллетеням Apache.",
    },
    "EXPOSED_TOMCAT_MANAGER": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application: Exposed Tomcat Manager",
        "remediation": "Удалить /manager и /host-manager либо ограничить доступ в context.xml через RemoteAddrValve (127.0.0.1).",
    },
    "SMBV1_ENABLED": {
        "mitre_id": "T1210",
        "mitre_name": "Exploitation of Remote Services: Deprecated SMBv1 Enabled",
        "remediation": "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force и удалить компонент FS-SMB1.",
    },
    "ADCS_ESC8_HTTP": {
        "mitre_id": "T1649",
        "mitre_name": "Steal or Forge Authentication Certificates (ADCS ESC8 HTTP)",
        "remediation": "Отключить HTTP Web Enrollment (/certsrv) в IIS или включить обязательный HTTPS + EPA.",
    },
    "LDAPS_UNAVAILABLE": {
        "mitre_id": "T1557",
        "mitre_name": "Adversary-in-the-Middle: LDAPS Unavailable (Plaintext LDAP)",
        "remediation": "Развернуть сертификат DC для LDAPS (636/tcp) и включить Require LDAP Signing через GPO.",
    },
    "WEAK_TLS_LDAPS": {
        "mitre_id": "T1557",
        "mitre_name": "Adversary-in-the-Middle: Weak TLS / Certificate on LDAPS",
        "remediation": "Отключить TLS 1.0/1.1 через Schannel (GPO), перевести LDAPS на TLS 1.2/1.3 и обновить сертификат DC.",
    },
    "DNS_AXFR_ALLOWED": {
        "mitre_id": "T1590.002",
        "mitre_name": "Gather Victim Network Information: Unauthorized DNS AXFR",
        "remediation": "Отключить неавторизованный Zone Transfer в DNS Manager -> Properties зоны -> Zone Transfers.",
    },
    "ANONYMOUS_LDAP_READ": {
        "mitre_id": "T1087.002",
        "mitre_name": "Account Discovery: Anonymous LDAP Query Allowed",
        "remediation": "Сбросить седьмой бит dSHeuristics в 0 и удалить право Read для ANONYMOUS LOGON в корне домена.",
    },
    "CAN_ASREP_ROAST": {
        "mitre_id": "T1558.004",
        "mitre_name": "AS-REP Roasting",
        "remediation": "Set-ADAccountControl -Identity '<user>' -DoesNotRequirePreAuth $false",
    },
    "CAN_KERBEROAST": {
        "mitre_id": "T1558.003",
        "mitre_name": "Kerberoasting",
        "remediation": "Перевести учётную запись на gMSA или задать сложный пароль длиной 25+ символов.",
    },
    "UNCONSTRAINED_DELEGATION": {
        "mitre_id": "T1558",
        "mitre_name": "Unconstrained Delegation",
        "remediation": "Set-ADAccountControl -Identity '<obj>' -TrustedForDelegation $false",
    },
    "ALLOWED_TO_DELEGATE": {
        "mitre_id": "T1558",
        "mitre_name": "Constrained Delegation",
        "remediation": "Проверить атрибут msDS-AllowedToDelegateTo и удалить избыточные SPN.",
    },
    "GENERIC_ALL": {
        "mitre_id": "T1222.001",
        "mitre_name": "AD ACL Abuse (GenericAll)",
        "remediation": "Удалить избыточную ACE GenericAll в ACL целевого объекта (ADUC / dsacls).",
    },
    "WRITEDACL": {
        "mitre_id": "T1222.001",
        "mitre_name": "AD ACL Abuse (WriteDacl)",
        "remediation": "Отозвать право WriteDacl на целевом объекте у непривилегированного субъекта.",
    },
    "WRITE_OWNER": {
        "mitre_id": "T1222.001",
        "mitre_name": "AD ACL Abuse (WriteOwner)",
        "remediation": "Отозвать право WriteOwner и вернуть владельца объекта на Domain Admins.",
    },
    "OWNS": {
        "mitre_id": "T1222.001",
        "mitre_name": "AD Object Ownership Abuse",
        "remediation": "Передать владение объектом группе Domain Admins.",
    },
    "DCSYNC": {
        "mitre_id": "T1003.006",
        "mitre_name": "DCSync Replication Rights",
        "remediation": "Удалить права DS-Replication-Get-Changes(-All) на корневом объекте домена.",
    },
    "FORCE_CHANGE_PASSWORD": {
        "mitre_id": "T1098",
        "mitre_name": "AD ACL Abuse (ForceChangePassword)",
        "remediation": "Отозвать расширенное право User-Force-Change-Password на целевом пользователе в ADUC.",
    },
    "ADD_MEMBER": {
        "mitre_id": "T1098",
        "mitre_name": "AD ACL Abuse (AddMember)",
        "remediation": "Отозвать право WriteProperty на атрибут member целевой группы в ACL.",
    },
    "ADD_KEY_CREDENTIAL_LINK": {
        "mitre_id": "T1098",
        "mitre_name": "Shadow Credentials (msDS-KeyCredentialLink)",
        "remediation": "Отозвать право записи на атрибут msDS-KeyCredentialLink у непривилегированного субъекта.",
    },
    "ALLOWED_TO_ACT": {
        "mitre_id": "T1558",
        "mitre_name": "Resource-Based Constrained Delegation (RBCD)",
        "remediation": "Очистить атрибут: Set-ADComputer -Identity '<computer>' -PrincipalsAllowedToDelegateToAccount $null",
    },
    "GPO_ABUSE": {
        "mitre_id": "T1484.001",
        "mitre_name": "Group Policy Modification",
        "remediation": "Ограничить права редактирования GPO только группой Domain Admins / Enterprise Admins.",
    },
    "CAN_ENROLL_ESC1": {
        "mitre_id": "T1649",
        "mitre_name": "ADCS ESC1 Certificate Abuse",
        "remediation": "Отключить 'Supply in the request' в шаблоне сертификата или включить одобрение менеджера CA.",
    },
    "CAN_ENROLL_ESC2": {
        "mitre_id": "T1649",
        "mitre_name": "ADCS ESC2 Any Purpose / SubCA Template",
        "remediation": "Ограничить EKU шаблона и права Enroll доверенными группами.",
    },
    "CAN_ENROLL_ESC3": {
        "mitre_id": "T1649",
        "mitre_name": "ADCS ESC3 Enrollment Agent Template",
        "remediation": "Ограничить Enrollment Agent права и включить одобрение менеджера CA.",
    },
    "CAN_MODIFY_TEMPLATE_ESC4": {
        "mitre_id": "T1649",
        "mitre_name": "ADCS ESC4 Vulnerable Template ACL",
        "remediation": "Удалить права Write/WriteDacl/WriteOwner/GenericAll для непривилегированных субъектов.",
    },
    "CAN_ENROLL_ESC9": {
        "mitre_id": "T1649",
        "mitre_name": "ADCS ESC9 No Security Extension",
        "remediation": "Снять CT_FLAG_NO_SECURITY_EXTENSION и включить StrongCertificateBindingEnforcement = 2.",
    },
    "CAN_ENROLL_ESC15": {
        "mitre_id": "T1649",
        "mitre_name": "ADCS ESC15 (CVE-2024-49019)",
        "remediation": "Установить обновления Windows (CVE-2024-49019) и отключить устаревший шаблон Schema v1.",
    },
    "ADCS_ESCALATES_TO_DOMAIN": {
        "mitre_id": "T1649",
        "mitre_name": "ADCS Certificate-Based Domain Escalation",
        "remediation": "Исправить конфигурацию уязвимого шаблона сертификатов AD CS на CA.",
    },
    "TRUSTS": {
        "mitre_id": "T1482",
        "mitre_name": "Domain Trust Relationship",
        "remediation": "Проверить направление доверия и убедиться, что SID Filtering (Quarantine) включён.",
    },
    "MEMBER_OF": {
        "mitre_id": "T1078.002",
        "mitre_name": "Domain Group Membership",
        "remediation": "Remove-ADGroupMember -Identity '<group>' -Members '<user>'",
    },
}


class IngestRequest(BaseModel):
    filename: str
    clear_existing: bool = True


def _client() -> Neo4jGraphClient:
    return Neo4jGraphClient(
        uri=os.getenv("NEO4J_URI", "bolt://127.0.0.1:7687"),
        user=os.getenv("NEO4J_USER", "neo4j"),
        password=os.getenv("NEO4J_PASSWORD", "ChangeMeInEnv123!"),
    )


def _resolve_data_file(filename: str) -> Path:
    target = (DATA_DIR / filename).resolve()
    if not target.is_relative_to(DATA_DIR.resolve()) or not target.is_file():
        raise HTTPException(status_code=400, detail=f"Invalid export file path: {filename}")
    return target


def _compute_snapshot_paths(payload: Dict[str, Any], max_hops: int = 6) -> List[Dict[str, Any]]:
    """
    Быстрый локальный BFS-расчёт кратчайших путей от непривилегированных узлов
    к Tier Zero для режима сравнения 'До / После' без перезаписи Neo4j.
    """
    nodes = {n["id"]: n for n in payload["nodes"]}
    adj: Dict[str, List[Dict[str, Any]]] = {}
    for e in payload["edges"]:
        adj.setdefault(e["src"], []).append(e)

    tz_ids = {nid for nid, n in nodes.items() if n.get("high_value")}
    results: List[Dict[str, Any]] = []

    for src_id, src_node in nodes.items():
        if src_id in tz_ids or str(src_id).startswith("adcs_template:"):
            continue
        # BFS до каждого достижимого Tier Zero узла
        queue = deque([(src_id, [src_node["name"]], [], 0.0)])
        visited = {src_id}
        while queue:
            curr, path_nodes, path_edges, score = queue.popleft()
            if len(path_edges) >= max_hops:
                continue
            for edge in adj.get(curr, []):
                nxt = edge["dst"]
                if nxt in visited:
                    continue
                nxt_node = nodes.get(nxt)
                if not nxt_node:
                    continue
                new_nodes = path_nodes + [nxt_node["name"]]
                new_edges = path_edges + [edge["type"]]
                new_score = score + float(edge.get("weight", 1.0))
                if nxt in tz_ids:
                    results.append(
                        {
                            "source": src_node["name"],
                            "target": nxt_node["name"],
                            "hops": len(new_edges),
                            "nodes": new_nodes,
                            "edges": new_edges,
                            "risk_score": round(new_score, 2),
                        }
                    )
                else:
                    visited.add(nxt)
                    queue.append((nxt, new_nodes, new_edges, new_score))

    results.sort(key=lambda x: (-x["risk_score"], x["hops"], x["source"]))
    return results


def _security_score(paths: List[Dict[str, Any]], total_risk_edges: int) -> int:
    """Единый индекс защищённости домена (0..100), синхронизированный с What-If (risk_engine)."""
    from graph.risk_engine import compute_security_score, score_attack_path, compute_optimal_remediation_plan

    normalized: List[Dict[str, Any]] = []
    for pt in paths:
        if "weighted_risk" in pt:
            normalized.append(pt)
        else:
            scored = score_attack_path(
                pt.get("edges", []),
                source_name=pt.get("source", ""),
                hops=pt.get("hops"),
            )
            normalized.append({**pt, "weighted_risk": scored["weighted_risk"]})
    return compute_security_score(normalized, total_risk_edges)


@router.get("/snapshots")
def list_snapshots() -> dict:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    files = sorted(
        [
            p.name
            for p in DATA_DIR.glob("*.json")
            if p.name not in NON_SNAPSHOT_JSON_FILES and p.is_file()
        ],
        key=lambda name: (DATA_DIR / name).stat().st_mtime,
        reverse=True,
    )
    return {"count": len(files), "snapshots": files}


@router.post("/ingest")
def ingest_graph(req: IngestRequest) -> dict:
    target = _resolve_data_file(req.filename)
    payload = load_graph_export(target)
    client = _client()
    try:
        if req.clear_existing:
            with client.driver.session() as session:
                session.run("MATCH (n) DETACH DELETE n")
        client.ensure_constraints()
        client.upsert_graph(payload["nodes"], payload["edges"])
    finally:
        client.close()

    reuse_synced = 0
    try:
        reuse_res = sync_password_reuse_edges()
        reuse_synced = int(reuse_res.get("edges_created") or 0)
    except Exception:
        reuse_synced = 0

    return {
        "status": "ok",
        "file": req.filename,
        "cleared_previous": req.clear_existing,
        "nodes_loaded": len(payload["nodes"]),
        "edges_loaded": len(payload["edges"]) + reuse_synced,
        "reuse_edges_synced": reuse_synced,
    }


@router.get("/paths")
def get_attack_paths(max_hops: int = 6, limit: int = 25, include_tier_zero_sources: bool = False) -> dict:
    from graph.risk_engine import compute_paths_from_topology, score_attack_path

    topo = get_graph_topology(limit_nodes=500)
    nodes = topo.get("nodes", [])
    edges = topo.get("edges", [])

    if include_tier_zero_sources:
        # Включаем Tier Zero как потенциальные источники при явном запросе
        raw_nodes = [{**n, "high_value": n.get("high_value", False)} for n in nodes]
        paths = compute_paths_from_topology(raw_nodes, edges, max_hops=max_hops)
    else:
        paths = compute_paths_from_topology(nodes, edges, max_hops=max_hops)

    # Исключаем служебные ADCS-шаблоны как источники путей (согласовано с Optimal Remediation Plan)
    filtered = [
        p for p in paths
        if not str((p.get("nodes") or [""])[0]).startswith("ADCS:")
    ]

    enriched = []
    for p in filtered:
        edge_list = p.get("edges", [])
        mitre_tags = []
        for edge_type in edge_list:
            info = MITRE_REMEDIATION.get(edge_type)
            if info and info["mitre_id"] not in mitre_tags:
                mitre_tags.append(info["mitre_id"])
        scored = score_attack_path(edge_list, source_name=p.get("source", ""), hops=p.get("hops"))
        enriched.append(
            {
                **p,
                "risk_score": scored["weighted_risk"],
                "mitre_techniques": mitre_tags,
                "weighted_risk": scored["weighted_risk"],
                "severity": scored["severity"],
                "risk_formula": scored.get("risk_formula", ""),
                "cvss_score": scored.get("cvss_score"),
                "cvss_vector": scored.get("cvss_vector", ""),
                "cvss_severity": scored.get("cvss_severity", ""),
            }
        )

    enriched.sort(key=lambda x: (-x.get("weighted_risk", 0), x.get("hops", 99), x.get("source", "")))
    return {"count": len(enriched), "paths": enriched[:limit]}


@router.get("/chokepoints")
def get_chokepoints(max_hops: int = 6, limit: int = 10) -> dict:
    """
    Находит узкие горлышки (рёбра и промежуточные узлы), через которые проходит
    наибольшее количество путей эскалации к Tier Zero (с учётом параллельных рёбер).
    """
    from graph.risk_engine import compute_paths_from_topology

    topo = get_graph_topology(limit_nodes=500)
    nodes = topo.get("nodes", [])
    edges = topo.get("edges", [])
    paths = [
        p for p in compute_paths_from_topology(nodes, edges, max_hops=max_hops)
        if not str((p.get("nodes") or [""])[0]).startswith("ADCS:")
    ]

    node_label = {n["id"]: n.get("label", n["id"]) for n in nodes}
    edge_weights: Dict[tuple[str, str, str], float] = {}
    for e in edges:
        key = (node_label.get(e["from_id"], e["from_id"]), str(e.get("relation", "")), node_label.get(e["to_id"], e["to_id"]))
        edge_weights[key] = max(edge_weights.get(key, 0.0), float(e.get("weight", 1.0) or 1.0))

    counts: Dict[tuple[str, str, str], int] = {}
    for pt in paths:
        p_nodes = pt.get("nodes") or []
        p_edges = pt.get("edges") or []
        for u, rel, v in zip(p_nodes, p_edges, p_nodes[1:]):
            key = (str(u), str(rel), str(v))
            counts[key] = counts.get(key, 0) + 1

    rows = [
        {
            "from_node": k[0],
            "relation": k[1],
            "to_node": k[2],
            "paths_through": cnt,
            "weight": edge_weights.get(k, 1.0),
        }
        for k, cnt in counts.items()
    ]
    rows.sort(key=lambda r: (-r["paths_through"], -r["weight"], r["from_node"], r["relation"]))

    enriched = []
    for row in rows[:limit]:
        meta = MITRE_REMEDIATION.get(row["relation"], {})
        enriched.append(
            {
                **row,
                "mitre_id": meta.get("mitre_id", "N/A"),
                "mitre_name": meta.get("mitre_name", row["relation"]),
                "remediation": meta.get("remediation", "Ограничить права доступа для данного ребра."),
            }
        )
    return {"count": len(enriched), "chokepoints": enriched}


@router.get("/metrics")
def get_graph_metrics(max_hops: int = 6) -> dict:
    topo = get_graph_topology(limit_nodes=500)
    nodes = topo.get("nodes", [])
    edges = topo.get("edges", [])

    total_nodes = len(nodes)
    tier_zero_nodes = sum(1 for n in nodes if n.get("high_value"))
    edges_by_type: Dict[str, int] = {}
    for e in edges:
        rel = str(e.get("relation", ""))
        edges_by_type[rel] = edges_by_type.get(rel, 0) + 1

    ignored_risk = {"MEMBER_OF", "ADCS_ESCALATES_TO_DOMAIN"}
    risk_edges = sum(cnt for t, cnt in edges_by_type.items() if t not in ignored_risk)
    scored_paths = get_attack_paths(max_hops=max_hops, limit=500)["paths"]
    score = _security_score(scored_paths, risk_edges)

    return {
        "security_score": score,
        "total_nodes": total_nodes,
        "tier_zero_nodes": tier_zero_nodes,
        "total_edges": sum(edges_by_type.values()),
        "edges_by_type": edges_by_type,
        "attack_paths_to_tier_zero": len(scored_paths),
        "max_path_risk_score": max((p.get("weighted_risk", p.get("risk_score", 0.0)) for p in scored_paths), default=0.0),
    }


@router.get("/diff")
def diff_snapshots(before: str, after: str, max_hops: int = 6) -> dict:
    """Сравнение двух снимков 'До / После' устранения уязвимостей."""
    before_payload = load_graph_export(_resolve_data_file(before))
    after_payload = load_graph_export(_resolve_data_file(after))

    before_paths = _compute_snapshot_paths(before_payload, max_hops=max_hops)
    after_paths = _compute_snapshot_paths(after_payload, max_hops=max_hops)

    has_adcs_before = any(str(n.get("id", "")).startswith("adcs_template:") for n in before_payload.get("nodes", []))
    has_adcs_after = any(str(n.get("id", "")).startswith("adcs_template:") for n in after_payload.get("nodes", []))
    normalize_adcs = has_adcs_before != has_adcs_after

    def _sig(p: Dict[str, Any]) -> str:
        nodes = p["nodes"]
        edges = p["edges"]
        if normalize_adcs:
            nodes = [n for n in nodes if not str(n).startswith("ADCS:")]
            edges = [e for e in edges if e != "ADCS_ESCALATES_TO_DOMAIN"]
        return " -> ".join(nodes) + " | " + ",".join(edges)

    before_map = {_sig(p): p for p in before_paths}
    after_map = {_sig(p): p for p in after_paths}

    remediated = [before_map[k] for k in before_map if k not in after_map]
    introduced = [after_map[k] for k in after_map if k not in before_map]

    ignored_edges = {"MEMBER_OF", "ADCS_ESCALATES_TO_DOMAIN"}
    before_risk_edges = sum(1 for e in before_payload["edges"] if e["type"] not in ignored_edges)
    after_risk_edges = sum(1 for e in after_payload["edges"] if e["type"] not in ignored_edges)

    score_before = _security_score(before_paths, before_risk_edges)
    score_after = _security_score(after_paths, after_risk_edges)

    return {
        "before_file": before,
        "after_file": after,
        "security_score_before": score_before,
        "security_score_after": score_after,
        "security_score_delta": score_after - score_before,
        "paths_before": len(before_paths),
        "paths_after": len(after_paths),
        "paths_remediated_count": len(remediated),
        "paths_introduced_count": len(introduced),
        "remediated_paths": remediated[:20],
        "introduced_paths": introduced[:20],
        "edge_type_delta": {
            k: after_cnt - before_cnt
            for k in set(Counter(e["type"] for e in before_payload["edges"]))
            | set(Counter(e["type"] for e in after_payload["edges"]))
            for before_cnt in [sum(1 for e in before_payload["edges"] if e["type"] == k)]
            for after_cnt in [sum(1 for e in after_payload["edges"] if e["type"] == k)]
            if after_cnt != before_cnt
        },
    }


@router.get("/diff-scans")
def diff_scans_by_id(before_id: str, after_id: str, max_hops: int = 6) -> dict:
    """
    Человекочитаемое сравнение двух сканирований по scan_id («До / После»):
    сравнивает и список уязвимых находок, и графовые метрики (если у обоих сканов есть граф).
    """
    import database

    sc_before = database.get_scan_by_id(before_id)
    sc_after = database.get_scan_by_id(after_id)
    if not sc_before:
        raise HTTPException(status_code=404, detail=f"Скан 'До' не найден: {before_id}")
    if not sc_after:
        raise HTTPException(status_code=404, detail=f"Скан 'После' не найден: {after_id}")

    def _vuln_map(scan_doc: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for f in scan_doc.get("findings") or []:
            if f.get("status") != "vulnerable":
                continue
            key = f"{str(f.get('username') or '').strip().lower()}||{str(f.get('vulnerability') or '').strip().lower()}"
            out[key] = {
                "username": f.get("username", ""),
                "vulnerability": f.get("vulnerability", ""),
                "severity": f.get("severity", ""),
                "category": f.get("category", ""),
            }
        return out

    b_vulns = _vuln_map(sc_before)
    a_vulns = _vuln_map(sc_after)
    findings_remediated = [b_vulns[k] for k in b_vulns if k not in a_vulns]
    findings_introduced = [a_vulns[k] for k in a_vulns if k not in b_vulns]

    def _find_graph_file(sc: Dict[str, Any]) -> str:
        gf = str(sc.get("graph_file") or "").strip()
        if gf and (DATA_DIR / gf).is_file():
            return gf
        id8 = str(sc.get("id") or "")[:8]
        if id8 and DATA_DIR.exists():
            matches = list(DATA_DIR.glob(f"scan_*_{id8}.json"))
            if matches:
                return matches[0].name
        return ""

    b_gf = _find_graph_file(sc_before)
    a_gf = _find_graph_file(sc_after)
    graph_diff: Dict[str, Any] = {}
    if b_gf and a_gf:
        graph_diff = diff_snapshots(before=b_gf, after=a_gf, max_hops=max_hops)

    return {
        "before_scan": {
            "id": sc_before["id"],
            "target_scope": sc_before.get("target_scope") or sc_before.get("target_dc") or "",
            "scan_mode": sc_before.get("scan_mode") or "unauthenticated",
            "finished_at": sc_before.get("finished_at") or sc_before.get("started_at") or "",
            "vulnerable": len(b_vulns),
            "graph_file": b_gf,
        },
        "after_scan": {
            "id": sc_after["id"],
            "target_scope": sc_after.get("target_scope") or sc_after.get("target_dc") or "",
            "scan_mode": sc_after.get("scan_mode") or "unauthenticated",
            "finished_at": sc_after.get("finished_at") or sc_after.get("started_at") or "",
            "vulnerable": len(a_vulns),
            "graph_file": a_gf,
        },
        "vulnerable_before": len(b_vulns),
        "vulnerable_after": len(a_vulns),
        "vulnerable_delta": len(a_vulns) - len(b_vulns),
        "findings_remediated_count": len(findings_remediated),
        "findings_introduced_count": len(findings_introduced),
        "findings_remediated": findings_remediated,
        "findings_introduced": findings_introduced,
        "graph_diff_available": bool(graph_diff),
        **graph_diff,
    }


@router.get("/report", response_class=HTMLResponse)
def export_html_report(max_hops: int = 6, scan_id: str | None = None) -> str:
    """Генерирует оформленный HTML-отчёт (готов к печати в PDF) по выбранному (или последнему) скану и графу."""
    import database

    metrics = get_graph_metrics(max_hops=max_hops)
    paths_data = get_attack_paths(max_hops=max_hops, limit=25)
    choke_data = get_chokepoints(max_hops=max_hops, limit=10)
    latest = (database.get_scan_by_id(scan_id) if scan_id else None) or database.get_latest_scan() or {}
    scan_mode = str(latest.get("scan_mode") or "unauthenticated")
    is_blackbox = scan_mode == "unauthenticated"
    findings = [f for f in latest.get("findings", []) if f.get("status") == "vulnerable"]

    reuse_clusters = []
    try:
        import proof_routes
        proof_items = proof_routes._parse_artifacts()
        reuse_clusters, _ = proof_routes._analyze_password_reuse(proof_items, reveal=False)
    except Exception:
        reuse_clusters = []

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    domain = html.escape(str(latest.get("target_domain") or "diplom.local"))
    dc = html.escape(str(latest.get("target_dc") or "N/A"))
    score = metrics["security_score"]
    score_color = "#16a34a" if score >= 80 else ("#d97706" if score >= 50 else "#dc2626")

    def _row_findings():
        if not findings:
            return "<tr><td colspan='4'>Критических уязвимостей не обнаружено.</td></tr>"
        rows = []
        for f in findings:
            sev = html.escape(str(f.get("severity", "")).upper())
            rows.append(
                f"<tr>"
                f"<td><b>{sev}</b></td>"
                f"<td>{html.escape(str(f.get('username', '')))}</td>"
                f"<td><b>{html.escape(str(f.get('vulnerability', '')))}</b><br><small>{html.escape(str(f.get('description', '')))}</small></td>"
                f"<td><code>{html.escape(str(f.get('remediation', '')))}</code></td>"
                f"</tr>"
            )
        return "".join(rows)

    def _row_paths():
        if not paths_data["paths"]:
            return "<tr><td colspan='5'>Путей эскалации от непривилегированных объектов к Tier Zero не найдено.</td></tr>"
        rows = []
        for pt in paths_data["paths"]:
            chain = html.escape(" -> ".join(pt.get("nodes", [])))
            edges = html.escape(", ".join(pt.get("edges", [])))
            mitre = html.escape(", ".join(pt.get("mitre_techniques", [])) or "-")
            w_risk = pt.get("weighted_risk", pt.get("risk_score", 0))
            sev = str(pt.get("severity") or "").upper()
            sev_col = "#dc2626" if sev == "CRITICAL" else ("#d97706" if sev == "HIGH" else "#475569")
            cvss_vec = html.escape(str(pt.get("cvss_vector") or ""))
            cvss_sc = pt.get("cvss_score")
            formula = html.escape(str(pt.get("risk_formula") or ""))
            cvss_html = (
                f"<div style='margin-top:3px;font-size:11px;'><b>CVSS v3.1: {cvss_sc}</b><br><code>{cvss_vec}</code></div>"
                if cvss_vec else ""
            )
            formula_html = (
                f"<div style='margin-top:2px;font-size:10px;color:#64748b;'><code>{formula}</code></div>"
                if formula else ""
            )
            rows.append(
                f"<tr>"
                f"<td>{chain}</td>"
                f"<td>{edges}</td>"
                f"<td>{mitre}</td>"
                f"<td>{pt.get('hops', 0)}</td>"
                f"<td><b style='color:{sev_col};'>{w_risk} / 10 ({html.escape(sev)})</b>{cvss_html}{formula_html}</td>"
                f"</tr>"
            )
        return "".join(rows)

    def _section_password_reuse():
        if is_blackbox:
            return ""
        if not reuse_clusters:
            return (
                "<h2>2. Анализ парольной гигиены (Password Reuse)</h2>"
                "<p style='color:#16a34a;font-size:13px;'>Совпадений NTLM-хэшей между учётными записями в артефактах верификации не выявлено.</p>"
            )
        rows = []
        for cl in reuse_clusters:
            crit = bool(cl.get("has_tier_zero"))
            sev = "CRITICAL (Tier Zero)" if crit else "HIGH"
            sev_col = "#dc2626" if crit else "#d97706"
            accs = html.escape(", ".join(cl.get("accounts", [])))
            nt_m = html.escape(str(cl.get("nt_hash") or ""))
            remed = (
                "Немедленно сбросить пароли всех затронутых учёток (включая Administrator/Tier Zero), "
                "внедрить модель разделения привилегий (AD Tiering Model) и запрет переиспользования паролей."
                if crit else
                "Сбросить пароли затронутых учётных записей и внедрить политику уникальных паролей (Fine-Grained Password Policy)."
            )
            rows.append(
                f"<tr>"
                f"<td><b style='color:{sev_col};'>{sev}</b></td>"
                f"<td><code>{nt_m}</code></td>"
                f"<td><b>{cl.get('count', 0)}</b>: {accs}</td>"
                f"<td>{html.escape(remed)}</td>"
                f"</tr>"
            )
        return (
            "<h2>2. Анализ парольной гигиены (NTLM Password Reuse)</h2>"
            "<table><thead><tr>"
            "<th>Критичность</th><th>Маскированный NT-хэш</th><th>Совпадающие учётные записи</th><th>Рекомендация</th>"
            "</tr></thead><tbody>"
            + "".join(rows)
            + "</tbody></table>"
        )

    def _section_adcs():
        if is_blackbox:
            return ""
        import json as _json

        adcs_path = Path(__file__).resolve().parents[2] / "artifacts" / "lab_proof" / "adcs_assessment.json"
        assessment = None
        if adcs_path.exists():
            try:
                raw_adcs = _json.loads(adcs_path.read_text(encoding="utf-8"))
                if isinstance(raw_adcs, dict):
                    assessment = raw_adcs
            except Exception:
                assessment = None

        if not assessment or not isinstance(assessment.get("templates"), list):
            return (
                "<h2>5. Аудит шаблонов сертификатов AD CS (Read-Only · ESC1/2/3/4/9/15)</h2>"
                "<p style='color:#64748b;font-size:13px;'>Данные read-only аудита AD CS пока не собраны. "
                "Выполните сканирование домена для генерации отчёта по шаблонам сертификатов.</p>"
            )

        s = assessment.get("summary") or {}
        cas_names = ", ".join(c.get("name", "") for c in (assessment.get("cas") or []) if c.get("name")) or "—"
        summary_html = (
            f"<p style='font-size:13px;color:#334155;'>"
            f"Центры сертификации (CA): <b>{html.escape(cas_names)}</b> | "
            f"Всего шаблонов: <b>{s.get('total_templates', 0)}</b> | "
            f"Опубликовано: <b>{s.get('published_templates', 0)}</b> | "
            f"Уязвимых: <b style='color:{'#dc2626' if s.get('vulnerable_templates', 0) else '#16a34a'};'>{s.get('vulnerable_templates', 0)}</b> | "
            f"Безопасных опубликованных: <b style='color:#16a34a;'>{s.get('safe_published_templates', 0)}</b> "
            f"<span style='color:#64748b;'>(Read-Only оценка конфигураций без эксплуатации)</span>"
            f"</p>"
        )

        findings_adcs = assessment.get("findings") or []
        if findings_adcs:
            vuln_rows = []
            for f in findings_adcs:
                sev = str(f.get("severity") or "HIGH").upper()
                sev_col = "#dc2626" if sev == "CRITICAL" else "#d97706"
                ev = f.get("evidence") or {}
                cas_str = ", ".join(ev.get("published_cas") or []) or "Не опубликован"
                enrollees = ", ".join(ev.get("low_priv_enrollees") or []) or "—"
                ekus = ", ".join(ev.get("eku_names") or []) or "Any / Empty"
                reasons = "<br>".join(f"• {html.escape(str(r))}" for r in (f.get("findings") or []))
                recs = "<br>".join(f"• {html.escape(str(r))}" for r in (f.get("recommendations") or []))
                ev_brief = (
                    f"<div style='margin-top:5px;font-size:11px;color:#475569;'>"
                    f"<b>Evidence:</b> SAN={ev.get('enrollee_supplies_subject')}, "
                    f"ManagerApproval={ev.get('manager_approval_required')}, "
                    f"RA={ev.get('msPKI-RA-Signature', 0)}, "
                    f"EKU=<code>{html.escape(ekus)}</code>, "
                    f"Enroll=<code>{html.escape(enrollees)}</code>"
                    f"</div>"
                )
                vuln_rows.append(
                    f"<tr>"
                    f"<td><b>{html.escape(str(f.get('template_name', '')))}</b><br>"
                    f"<span style='font-size:11px;color:#64748b;'>CA: {html.escape(cas_str)}</span></td>"
                    f"<td><b style='color:{sev_col};'>{html.escape(str(f.get('check_id', '')))} ({html.escape(sev)})</b><br>"
                    f"<span style='font-size:11px;color:#64748b;'>Потенциальная мисконфигурация</span></td>"
                    f"<td>{reasons}{ev_brief}</td>"
                    f"<td>{recs}</td>"
                    f"</tr>"
                )
            vuln_html = (
                "<h3 style='margin:12px 0 6px;font-size:15px;color:#991b1b;'>5.1. Выявленные уязвимые шаблоны AD CS</h3>"
                "<table><thead><tr>"
                "<th>Шаблон / CA</th><th>Проверка / Критичность</th><th>Причины и Evidence</th><th>Рекомендация</th>"
                "</tr></thead><tbody>" + "".join(vuln_rows) + "</tbody></table>"
            )
        else:
            vuln_html = (
                "<p style='color:#16a34a;font-size:13px;'>Уязвимых конфигураций шаблонов AD CS "
                "(ESC1, ESC2, ESC3, ESC4, ESC9, ESC15) не выявлено.</p>"
            )

        safe_tpls = [t for t in assessment["templates"] if t.get("published") and not t.get("vulnerable")]
        if safe_tpls:
            safe_rows = []
            for t in safe_tpls:
                a = t.get("attributes") or {}
                san_txt = "Enrollee supplies" if a.get("enrollee_supplies_subject") else "AD-controlled"
                eku_txt = ", ".join((a.get("eku_names") or [])[:3]) or "None"
                cas_txt = ", ".join(t.get("published_cas") or []) or "—"
                safe_rows.append(
                    f"<tr>"
                    f"<td><b>{html.escape(str(t.get('template_name', '')))}</b></td>"
                    f"<td>{html.escape(cas_txt)}</td>"
                    f"<td>{html.escape(san_txt)}</td>"
                    f"<td>{html.escape(eku_txt)}</td>"
                    f"<td><b style='color:#16a34a;'>SAFE</b></td>"
                    f"</tr>"
                )
            safe_html = (
                f"<h3 style='margin:12px 0 6px;font-size:15px;color:#166534;'>5.2. Безопасные опубликованные шаблоны ({len(safe_tpls)})</h3>"
                "<table><thead><tr>"
                "<th>Шаблон</th><th>CA</th><th>Subject Name (SAN)</th><th>EKU</th><th>Статус</th>"
                "</tr></thead><tbody>" + "".join(safe_rows) + "</tbody></table>"
            )
        else:
            safe_html = ""

        return (
            "<h2>5. Аудит шаблонов сертификатов AD CS (Read-Only · ESC1/2/3/4/9/15)</h2>"
            + summary_html
            + vuln_html
            + safe_html
        )

    def _row_choke():
        if not choke_data["chokepoints"]:
            return "<tr><td colspan='5'>Узких горлышек (Choke Points) к Tier Zero не обнаружено.</td></tr>"
        rows = []
        for c in choke_data["chokepoints"]:
            rows.append(
                f"<tr>"
                f"<td>{html.escape(str(c['from_node']))} &rarr; {html.escape(str(c['to_node']))}</td>"
                f"<td><b>{html.escape(str(c['relation']))}</b></td>"
                f"<td>{html.escape(str(c['mitre_id']))}</td>"
                f"<td>{c['paths_through']}</td>"
                f"<td><code>{html.escape(str(c['remediation']))}</code></td>"
                f"</tr>"
            )
        return "".join(rows)

    def _section_remediation_plan() -> str:
        plan = get_optimal_remediation_plan(max_hops=max_hops, max_steps=10)
        steps = plan.get("steps") or []
        if not steps:
            return (
                "<h2>6. Оптимальный план устранения путей атак (Weighted Min-Cut &amp; Noisy-OR)</h2>"
                "<div class='meta'>Активных путей эскалации к Tier Zero не обнаружено — дополнительный разрез графа не требуется.</div>"
            )

        rows = []
        for s in steps:
            edge_str = f"{html.escape(str(s['from_node']))} &rarr; {html.escape(str(s['to_node']))}"
            rows.append(
                "<tr>"
                f"<td><b>{s['step']}</b></td>"
                f"<td>{edge_str}<br><code>{html.escape(str(s['relation']))}</code></td>"
                f"<td>{html.escape(str(s.get('mitre_id', 'N/A')))}</td>"
                f"<td>{s['operational_cost']}</td>"
                f"<td><b>{s['efficiency_ratio']}</b></td>"
                f"<td>-{s['paths_eliminated']} / ост. {s['paths_remaining']} ({s['cumulative_reduction_pct']}%)</td>"
                f"<td><b>{s['projected_security_score']} / 100</b></td>"
                f"<td><code>{html.escape(str(s.get('remediation', '')).replace('<user>', str(s['to_node']) if s['relation'] == 'CAN_ASREP_ROAST' else str(s['from_node'])).replace('<group>', str(s['to_node'])))}</code></td>"
                "</tr>"
            )

        cut_items = []
        for ce in plan.get("exact_min_cut_edges") or []:
            cut_items.append(
                f"<li><code>{html.escape(str(ce['from_node']))} -[{html.escape(str(ce['relation']))}]-&gt; "
                f"{html.escape(str(ce['to_node']))}</code> (c={ce['operational_cost']})</li>"
            )
        cut_html = (
            "<div style='margin:-12px 0 24px;padding:10px 12px;border:1px solid #cbd5e1;border-radius:6px;background:#f8fafc;font-size:12px;color:#334155;'>"
            f"<b>Точный минимальный S&ndash;T разрез (алгоритм Эдмондса&ndash;Карпа, C* = {plan.get('exact_min_cut_cost')}):</b>"
            f"<ul style='margin:6px 0 0 18px;padding:0;'>{''.join(cut_items)}</ul>"
            "</div>"
            if cut_items
            else ""
        )

        rho = plan.get("approximation_ratio")
        rho_txt = f"{rho}" if rho is not None else "N/A"
        p_init = plan.get("initial_compromise_prob", 0.0)
        p_proj = plan.get("projected_compromise_prob", 0.0)

        return (
            "<h2>6. Оптимальный план устранения путей атак (Weighted Min-Cut &amp; Noisy-OR)</h2>"
            "<div class='kpi-grid'>"
            f"<div class='kpi'><div>Путей к Tier Zero</div><div class='val'>{plan['initial_paths']} &rarr; {plan['remaining_paths']}</div></div>"
            f"<div class='kpi'><div>Прогноз Score</div><div class='val' style='color:#16a34a;'>{plan['initial_security_score']} &rarr; {plan['projected_security_score']}</div></div>"
            f"<div class='kpi'><div>P<sub>T0</sub> (Noisy-OR)</div><div class='val'>{p_init} &rarr; {p_proj}</div></div>"
            f"<div class='kpi'><div>Greedy / Min-Cut</div><div class='val'>{plan['total_operational_cost']} / {plan.get('exact_min_cut_cost')}</div><div style='font-size:12px;color:#475569;margin-top:2px;'>&rho; = {rho_txt}</div></div>"
            "</div>"
            "<div style='margin:0 0 14px;padding:10px 12px;border:1px solid #cbd5e1;border-radius:6px;background:#f8fafc;font-size:12px;color:#334155;'>"
            "<b>Математическая модель оптимизации:</b> "
            "жадный критерий выбора ребра <code>e* = argmax_e ( &sum;<sub>p&isin;P(e)</sub> R(p) / c(e) )</code> "
            "с итеративным пересчётом обходных путей; "
            "вероятностная оценка компрометации <b>Noisy-OR</b> <code>P<sub>T0</sub>(G) = 1 &minus; &prod;<sub>&pi;&isin;P</sub>(1 &minus; &prod;<sub>e&isin;&pi;</sub> p(e))</code>; "
            "нижняя граница стоимости полного отсечения <code>C*<sub>min</sub></code> вычислена по теореме Форда&ndash;Фалкерсона (Эдмондс&ndash;Карп), "
            f"коэффициент аппроксимации <code>&rho; = C<sub>greedy</sub> / C*<sub>min</sub> = {rho_txt}</code>."
            "</div>"
            "<table>"
            "<thead><tr><th>Шаг</th><th>Связь / Вектор</th><th>MITRE</th><th>c(e)</th><th>Eff</th><th>Эффект</th><th>Score</th><th>Рекомендация</th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody>"
            "</table>"
            + cut_html
        )

    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8" />
<title>adScan Security Audit Report — {domain}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 32px auto; max-width: 1040px; line-height: 1.45; }}
  h1, h2 {{ color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; }}
  .meta {{ color: #475569; font-size: 14px; margin-bottom: 20px; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 20px 0; }}
  .kpi {{ border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px; background: #f8fafc; }}
  .kpi .val {{ font-size: 26px; font-weight: 700; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 14px 0 28px; font-size: 13px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  code {{ background: #f1f5f9; padding: 2px 4px; border-radius: 4px; font-size: 12px; word-break: break-word; }}
  .print-btn {{ float: right; padding: 8px 14px; background: #2563eb; color: #fff; border: none; border-radius: 6px; cursor: pointer; }}
  @media print {{ .print-btn {{ display: none; }} body {{ margin: 12px; }} tr, .kpi-grid {{ break-inside: avoid; page-break-inside: avoid; }} h2 {{ break-after: avoid; page-break-after: avoid; }} thead {{ display: table-header-group; }} }}
</style>
</head>
<body>
  <button class="print-btn" onclick="window.print()">Печать / Сохранить PDF</button>
  <h1>Отчёт аудита безопасности Active Directory (adScan)</h1>
  <div class="meta">Домен: <b>{domain}</b> | Контроллер домена: <b>{dc}</b> | Режим: <b>{'Blackbox (без учётных данных)' if is_blackbox else 'Authenticated'}</b>{f' | Скан: <code>{html.escape(str(latest.get("id", ""))[:8])}</code>' if latest.get('id') else ''} | Сформировано: {now_str}</div>

  <div class="kpi-grid">
    <div class="kpi"><div>Индекс защищённости</div><div class="val" style="color:{score_color}">{score} / 100</div></div>
    <div class="kpi"><div>Объекты AD / Tier Zero</div><div class="val">{metrics['total_nodes']} / {metrics['tier_zero_nodes']}</div></div>
    <div class="kpi"><div>Путей к Tier Zero</div><div class="val">{metrics['attack_paths_to_tier_zero']}</div></div>
    <div class="kpi"><div>Уязвимостей в аудите</div><div class="val">{len(findings)}</div></div>
  </div>

  <h2>1. Графовые пути эскалации к Tier Zero (Neo4j)</h2>
  <table>
    <thead><tr><th>Цепочка узлов</th><th>Векторы (Рёбра)</th><th>MITRE ATT&amp;CK</th><th>Хопы</th><th>Risk Score</th></tr></thead>
    <tbody>{_row_paths()}</tbody>
  </table>
  <div style="margin:-14px 0 24px;padding:10px 12px;border:1px solid #cbd5e1;border-radius:6px;background:#f8fafc;font-size:12px;color:#334155;">
    <b>Методика оценки риска:</b> графовый индекс рассчитывается по формуле
    <code>min(10, (5.5(Tier Zero) + max(w·e) + multi + unauth) × 0.93^(hops-1))</code> (для чистого <code>MEMBER_OF</code>: <code>4.8 × 0.93^(hops-1)</code>).
    Векторы <b>CVSS v3.1</b> рассчитаны по спецификации FIRST.org (<code>AV:N</code>, <code>AC:L/H</code> по числу хопов, <code>PR:N/L/H</code> по уровню входа, <code>S:C/U</code> при пробое границы Tier Zero, <code>C:H/I:H/A:H</code>).
  </div>

  {_section_password_reuse()}

  <h2>3. Приоритетные узкие горлышки (Choke Points)</h2>
  <table>
    <thead><tr><th>Связь</th><th>Право / Вектор</th><th>MITRE</th><th>Путей через узел</th><th>Рекомендация (Remediation)</th></tr></thead>
    <tbody>{_row_choke()}</tbody>
  </table>

  <h2>4. Выявленные уязвимости и мисконфигурации</h2>
  <table>
    <thead><tr><th>Уровень</th><th>Объект</th><th>Уязвимость и описание</th><th>Рекомендация по устранению</th></tr></thead>
    <tbody>{_row_findings()}</tbody>
  </table>

  {_section_adcs()}

  {_section_remediation_plan()}
</body>
</html>"""


@router.get("/topology")
def get_graph_topology(limit_nodes: int = 300) -> dict:
    """Возвращает узлы и рёбра из Neo4j для интерактивной визуализации графа."""
    client = _client()
    try:
        with client.driver.session() as session:
            nodes = session.run(
                """
                MATCH (n:ADObject)
                RETURN n.id AS id,
                       coalesce(n.name, n.id) AS label,
                       coalesce(n.high_value, false) AS high_value,
                       coalesce(n.enabled, true) AS enabled,
                       coalesce(n.has_spn, false) AS has_spn,
                       labels(n) AS labels
                LIMIT $limit_nodes
                """,
                limit_nodes=limit_nodes,
            ).data()
            edges = session.run(
                """
                MATCH (a:ADObject)-[r:ATTACK_EDGE]->(b:ADObject)
                RETURN a.id AS from_id,
                       b.id AS to_id,
                       r.type AS relation,
                       coalesce(r.weight, 1.0) AS weight
                """
            ).data()
    finally:
        client.close()

    return {
        "nodes_count": len(nodes),
        "edges_count": len(edges),
        "nodes": nodes,
        "edges": edges,
    }


@router.get("/diagram.svg")
def export_goad_svg(include_all: bool = False):
    """Генерирует архитектурную схему AD в стиле GOAD (векторный SVG)."""
    from graph.diagram_generator import generate_goad_svg

    topo = get_graph_topology(limit_nodes=300)
    svg = generate_goad_svg(topo["nodes"], topo["edges"], include_all=include_all)
    return Response(content=svg, media_type="image/svg+xml")


@router.get("/diagram.drawio")
def export_drawio_diagram(include_all: bool = False):
    """Генерирует редактируемую схему AD в формате draw.io (.drawio XML)."""
    from graph.diagram_generator import generate_drawio_xml

    topo = get_graph_topology(limit_nodes=300)
    xml = generate_drawio_xml(topo["nodes"], topo["edges"], include_all=include_all)
    return Response(
        content=xml,
        media_type="application/xml",
        headers={"Content-Disposition": 'attachment; filename="adscan_topology.drawio"'},
    )


class WhatIfRequest(BaseModel):
    from_node: str | None = None
    relation: str | None = None
    to_node: str | None = None
    remove_node: str | None = None
    max_hops: int = 6


@router.get("/blast-radius")
def get_blast_radius(max_hops: int = 6, limit: int = 12) -> dict:
    """Рассчитывает радиус поражения (Blast Radius) для непривилегированных узлов AD."""
    from graph.risk_engine import compute_blast_radius

    topo = get_graph_topology(limit_nodes=300)
    rows = compute_blast_radius(topo["nodes"], topo["edges"], max_hops=max_hops, limit=limit)
    return {"count": len(rows), "blast_radius": rows}


@router.post("/simulate")
def simulate_remediation(req: WhatIfRequest) -> dict:
    """Интерактивный симулятор 'What-If': оценивает эффект закрытия выбранной связи или узла."""
    from graph.risk_engine import simulate_what_if

    topo = get_graph_topology(limit_nodes=300)
    return simulate_what_if(
        topo["nodes"],
        topo["edges"],
        remove_from=req.from_node,
        remove_relation=req.relation,
        remove_to=req.to_node,
        remove_node=req.remove_node,
        max_hops=req.max_hops,
    )




@router.get("/remediation-plan")
def get_optimal_remediation_plan(max_hops: int = 6, max_steps: int = 10) -> dict:
    """
    Рассчитывает оптимальную последовательность устранения рёбер (Weighted Minimum Cut / Hitting Set),
    разрывающую все пути эскалации к Tier Zero с минимальной операционной стоимостью.
    """
    topo = get_graph_topology(limit_nodes=500)
    plan = compute_optimal_remediation_plan(
        topo.get("nodes", []),
        topo.get("edges", []),
        max_hops=max_hops,
        max_steps=max_steps,
    )
    for st in plan.get("steps", []):
        meta = MITRE_REMEDIATION.get(st["relation"], {})
        st["mitre_id"] = meta.get("mitre_id", "N/A")
        st["mitre_name"] = meta.get("mitre_name", st["relation"])
        st["remediation"] = meta.get("remediation", "Ограничить права доступа для данной связи.")
    return plan


def _resolve_a_record_via_dns(fqdn: str, dns_ip: str, timeout: float = 1.5) -> str:
    """Прямой UDP DNS A-запрос (RFC 1035) к контроллеру домена (порт 53) без зависимости от /etc/resolv.conf."""
    import socket
    import struct

    if not fqdn or not dns_ip:
        return ""
    labels = [part for part in fqdn.strip(".").split(".") if part]
    if not labels:
        return ""
    header = struct.pack("!HHHHHH", 0x4144, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii", errors="ignore") for lbl in labels) + b"\x00"
    query = header + qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (dns_ip, 53))
            resp, _ = sock.recvfrom(512)
    except Exception:
        return ""

    if len(resp) < 12:
        return ""
    ancount = struct.unpack("!H", resp[6:8])[0]
    if ancount == 0:
        return ""

    # Пропускаем секцию вопроса
    pos = 12
    while pos < len(resp) and resp[pos] != 0:
        if (resp[pos] & 0xC0) == 0xC0:
            pos += 2
            break
        pos += resp[pos] + 1
    else:
        pos += 1
    pos += 4  # QTYPE + QCLASS

    for _ in range(ancount):
        if pos >= len(resp):
            break
        if (resp[pos] & 0xC0) == 0xC0:
            pos += 2
        else:
            while pos < len(resp) and resp[pos] != 0:
                pos += resp[pos] + 1
            pos += 1
        if pos + 10 > len(resp):
            break
        rtype, _, _, rdlen = struct.unpack("!HHIH", resp[pos:pos + 10])
        pos += 10
        if pos + rdlen > len(resp):
            break
        if rtype == 1 and rdlen == 4:
            return socket.inet_ntoa(resp[pos:pos + 4])
        pos += rdlen
    return ""


def _enrich_inventory_hosts_with_ip(hosts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Добавляет IPv4-адрес к хостам инвентаря из discovered_hosts последнего скана или DNS."""
    import socket
    import database

    latest = database.get_latest_scan() or {}
    dc_ip = str(latest.get("target_dc") or "")
    ip_by_name: Dict[str, str] = {}
    for dh in latest.get("discovered_hosts") or []:
        ip = str(dh.get("ip") or "").strip()
        if not ip:
            continue
        for key in (dh.get("hostname"), dh.get("dns_hostname"), dh.get("name")):
            if key:
                ip_by_name[str(key).strip().lower()] = ip
                ip_by_name[str(key).strip().lower().split(".")[0]] = ip

    enriched: List[Dict[str, Any]] = []
    for h in hosts:
        item = dict(h)
        if not item.get("ip"):
            fqdn = str(item.get("dns_hostname") or item.get("hostname") or item.get("name") or "").strip()
            low = fqdn.lower()
            short = low.split(".")[0] if low else ""
            resolved = ip_by_name.get(low) or ip_by_name.get(short) or ""
            if not resolved and dc_ip and "controller" in str(item.get("role", "")).lower():
                resolved = dc_ip
            if not resolved and fqdn and dc_ip:
                resolved = _resolve_a_record_via_dns(fqdn, dc_ip)
            if not resolved and fqdn:
                try:
                    resolved = socket.gethostbyname(fqdn)
                except Exception:
                    resolved = ""
            item["ip"] = resolved or "—"
        enriched.append(item)
    return enriched


@router.get("/inventory")
def api_get_inventory(scan_id: str | None = None) -> dict:
    """Возвращает инвентарь компьютеров AD (в Auth) или обнаруженные сетевые узлы (в Blackbox) и метаданные узла сканирования."""
    import database

    latest = (database.get_scan_by_id(scan_id) if scan_id else None) or database.get_latest_scan() or {}
    scan_mode = "unauthenticated" if str(latest.get("scan_mode") or "").lower() == "unauthenticated" else "authenticated"

    data = get_asset_inventory()
    if not isinstance(data, dict):
        data = {}
    auth_hosts = data.get("hosts") if isinstance(data.get("hosts"), list) else []
    auth_hosts = _enrich_inventory_hosts_with_ip(auth_hosts)

    if scan_mode == "unauthenticated":
        bb_hosts: List[Dict[str, Any]] = []
        for dh in latest.get("discovered_hosts") or []:
            ip = str(dh.get("ip") or "").strip()
            if not ip:
                continue
            hostname = str(dh.get("hostname") or ip).strip()
            is_dc = bool(dh.get("is_dc"))
            services = [str(s) for s in (dh.get("services") or []) if s]
            open_ports = [int(p) for p in (dh.get("open_ports") or [])]
            os_label = f"Службы: {', '.join(services)}" if services else "Недоступно без Auth (LDAP)"
            bb_hosts.append(
                {
                    "hostname": hostname,
                    "ip": ip,
                    "role": "Domain Controller" if is_dc else "Discovered Host",
                    "os": os_label,
                    "os_version": f"порты: {', '.join(str(p) for p in open_ports)}" if open_ports else "",
                    "laps": None,
                    "is_eol": None,
                    "last_logon": "— (Blackbox)",
                    "open_ports": open_ports,
                    "services": services,
                    "source": "blackbox_discovery",
                }
            )
        return {
            "scan_mode": "unauthenticated",
            "generated_at": str(latest.get("finished_at") or latest.get("started_at") or ""),
            "domain": str(latest.get("target_domain") or data.get("domain") or "diplom.local"),
            "total_hosts": len(bb_hosts),
            "eol_count": 0,
            "hosts": bb_hosts,
            "stale_auth_inventory": {
                "available": bool(auth_hosts),
                "generated_at": data.get("generated_at", ""),
                "total_hosts": len(auth_hosts),
                "hosts": auth_hosts,
            },
            "scanner_host": _build_scanner_host_meta(),
        }

    return {
        "scan_mode": "authenticated",
        "generated_at": data.get("generated_at", ""),
        "domain": data.get("domain", "diplom.local"),
        "total_hosts": len(auth_hosts),
        "eol_count": sum(1 for h in auth_hosts if h.get("is_eol")),
        "hosts": auth_hosts,
        "stale_auth_inventory": {"available": False, "generated_at": "", "total_hosts": 0, "hosts": []},
        "scanner_host": _build_scanner_host_meta(),
    }


def _build_scanner_host_meta() -> dict:
    import os
    import platform
    import socket

    hostname = socket.gethostname()
    ip = "127.0.0.1"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.168.10.10", 445))
            ip = s.getsockname()[0]
    except Exception:
        pass
    return {
        "hostname": hostname,
        "ip": ip,
        "os": f"{platform.system()} {platform.release()}".strip(),
        "role": "Scanner (External)",
        "in_domain": False,
        "user": os.environ.get("USER") or os.environ.get("USERNAME") or "",
    }

def get_asset_inventory() -> dict:
    """Возвращает инвентарь компьютеров и ОС AD из последнего сканирования."""
    inv_path = DATA_DIR / "latest_inventory.json"
    if not inv_path.exists():
        return {"domain": "", "total_hosts": 0, "eol_count": 0, "hosts": []}
    return json.loads(inv_path.read_text(encoding="utf-8"))


@router.get("/mitre-layer.json")
def export_mitre_navigator_layer():
    """Генерирует слой MITRE ATT&CK Navigator v4.5 по найденным техникам из графа и аудита."""
    import re
    import database

    tech_hits: dict[str, dict] = {}
    mitre_re = re.compile(r"T\d{4}(?:\.\d{3})?")

    # 1. Техники из графа Neo4j
    topo = get_graph_topology(limit_nodes=300)
    for e in topo.get("edges", []):
        rel = e.get("relation", "")
        info = MITRE_REMEDIATION.get(rel)
        if not info or rel == "MEMBER_OF":
            continue
        tid = info["mitre_id"]
        entry = tech_hits.setdefault(tid, {"score": 0, "notes": []})
        entry["score"] += 2
        note = f"Graph edge: {rel}"
        if note not in entry["notes"]:
            entry["notes"].append(note)

    # 2. Техники из последнего аудита (SQLite)
    latest = database.get_latest_scan() or {}
    domain = str(latest.get("target_domain") or "diplom.local")
    for f in latest.get("findings", []):
        if f.get("status") != "vulnerable":
            continue
        blob = f"{f.get('vulnerability', '')} {f.get('description', '')}"
        found_ids = set(mitre_re.findall(blob))
        if not found_ids and "AS-REP" in blob:
            found_ids.add("T1558.004")
        elif not found_ids and "Kerberoast" in blob:
            found_ids.add("T1558.003")
        elif not found_ids and "Lockout" in blob:
            found_ids.add("T1110.003")
        elif not found_ids and "Password Length" in blob:
            found_ids.add("T1110")
        elif not found_ids and "Password Never Expires" in blob:
            found_ids.add("T1078.002")

        sev_weight = {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(str(f.get("severity", "")).lower(), 1)
        for tid in found_ids:
            entry = tech_hits.setdefault(tid, {"score": 0, "notes": []})
            entry["score"] += sev_weight
            note = f"{f.get('username')}: {f.get('vulnerability')}"
            if note not in entry["notes"]:
                entry["notes"].append(note)

    techniques = []
    for tid, data in sorted(tech_hits.items()):
        score = data["score"]
        color = "#dc2626" if score >= 4 else ("#f59e0b" if score >= 2 else "#3b82f6")
        techniques.append(
            {
                "techniqueID": tid,
                "score": score,
                "color": color,
                "comment": " | ".join(data["notes"][:5]),
                "enabled": True,
            }
        )

    layer = {
        "name": f"adScan Exposure Layer — {domain}",
        "versions": {"attack": "15", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Автоматически сформированный слой обнаруженных техник AD для домена {domain}",
        "sorting": 3,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#3b82f6", "#f59e0b", "#dc2626"], "minValue": 1, "maxValue": 6},
        "legendItems": [
            {"label": "Critical Exposure", "color": "#dc2626"},
            {"label": "High / Medium Exposure", "color": "#f59e0b"},
            {"label": "Low / Informational", "color": "#3b82f6"},
        ],
        "scanner_host": _build_scanner_host_meta()
    }

    return Response(
        content=json.dumps(layer, ensure_ascii=False, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="adscan_mitre_layer.json"'},
    )


@router.get("/remediation-playbook.ps1")
def export_remediation_playbook():
    """Генерирует готовый PowerShell-скрипт исправлений с безопасным режимом -WhatIf по умолчанию."""
    import database
    from graph.playbook_generator import generate_remediation_playbook

    latest = database.get_latest_scan() or {}
    domain = str(latest.get("target_domain") or "diplom.local")
    findings = latest.get("findings") or []
    topo = get_graph_topology(limit_nodes=300)

    ps1 = generate_remediation_playbook(
        domain=domain,
        findings=findings,
        topo_nodes=topo.get("nodes", []),
        topo_edges=topo.get("edges", []),
    )
    return Response(
        content=ps1,
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="adscan_remediation_playbook.ps1"'},
    )


@router.post("/import-bloodhound")
async def import_bloodhound(request: Request, filename: str = "bloodhound.json", clear_existing: bool = True) -> dict:
    """Импортирует BloodHound / SharpHound JSON или ZIP, сохраняет снимок в data/ и загружает в Neo4j."""
    from datetime import datetime, timezone
    from graph.bloodhound_importer import parse_bloodhound_to_graph

    raw = await request.body()
    if not raw:
        raise HTTPException(status_code=400, detail="Пустой файл")
    try:
        payload = parse_bloodhound_to_graph(raw, filename=filename)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Ошибка разбора BloodHound: {exc}")

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    snap_name = f"bh_import_{ts}.json"
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    snap_path = DATA_DIR / snap_name
    snap_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    ingest_res = ingest_graph_snapshot(IngestRequest(filename=snap_name, clear_existing=clear_existing))
    return {
        "status": "ok",
        "snapshot": snap_name,
        "domain": payload["domain"],
        "nodes_imported": len(payload["nodes"]),
        "edges_imported": len(payload["edges"]),
        "ingest": ingest_res,
    }


@router.get("/compliance")
def get_compliance_and_history(scan_id: str | None = None) -> dict:
    """Возвращает матрицу соответствия CIS/NIST для выбранного (или последнего) скана и динамику индекса защищённости по снимкам."""
    import database
    from graph.compliance_engine import evaluate_compliance

    latest = (database.get_scan_by_id(scan_id) if scan_id else None) or database.get_latest_scan() or {}
    findings = latest.get("findings") or []
    scan_mode = str(latest.get("scan_mode") or "authenticated")
    paths_data = get_attack_paths(max_hops=6, limit=50)
    tz_paths = int(paths_data.get("count") or 0)

    comp = evaluate_compliance(findings=findings, tier_zero_paths=tz_paths, scan_mode=scan_mode)
    history = []
    if DATA_DIR.exists():
        snap_files = sorted(
            (
                f for f in DATA_DIR.glob("*.json")
                if f.name not in NON_SNAPSHOT_JSON_FILES and not f.name.startswith("bh_import_")
            ),
            key=lambda f: f.stat().st_mtime,
        )[-12:]
        for f in snap_files:
            try:
                payload = load_graph_export(f)
                nodes = payload.get("nodes") or []
                edges = payload.get("edges") or []
                if not nodes:
                    continue
                paths = _compute_snapshot_paths(payload, max_hops=6)
                risk_edges = sum(1 for e in edges if e.get("type") != "MEMBER_OF")
                history.append(
                    {
                        "snapshot": f.name,
                        "generated_at": str(payload.get("generated_at") or "")[:16],
                        "security_score": _security_score(paths, risk_edges),
                        "nodes": len(nodes),
                        "risk_edges": risk_edges,
                        "paths": len(paths),
                    }
                )
            except Exception:
                continue
    return {**comp, "history": history}


@router.get("/evidence/{object_name:path}")
def export_evidence_card(object_name: str, format: str = "json"):
    """Экспортирует краткий паспорт находки (Evidence Card) по объекту AD в JSON или Markdown."""
    import database
    from graph.evidence_card import build_evidence_card, render_evidence_card_markdown

    latest = database.get_latest_scan() or {}
    domain = str(latest.get("target_domain") or "diplom.local")
    findings = latest.get("findings") or []
    topo = get_graph_topology(limit_nodes=500)

    card = build_evidence_card(
        object_name=object_name,
        domain=domain,
        findings=findings,
        topo_nodes=topo.get("nodes", []),
        topo_edges=topo.get("edges", []),
    )
    if format.lower() == "md":
        safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in object_name)
        return Response(
            content=render_evidence_card_markdown(card),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="evidence_{safe_name}.md"'},
        )
    return card


@router.post("/sync-password-reuse")
def sync_password_reuse_edges() -> dict:
    """Создаёт в Neo4j рёбра SHARES_PASSWORD_WITH на основе кластеров NTLM Password Reuse из Lab Proof."""
    import proof_routes

    items = proof_routes._parse_artifacts()
    clusters, _ = proof_routes._analyze_password_reuse(items, reveal=False)

    created_edges: List[Dict[str, str]] = []
    client = _client()
    try:
        with client.driver.session() as session:
            session.run("MATCH ()-[r:ATTACK_EDGE {type: 'SHARES_PASSWORD_WITH'}]->() DELETE r")
            for cl in clusters:
                names = [n.lower() for n in cl.get("short_accounts", []) if n]
                if len(names) < 2:
                    continue
                found = session.run(
                    """
                    MATCH (n:ADObject)
                    WHERE toLower(n.name) IN $names
                    RETURN n.name AS name, coalesce(n.high_value, false) AS high_value
                    """,
                    names=names,
                ).data()
                tz_names = [r["name"] for r in found if r["high_value"]]
                reg_names = [r["name"] for r in found if not r["high_value"]]

                pairs: List[tuple[str, str]] = []
                if tz_names and reg_names:
                    for src_n in reg_names:
                        for dst_n in tz_names:
                            pairs.append((src_n, dst_n))
                else:
                    all_names = [r["name"] for r in found]
                    for i, src_n in enumerate(all_names):
                        for dst_n in all_names[i + 1 :]:
                            pairs.append((src_n, dst_n))

                for src_n, dst_n in pairs:
                    session.run(
                        """
                        MATCH (a:ADObject {name: $src}), (b:ADObject {name: $dst})
                        WHERE a <> b
                        MERGE (a)-[r:ATTACK_EDGE {type: 'SHARES_PASSWORD_WITH'}]->(b)
                        SET r.weight = 2.5, r.source = 'lab_proof_ntlm_reuse'
                        """,
                        src=src_n,
                        dst=dst_n,
                    )
                    created_edges.append({"source": src_n, "target": dst_n})
    finally:
        client.close()

    return {
        "status": "ok",
        "clusters": len(clusters),
        "edges_created": len(created_edges),
        "edges": created_edges,
    }


@router.get("/web-findings")
def get_latest_web_findings() -> dict:
    """Возвращает последние импортированные записи из data/latest_web_findings.json."""
    path = DATA_DIR / "latest_web_findings.json"
    if not path.exists():
        return {
            "available": False,
            "source": "",
            "imported_at": "",
            "count": 0,
            "skipped_lines": 0,
            "findings": [],
            "graph_edges": [],
        }
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Invalid JSON object")
        return {"available": True, **data}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Ошибка чтения latest_web_findings.json: {exc}")


@router.delete("/web-findings")
def clear_latest_web_findings() -> dict:
    """Удаляет data/latest_web_findings.json (очистка импортированных веб-находок)."""
    path = DATA_DIR / "latest_web_findings.json"
    removed = False
    if path.exists():
        path.unlink()
        removed = True
    return {"status": "ok", "removed": removed}


@router.post("/import-web-findings")
async def import_web_findings(request: Request, source: str = "external-jsonl") -> dict:
    """
    Импортирует уже сформированный JSONL-отчёт внешнего веб-сканера (например, сохранённый экспорт nuclei)
    без его запуска из приложения.
    """
    from service_fingerprint import parse_external_jsonl_findings

    raw_bytes = await request.body()
    raw_text = raw_bytes.decode("utf-8", errors="ignore")
    parsed = parse_external_jsonl_findings(raw_text, source_name=source)
    parsed["imported_at"] = datetime.now(timezone.utc).isoformat()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    out_path = DATA_DIR / "latest_web_findings.json"
    out_path.write_text(json.dumps(parsed, ensure_ascii=False, indent=2), encoding="utf-8")
    parsed["saved_to"] = str(out_path.name)
    return parsed
