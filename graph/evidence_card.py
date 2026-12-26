from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List

from graph.compliance_engine import CONTROLS

MITRE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _ps_quote(value: str) -> str:
    return "'" + str(value or "").replace("'", "''") + "'"


def _build_verification_command(obj_name: str, obj_type: str) -> str:
    q = _ps_quote(obj_name)
    low_type = (obj_type or "").lower()
    if "computer" in low_type or obj_name.endswith("$") or "." in obj_name:
        return (
            f"$c = Get-ADComputer -Identity {q} -Properties OperatingSystem,IPv4Address,msDS-AllowedToActOnBehalfOfOtherIdentity,TrustedForDelegation; "
            f"$c | Select-Object Name,DNSHostName,OperatingSystem,Enabled,TrustedForDelegation; "
            f"(Get-Acl -Path ('AD:' + $c.DistinguishedName)).Access | Select-Object IdentityReference,ActiveDirectoryRights -First 15"
        )
    return (
        f"$u = Get-ADUser -Identity {q} -Properties DoesNotRequirePreAuth,PasswordNeverExpires,adminCount,msDS-SupportedEncryptionTypes,MemberOf; "
        f"$u | Select-Object SamAccountName,Enabled,DoesNotRequirePreAuth,PasswordNeverExpires,adminCount; "
        f"(Get-Acl -Path ('AD:' + $u.DistinguishedName)).Access | Select-Object IdentityReference,ActiveDirectoryRights -First 15"
    )


def build_evidence_card(
    object_name: str,
    domain: str,
    findings: List[Dict[str, Any]],
    topo_nodes: List[Dict[str, Any]],
    topo_edges: List[Dict[str, Any]],
) -> Dict[str, Any]:
    target_low = object_name.strip().lower()
    nodes_by_id = {n["id"]: n for n in topo_nodes}

    matched_node = None
    for n in topo_nodes:
        lbl = str(n.get("label") or "").lower()
        nid = str(n.get("id") or "").lower()
        if lbl == target_low or nid == target_low or target_low in lbl:
            matched_node = n
            break

    node_id = matched_node["id"] if matched_node else object_name
    node_type = (matched_node or {}).get("type", "ADObject")
    is_tier_zero = bool((matched_node or {}).get("isTierZero", False))

    incoming: List[Dict[str, str]] = []
    outgoing: List[Dict[str, str]] = []
    for e in topo_edges:
        src_id = e.get("from_id") or e.get("from") or ""
        dst_id = e.get("to_id") or e.get("to") or ""
        rel = str(e.get("relation") or "")
        if dst_id == node_id:
            incoming.append({"from": nodes_by_id.get(src_id, {}).get("label", src_id), "relation": rel})
        if src_id == node_id:
            outgoing.append({"to": nodes_by_id.get(dst_id, {}).get("label", dst_id), "relation": rel})

    matched_findings: List[Dict[str, Any]] = []
    for f in findings:
        u = str(f.get("username") or "").lower()
        d = str(f.get("display_name") or "").lower()
        if target_low and (target_low in u or target_low in d):
            matched_findings.append(f)

    corpus = " ".join(
        f"{f.get('vulnerability', '')} {f.get('description', '')} {f.get('remediation', '')}"
        for f in matched_findings
    ).lower()

    mitre_ids = sorted(set(MITRE_RE.findall(corpus.upper())))
    if not mitre_ids and any(x.get("relation") == "CAN_ASREP_ROAST" for x in incoming):
        mitre_ids.append("T1558.004")

    standards: List[Dict[str, str]] = []
    for ctrl in CONTROLS:
        if re.search(ctrl["pattern"], corpus):
            standards.append({"id": ctrl["id"], "control": ctrl["title"], "cis": ctrl["cis"], "nist": ctrl["nist"]})

    remediations = []
    for f in matched_findings:
        rem = (f.get("remediation") or "").strip()
        if rem and rem not in remediations:
            remediations.append(rem)

    return {
        "schema": "adscan.evidence_card.v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "domain": domain or "diplom.local",
        "object": {
            "query": object_name,
            "id": node_id,
            "label": (matched_node or {}).get("label", object_name),
            "type": node_type,
            "tier_zero": is_tier_zero,
            "enabled": (matched_node or {}).get("enabled", True),
            "has_spn": (matched_node or {}).get("has_spn", False),
        },
        "relations": {"incoming": incoming, "outgoing": outgoing},
        "findings_count": len(matched_findings),
        "findings": matched_findings,
        "mitre_attack": mitre_ids,
        "compliance_mapping": standards,
        "remediation": remediations,
        "verification_command_ps": _build_verification_command(
            (matched_node or {}).get("label", object_name), node_type
        ),
    }


def render_evidence_card_markdown(card: Dict[str, Any]) -> str:
    obj = card["object"]
    lines = [
        f"# Evidence Card: `{obj['label']}`",
        "",
        f"- **Домен:** `{card['domain']}`",
        f"- **Тип / ID:** `{obj['type']}` / `{obj['id']}`",
        f"- **Tier Zero:** {'Да' if obj['tier_zero'] else 'Нет'}",
        f"- **MITRE ATT&CK:** {', '.join(card['mitre_attack']) or '—'}",
        f"- Сформировано:",
        "",
        "## Связи в графе",
        f"- **Входящие ({len(card['relations']['incoming'])}):** "
        + (", ".join(f"{x['from']} -[{x['relation']}]->" for x in card["relations"]["incoming"]) or "нет"),
        f"- **Исходящие ({len(card['relations']['outgoing'])}):** "
        + (", ".join(f"-[{x['relation']}]-> {x['to']}" for x in card["relations"]["outgoing"]) or "нет"),
        "",
        "## Соответствие стандартам (CIS / NIST)",
    ]
    if card["compliance_mapping"]:
        for m in card["compliance_mapping"]:
            lines.append(f"- **{m['control']}** — CIS: `{m['cis']}`, NIST: `{m['nist']}`")
    else:
        lines.append("- Прямых совпадений по правилам не зафиксировано.")

    lines += ["", "## Находки аудита"]
    if card["findings"]:
        for f in card["findings"]:
            lines.append(f"- **[{str(f.get('severity', '')).upper()}]** {f.get('vulnerability')} ({f.get('status')})")
    else:
        lines.append("- Записей в последнем аудите не найдено.")

    lines += [
        "",
        "## Команда проверки (PowerShell, read-only)",
        "```powershell",
        card["verification_command_ps"],
        "```",
        "",
        "## Рекомендации по устранению",
    ]
    if card["remediation"]:
        for r in card["remediation"]:
            lines.append(f"- {r}")
    else:
        lines.append("- Проверить ACL и атрибуты объекта в ADUC.")
    return "\n".join(lines) + "\n"
