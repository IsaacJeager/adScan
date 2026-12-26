from __future__ import annotations

import io
import json
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

ACE_RIGHT_MAP: Dict[str, str] = {
    "GenericAll": "GENERIC_ALL",
    "WriteDacl": "WRITEDACL",
    "WriteOwner": "WRITE_OWNER",
    "Owns": "OWNS",
    "ForceChangePassword": "FORCE_CHANGE_PASSWORD",
    "AddMember": "ADD_MEMBER",
    "AddKeyCredentialLink": "ADD_KEY_CREDENTIAL_LINK",
    "GetChangesAll": "DCSYNC",
    "AllExtendedRights": "GENERIC_ALL",
    "AllowedToAct": "ALLOWED_TO_ACT",
    "AllowedToDelegate": "ALLOWED_TO_DELEGATE",
}

TIER_ZERO_RIDS = ("-500", "-502", "-512", "-516", "-518", "-519", "-544")


def _clean_label(name: str, fallback: str) -> str:
    if not name:
        return fallback
    return name.split("@")[0] if "@" in name else name


def _is_tz(obj_id: str, props: Dict[str, Any], obj_type: str) -> bool:
    if obj_type == "Domain" or props.get("highvalue") is True:
        return True
    if any(str(obj_id).endswith(r) for r in TIER_ZERO_RIDS):
        return True
    name_low = _clean_label(str(props.get("name") or ""), "").lower()
    return name_low in {"domain admins", "enterprise admins", "administrators", "krbtgt", "schema admins"}


def _extract_json_docs(raw_bytes: bytes, filename: str) -> List[Dict[str, Any]]:
    docs: List[Dict[str, Any]] = []
    if filename.lower().endswith(".zip") or raw_bytes[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
            for member in zf.namelist():
                if not member.lower().endswith(".json") or member.startswith("__MACOSX"):
                    continue
                try:
                    data = json.loads(zf.read(member).decode("utf-8-sig"))
                    if isinstance(data, dict):
                        docs.append(data)
                except Exception:
                    continue
    else:
        data = json.loads(raw_bytes.decode("utf-8-sig"))
        if isinstance(data, dict):
            docs.append(data)
        elif isinstance(data, list):
            docs.extend(d for d in data if isinstance(d, dict))
    return docs


def parse_bloodhound_to_graph(raw_bytes: bytes, filename: str = "bloodhound.json") -> Dict[str, Any]:
    """
    Конвертирует BloodHound / SharpHound v4+ JSON или ZIP-архив
    в единый формат графа adScan (schema_version 2.0).
    """
    docs = _extract_json_docs(raw_bytes, filename)
    if not docs:
        raise ValueError("Не найдено валидных JSON-файлов BloodHound в загруженном файле.")

    nodes_by_id: Dict[str, Dict[str, Any]] = {}
    edges_seen: Set[Tuple[str, str, str]] = set()
    edges: List[Dict[str, Any]] = []
    pending_edges: List[Tuple[str, str, str]] = []

    domain_name = "IMPORTED.LOCAL"
    domain_users_id: Optional[str] = None
    asrep_targets: List[str] = []
    kerberoast_targets: List[str] = []

    type_map = {
        "users": "User",
        "groups": "Group",
        "computers": "Computer",
        "domains": "Domain",
        "gpos": "Group",
    }

    for doc in docs:
        meta = doc.get("meta") or {}
        bh_type = str(meta.get("type") or "").lower()
        items = doc.get("data")
        if not isinstance(items, list):
            continue

        obj_type = type_map.get(bh_type)
        if not obj_type:
            continue

        for item in items:
            if not isinstance(item, dict):
                continue
            oid = str(item.get("ObjectIdentifier") or "").strip()
            if not oid:
                continue
            props = item.get("Properties") or {}
            raw_name = str(props.get("name") or oid)
            if props.get("domain") and domain_name == "IMPORTED.LOCAL":
                domain_name = str(props["domain"])
            elif "@" in raw_name and domain_name == "IMPORTED.LOCAL":
                domain_name = raw_name.split("@", 1)[1]

            label = _clean_label(raw_name, oid) if obj_type != "Domain" else raw_name
            enabled = bool(props.get("enabled", True))
            has_spn = bool(props.get("hasspn", False)) and obj_type == "User" and label.lower() != "krbtgt"
            is_tz = _is_tz(oid, props, obj_type)

            nodes_by_id[oid] = {
                "id": oid,
                "type": obj_type,
                "label": label,
                "domain": str(props.get("domain") or domain_name),
                "isTierZero": is_tz,
                "enabled": enabled,
                "has_spn": has_spn,
            }

            if obj_type == "Group" and oid.endswith("-513"):
                domain_users_id = oid

            # Первичная группа
            pg_sid = item.get("PrimaryGroupSID")
            if pg_sid:
                pending_edges.append((oid, str(pg_sid), "MEMBER_OF"))

            # Участники группы (SharpHound хранит Members внутри группы)
            if obj_type == "Group":
                for m in item.get("Members") or []:
                    m_id = str(m.get("ObjectIdentifier") or "") if isinstance(m, dict) else ""
                    if m_id:
                        pending_edges.append((m_id, oid, "MEMBER_OF"))

            # Локальные админы и RDP на компьютерах
            if obj_type == "Computer":
                for adm in (item.get("LocalAdmins") or {}).get("Results", []) if isinstance(item.get("LocalAdmins"), dict) else (item.get("LocalAdmins") or []):
                    a_id = str(adm.get("ObjectIdentifier") or "") if isinstance(adm, dict) else ""
                    if a_id:
                        pending_edges.append((a_id, oid, "GENERIC_ALL"))
                for rdp in (item.get("RemoteDesktopUsers") or {}).get("Results", []) if isinstance(item.get("RemoteDesktopUsers"), dict) else (item.get("RemoteDesktopUsers") or []):
                    r_id = str(rdp.get("ObjectIdentifier") or "") if isinstance(rdp, dict) else ""
                    if r_id:
                        pending_edges.append((r_id, oid, "CAN_RDP"))
                for del_tgt in item.get("AllowedToDelegate") or []:
                    t_id = str(del_tgt.get("ObjectIdentifier") or del_tgt) if isinstance(del_tgt, dict) else str(del_tgt)
                    if t_id:
                        pending_edges.append((oid, t_id, "ALLOWED_TO_DELEGATE"))
                for act_src in item.get("AllowedToAct") or []:
                    s_id = str(act_src.get("ObjectIdentifier") or act_src) if isinstance(act_src, dict) else str(act_src)
                    if s_id:
                        pending_edges.append((s_id, oid, "ALLOWED_TO_ACT"))

            # AS-REP / Kerberoasting
            if obj_type == "User" and enabled:
                if props.get("dontreqpreauth"):
                    asrep_targets.append(oid)
                if has_spn:
                    kerberoast_targets.append(oid)

            # ACL (Aces)
            for ace in item.get("Aces") or []:
                if not isinstance(ace, dict):
                    continue
                p_sid = str(ace.get("PrincipalSID") or "")
                right = str(ace.get("RightName") or "")
                mapped = ACE_RIGHT_MAP.get(right)
                if p_sid and mapped and p_sid != oid:
                    pending_edges.append((p_sid, oid, mapped))

    if asrep_targets:
        unauth_id = "entrypoint:unauthenticated"
        nodes_by_id[unauth_id] = {
            "id": unauth_id,
            "type": "User",
            "label": "[Unauthenticated Network]",
            "domain": domain_name,
            "isTierZero": False,
            "enabled": True,
            "has_spn": False,
        }
        for tgt in asrep_targets:
            pending_edges.append((unauth_id, tgt, "CAN_ASREP_ROAST"))

    if kerberoast_targets and domain_users_id:
        for tgt in kerberoast_targets:
            pending_edges.append((domain_users_id, tgt, "CAN_KERBEROAST"))

    for src, dst, rel in pending_edges:
        if src == dst or src not in nodes_by_id or dst not in nodes_by_id:
            continue
        key = (src, dst, rel)
        if key not in edges_seen:
            edges_seen.add(key)
            edges.append({"from": src, "to": dst, "relation": rel})

    return {
        "schema_version": "2.0",
        "source": "bloodhound_import",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "domain": domain_name,
        "dc_ip": "",
        "nodes": list(nodes_by_id.values()),
        "edges": edges,
    }
