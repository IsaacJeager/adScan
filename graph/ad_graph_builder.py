from __future__ import annotations

import json
import struct
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from ldap3 import SUBTREE

# Флаги userAccountControl
UAC_ACCOUNTDISABLE = 0x0002
UAC_SERVER_TRUST_ACCOUNT = 0x2000      # Domain Controller
UAC_TRUSTED_FOR_DELEGATION = 0x80000   # Unconstrained Delegation
UAC_DONT_REQ_PREAUTH = 0x400000        # AS-REP Roasting risk

# Маски доступа ACE
ADS_RIGHT_GENERIC_ALL = 0x10000000
ADS_RIGHT_WRITE_DAC = 0x00040000
ADS_RIGHT_WRITE_OWNER = 0x00080000
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100

# GUID прав репликации (DCSync)
DCSYNC_GUIDS = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes-All
}

# LDAP control: запрашиваем только OWNER (1) + DACL (4) = 5, работает под обычным пользователем
SD_FLAGS_CONTROL = [("1.2.840.113556.1.4.801", True, b"\x30\x03\x02\x01\x05")]

# Системные и уже-привилегированные SID, права которых в ACL не считаются эскалацией
IGNORED_ACL_PRINCIPALS = {
    "S-1-5-18",      # Local System
    "S-1-5-9",       # Enterprise Domain Controllers
    "S-1-5-10",      # SELF
    "S-1-3-0",       # Creator Owner
    "S-1-5-32-544",  # BUILTIN\Administrators
    "S-1-5-32-548",  # BUILTIN\Account Operators
}
IGNORED_ACL_RIDS = {"-512", "-516", "-518", "-519", "-498"}  # DA, DC, SA, EA, RODC

TIER_ZERO_SIDS = {
    "S-1-5-32-544",  # Administrators
    "S-1-5-32-548",  # Account Operators
    "S-1-5-32-551",  # Backup Operators
}
TIER_ZERO_RIDS = {"-500", "-502", "-512", "-516", "-518", "-519"}  # Admin, krbtgt, DA, DC, SA, EA


def _parse_sid_bytes(raw: bytes, offset: int = 0) -> Tuple[Optional[str], int]:
    if not raw or offset + 8 > len(raw):
        return None, offset
    revision = raw[offset]
    sub_count = raw[offset + 1]
    end = offset + 8 + sub_count * 4
    if end > len(raw):
        return None, offset
    authority = int.from_bytes(raw[offset + 2 : offset + 8], "big")
    subs = struct.unpack(f"<{sub_count}I", raw[offset + 8 : end])
    return f"S-{revision}-{authority}-" + "-".join(str(s) for s in subs), end


def _is_ignored_principal(sid: str) -> bool:
    if sid in IGNORED_ACL_PRINCIPALS:
        return True
    return any(sid.endswith(rid) for rid in IGNORED_ACL_RIDS)


def _is_tier_zero(sid: str, obj_type: str, uac: int, name: str) -> bool:
    if obj_type == "Domain":
        return True
    if sid in TIER_ZERO_SIDS or any(sid.endswith(rid) for rid in TIER_ZERO_RIDS):
        return True
    if obj_type == "Computer" and (uac & UAC_SERVER_TRUST_ACCOUNT):
        return True
    if name.lower() in {"domain admins", "enterprise admins", "administrators", "krbtgt"}:
        return True
    return False


def _parse_security_descriptor(sd: bytes, target_is_domain: bool) -> List[Tuple[str, str]]:
    """
    Пассивный разбор бинарного nTSecurityDescriptor (Owner + DACL).
    Возвращает список пар (principal_sid, relation_type).
    """
    relations: List[Tuple[str, str]] = []
    if not sd or len(sd) < 20:
        return relations

    try:
        offset_owner = struct.unpack_from("<I", sd, 4)[0]
        offset_dacl = struct.unpack_from("<I", sd, 16)[0]
    except struct.error:
        return relations

    # 1. Владелец объекта (OWNS)
    if offset_owner and offset_owner < len(sd):
        owner_sid, _ = _parse_sid_bytes(sd, offset_owner)
        if owner_sid and not _is_ignored_principal(owner_sid):
            relations.append((owner_sid, "OWNS"))

    # 2. Записи DACL
    if not offset_dacl or offset_dacl + 8 > len(sd):
        return relations

    try:
        ace_count = struct.unpack_from("<H", sd, offset_dacl + 4)[0]
    except struct.error:
        return relations

    pos = offset_dacl + 8
    dcsync_tracker: Dict[str, Set[str]] = {}

    for _ in range(ace_count):
        if pos + 4 > len(sd):
            break
        ace_type, _ace_flags, ace_size = struct.unpack_from("<BBH", sd, pos)
        if ace_size < 8 or pos + ace_size > len(sd):
            break

        if ace_type in (0x00, 0x05):  # ACCESS_ALLOWED / ACCESS_ALLOWED_OBJECT
            mask = struct.unpack_from("<I", sd, pos + 4)[0]
            obj_guid: Optional[str] = None

            if ace_type == 0x00:
                sid_pos = pos + 8
            else:
                if pos + 12 > len(sd):
                    pos += ace_size
                    continue
                obj_flags = struct.unpack_from("<I", sd, pos + 8)[0]
                sid_pos = pos + 12
                if obj_flags & 0x01:
                    if sid_pos + 16 <= len(sd):
                        obj_guid = str(uuid.UUID(bytes_le=sd[sid_pos : sid_pos + 16])).lower()
                    sid_pos += 16
                if obj_flags & 0x02:
                    sid_pos += 16

            principal_sid, _ = _parse_sid_bytes(sd, sid_pos)
            if principal_sid and not _is_ignored_principal(principal_sid):
                if mask & ADS_RIGHT_GENERIC_ALL:
                    relations.append((principal_sid, "GENERIC_ALL"))
                else:
                    if mask & ADS_RIGHT_WRITE_DAC:
                        relations.append((principal_sid, "WRITEDACL"))
                    if mask & ADS_RIGHT_WRITE_OWNER:
                        relations.append((principal_sid, "WRITE_OWNER"))

                # Проверка прав DCSync на корневом объекте домена
                if target_is_domain and (mask & ADS_RIGHT_DS_CONTROL_ACCESS):
                    if obj_guid in DCSYNC_GUIDS:
                        dcsync_tracker.setdefault(principal_sid, set()).add(obj_guid)
                    elif obj_guid is None:
                        relations.append((principal_sid, "DCSYNC"))

        pos += ace_size

    for principal_sid, guids in dcsync_tracker.items():
        if len(guids) >= 2:
            relations.append((principal_sid, "DCSYNC"))

    return relations


def _first_str(attrs: Dict[str, Any], key: str, default: str = "") -> str:
    val = attrs.get(key)
    if isinstance(val, list):
        return str(val[0]) if val else default
    return str(val) if val is not None else default


def _first_int(attrs: Dict[str, Any], key: str, default: int = 0) -> int:
    val = attrs.get(key)
    if isinstance(val, list):
        val = val[0] if val else default
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


def _as_list(attrs: Dict[str, Any], key: str) -> List[str]:
    val = attrs.get(key)
    if not val:
        return []
    if isinstance(val, list):
        return [str(v) for v in val if v]
    return [str(val)]


def build_ad_graph_from_ldap(
    conn,
    search_base: str,
    domain: str,
    dc_ip: str = "",
) -> Dict[str, Any]:
    """
    Выполняет безопасный read-only сбор объектов Active Directory и их ACL,
    возвращая граф в формате attack_graph.v2.
    """
    nodes_by_id: Dict[str, Dict[str, Any]] = {}
    dn_to_id: Dict[str, str] = {}
    host_to_id: Dict[str, str] = {}
    pending_member_of: List[Tuple[str, str]] = []
    pending_primary_group: List[Tuple[str, int]] = []
    pending_delegation: List[Tuple[str, str]] = []
    pending_acl: List[Tuple[str, bool, bytes]] = []

    domain_sid: Optional[str] = None
    domain_node_id: Optional[str] = None
    domain_users_id: Optional[str] = None

    # 1. Корневой объект домена
    conn.search(
        search_base=search_base,
        search_filter="(objectClass=domain)",
        search_scope=SUBTREE,
        attributes=["distinguishedName", "objectSid", "nTSecurityDescriptor"],
        controls=SD_FLAGS_CONTROL,
    )
    for entry in conn.entries:
        raw = entry.entry_raw_attributes
        attrs = entry.entry_attributes_as_dict
        dn = _first_str(attrs, "distinguishedName", search_base)
        sid_list = raw.get("objectSid") or []
        sid = _parse_sid_bytes(sid_list[0])[0] if sid_list else dn.lower()
        domain_sid = sid
        domain_node_id = sid
        nodes_by_id[sid] = {
            "id": sid,
            "type": "Domain",
            "label": domain or dn,
            "domain": domain,
            "isTierZero": True,
            "enabled": True,
            "has_spn": False,
        }
        dn_to_id[dn.lower()] = sid
        sd_list = raw.get("nTSecurityDescriptor") or []
        if sd_list:
            pending_acl.append((sid, True, sd_list[0]))
        break

    # 2. Пользователи, группы и компьютеры
    ldap_filter = "(|(objectClass=user)(objectClass=group)(objectClass=computer))"
    attrs_to_fetch = [
        "objectClass",
        "sAMAccountName",
        "dNSHostName",
        "distinguishedName",
        "objectSid",
        "memberOf",
        "primaryGroupID",
        "userAccountControl",
        "servicePrincipalName",
        "msDS-AllowedToDelegateTo",
        "nTSecurityDescriptor",
    ]
    conn.search(
        search_base=search_base,
        search_filter=ldap_filter,
        search_scope=SUBTREE,
        attributes=attrs_to_fetch,
        controls=SD_FLAGS_CONTROL,
    )

    asrep_targets: List[str] = []
    kerberoast_targets: List[str] = []
    unconstrained_sources: List[str] = []

    for entry in conn.entries:
        raw = entry.entry_raw_attributes
        attrs = entry.entry_attributes_as_dict
        classes = {c.lower() for c in _as_list(attrs, "objectClass")}
        dn = _first_str(attrs, "distinguishedName")
        sam = _first_str(attrs, "sAMAccountName")
        dns_host = _first_str(attrs, "dNSHostName")
        if not dn and not sam:
            continue

        sid_list = raw.get("objectSid") or []
        obj_id = _parse_sid_bytes(sid_list[0])[0] if sid_list else dn.lower()
        if not obj_id:
            continue

        if "computer" in classes:
            obj_type = "Computer"
            label = dns_host or sam.rstrip("$")
        elif "group" in classes:
            obj_type = "Group"
            label = sam or dn.split(",")[0]
        elif "user" in classes:
            obj_type = "User"
            label = sam or dn.split(",")[0]
        else:
            continue

        uac = _first_int(attrs, "userAccountControl", 0)
        enabled = not bool(uac & UAC_ACCOUNTDISABLE)
        spns = _as_list(attrs, "servicePrincipalName")
        has_spn = bool(spns) and obj_type == "User" and label.lower() != "krbtgt"
        is_tz = _is_tier_zero(obj_id, obj_type, uac, label)

        nodes_by_id[obj_id] = {
            "id": obj_id,
            "type": obj_type,
            "label": label,
            "domain": domain,
            "isTierZero": is_tz,
            "enabled": enabled,
            "has_spn": has_spn,
        }
        if dn:
            dn_to_id[dn.lower()] = obj_id

        if obj_type == "Computer":
            if dns_host:
                host_to_id[dns_host.lower()] = obj_id
                host_to_id[dns_host.split(".")[0].lower()] = obj_id
            if sam:
                host_to_id[sam.rstrip("$").lower()] = obj_id

        if obj_type == "Group" and obj_id.endswith("-513"):
            domain_users_id = obj_id

        # Членство в группах
        for grp_dn in _as_list(attrs, "memberOf"):
            pending_member_of.append((obj_id, grp_dn.lower()))
        pgid = _first_int(attrs, "primaryGroupID", 0)
        if pgid:
            pending_primary_group.append((obj_id, pgid))

        # Флаги рисков (только активные учётки)
        if obj_type == "User" and enabled:
            if uac & UAC_DONT_REQ_PREAUTH:
                asrep_targets.append(obj_id)
            if has_spn:
                kerberoast_targets.append(obj_id)

        if enabled and (uac & UAC_TRUSTED_FOR_DELEGATION) and not (uac & UAC_SERVER_TRUST_ACCOUNT):
            unconstrained_sources.append(obj_id)

        for target_spn in _as_list(attrs, "msDS-AllowedToDelegateTo"):
            pending_delegation.append((obj_id, target_spn))

        sd_list = raw.get("nTSecurityDescriptor") or []
        if sd_list:
            pending_acl.append((obj_id, False, sd_list[0]))

    # 3. Сборка рёбер (с дедупликацией)
    edges_seen: Set[Tuple[str, str, str]] = set()
    edges: List[Dict[str, Any]] = []

    def add_edge(src: str, dst: str, rel: str):
        if not src or not dst or src == dst:
            return
        if src not in nodes_by_id or dst not in nodes_by_id:
            return
        key = (src, dst, rel)
        if key not in edges_seen:
            edges_seen.add(key)
            edges.append({"from": src, "to": dst, "relation": rel})

    for src_id, grp_dn in pending_member_of:
        dst_id = dn_to_id.get(grp_dn)
        if dst_id:
            add_edge(src_id, dst_id, "MEMBER_OF")

    if domain_sid:
        for src_id, pgid in pending_primary_group:
            grp_sid = f"{domain_sid}-{pgid}"
            add_edge(src_id, grp_sid, "MEMBER_OF")

    for src_id, target_spn in pending_delegation:
        # формат SPN: service/host.domain.local
        parts = target_spn.split("/", 1)
        if len(parts) == 2:
            host = parts[1].split(":")[0].lower()
            dst_id = host_to_id.get(host) or host_to_id.get(host.split(".")[0])
            if dst_id:
                add_edge(src_id, dst_id, "ALLOWED_TO_DELEGATE")

    if domain_node_id:
        for src_id in unconstrained_sources:
            add_edge(src_id, domain_node_id, "UNCONSTRAINED_DELEGATION")

    # Виртуальная точка входа для неаутентифицированного риска (AS-REP)
    if asrep_targets:
        unauth_id = "entrypoint:unauthenticated"
        nodes_by_id[unauth_id] = {
            "id": unauth_id,
            "type": "User",
            "label": "[Unauthenticated Network]",
            "domain": domain,
            "isTierZero": False,
            "enabled": True,
            "has_spn": False,
        }
        for tgt_id in asrep_targets:
            add_edge(unauth_id, tgt_id, "CAN_ASREP_ROAST")

    # Kerberoasting: доступно любому доменному пользователю (Domain Users)
    if kerberoast_targets and domain_users_id:
        for tgt_id in kerberoast_targets:
            add_edge(domain_users_id, tgt_id, "CAN_KERBEROAST")

    # ACL-рёбра (OWNS, GENERIC_ALL, WRITEDACL, WRITE_OWNER, DCSYNC)
    for target_id, is_domain, sd_bytes in pending_acl:
        for principal_sid, rel in _parse_security_descriptor(sd_bytes, is_domain):
            add_edge(principal_sid, target_id, rel)

    return {
        "schema_version": "2.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "domain": domain,
        "dc_ip": dc_ip,
        "nodes": list(nodes_by_id.values()),
        "edges": edges,
    }


def save_graph_snapshot(payload: Dict[str, Any], data_dir: Path, filename: str) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    out_path = data_dir / filename
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_path
