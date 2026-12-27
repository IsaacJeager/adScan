"""Read-only AD CS Certificate Template Enumeration & Security Assessment (ESC1, ESC2, ESC3, ESC4, ESC9, ESC15)."""

from __future__ import annotations

import json
import struct
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ldap3 import SUBTREE

# OID / Control для чтения Owner (0x01) + DACL (0x04) = 0x05 без прав администратора
SD_OWNER_DACL_CONTROL = [("1.2.840.113556.1.4.801", True, b"\x30\x03\x02\x01\x05")]

# msPKI-Certificate-Name-Flag
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME = 0x00010000

# msPKI-Enrollment-Flag
CT_FLAG_PEND_ALL_REQUESTS = 0x00000002
CT_FLAG_AUTO_ENROLLMENT = 0x00000020
CT_FLAG_NO_SECURITY_EXTENSION = 0x00080000

# Extended Key Usage OIDs
EKU_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
EKU_PKINIT_CLIENT_AUTH = "1.3.6.1.5.2.3.4"
EKU_SMART_CARD_LOGON = "1.3.6.1.4.1.311.20.2.2"
EKU_ANY_PURPOSE = "2.5.29.37.0"
EKU_CERT_REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"

AUTH_EKUS = {
    EKU_CLIENT_AUTH,
    EKU_PKINIT_CLIENT_AUTH,
    EKU_SMART_CARD_LOGON,
    EKU_ANY_PURPOSE,
}

EKU_LABELS = {
    EKU_CLIENT_AUTH: "Client Authentication",
    EKU_PKINIT_CLIENT_AUTH: "PKINIT Client Authentication",
    EKU_SMART_CARD_LOGON: "Smart Card Logon",
    EKU_ANY_PURPOSE: "Any Purpose",
    EKU_CERT_REQUEST_AGENT: "Certificate Request Agent",
    "1.3.6.1.5.5.7.3.1": "Server Authentication",
    "1.3.6.1.5.5.7.3.4": "Secure Email",
    "1.3.6.1.4.1.311.10.3.4": "Encrypting File System",
    "1.3.6.1.4.1.311.10.3.4.1": "File Recovery",
}

# Extended Rights GUIDs
GUID_ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
GUID_AUTOENROLL = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"

# Access Mask bits
ADS_RIGHT_GENERIC_ALL = 0x10000000
ADS_RIGHT_GENERIC_WRITE = 0x40000000
ADS_RIGHT_WRITE_DACL = 0x00040000
ADS_RIGHT_WRITE_OWNER = 0x00080000
ADS_RIGHT_DS_WRITE_PROP = 0x00000020
ADS_RIGHT_DS_CONTROL_ACCESS = 0x00000100

PRIVILEGED_EXACT_SIDS = {
    "S-1-5-18",       # NT AUTHORITY\SYSTEM
    "S-1-5-32-544",   # BUILTIN\Administrators
    "S-1-3-0",        # CREATOR OWNER
    "S-1-5-10",       # NT AUTHORITY\SELF
    "S-1-5-9",        # NT AUTHORITY\ENTERPRISE DOMAIN CONTROLLERS
}
PRIVILEGED_RID_SUFFIXES = (
    "-500",  # Administrator
    "-512",  # Domain Admins
    "-516",  # Domain Controllers
    "-518",  # Schema Admins
    "-519",  # Enterprise Admins
    "-498",  # Enterprise Read-only Domain Controllers
    "-526",  # Key Admins
    "-527",  # Enterprise Key Admins
)

WELL_KNOWN_SIDS = {
    "S-1-1-0": "Everyone",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-32-544": "BUILTIN\\Administrators",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-3-0": "CREATOR OWNER",
}
WELL_KNOWN_RIDS = {
    "500": "Administrator",
    "512": "Domain Admins",
    "513": "Domain Users",
    "514": "Domain Guests",
    "515": "Domain Computers",
    "516": "Domain Controllers",
    "518": "Schema Admins",
    "519": "Enterprise Admins",
}

DEFAULT_ASSESSMENT_PATH = Path(__file__).resolve().parents[1] / "artifacts" / "lab_proof" / "adcs_assessment.json"


def _first_val(attrs: Dict[str, Any], key: str, default: Any = None) -> Any:
    val = attrs.get(key)
    if isinstance(val, list):
        return val[0] if val else default
    return default if val is None else val


def _as_list(attrs: Dict[str, Any], key: str) -> List[str]:
    val = attrs.get(key)
    if val is None:
        return []
    if isinstance(val, list):
        return [str(v) for v in val if v is not None]
    return [str(val)]


def _parse_sid_bytes(raw: bytes, offset: int = 0) -> Tuple[Optional[str], int]:
    if offset + 8 > len(raw):
        return None, offset
    rev = raw[offset]
    sub_count = raw[offset + 1]
    end = offset + 8 + sub_count * 4
    if end > len(raw):
        return None, offset
    auth = int.from_bytes(raw[offset + 2 : offset + 8], "big")
    subs = struct.unpack(f"<{sub_count}I", raw[offset + 8 : end])
    sid = f"S-{rev}-{auth}" + "".join(f"-{s}" for s in subs)
    return sid, end


def _is_privileged_sid(sid: str) -> bool:
    if not sid:
        return True
    if sid in PRIVILEGED_EXACT_SIDS:
        return True
    return any(sid.endswith(sfx) for sfx in PRIVILEGED_RID_SUFFIXES)


def _format_sid(sid: str, sid_map: Optional[Dict[str, str]] = None) -> str:
    if sid_map and sid in sid_map:
        return f"{sid_map[sid]} ({sid})"
    if sid in WELL_KNOWN_SIDS:
        return f"{WELL_KNOWN_SIDS[sid]} ({sid})"
    parts = sid.split("-")
    if len(parts) >= 4 and parts[-1] in WELL_KNOWN_RIDS:
        return f"{WELL_KNOWN_RIDS[parts[-1]]} ({sid})"
    return sid


def parse_template_security_descriptor(sd: bytes) -> Dict[str, Any]:
    """Извлекает Owner SID, права Enroll/AutoEnroll и опасные права записи из nTSecurityDescriptor."""
    result: Dict[str, Any] = {
        "owner_sid": None,
        "enrollees": [],
        "autoenrollees": [],
        "writers": {},  # sid -> set of right labels
    }
    if not sd or len(sd) < 20:
        return result

    try:
        _rev, _sbz1, _ctrl, off_owner, _off_group, _off_sacl, off_dacl = struct.unpack_from("<BBHIIII", sd, 0)
    except struct.error:
        return result

    if off_owner and off_owner < len(sd):
        owner_sid, _ = _parse_sid_bytes(sd, off_owner)
        result["owner_sid"] = owner_sid

    if not off_dacl or off_dacl + 8 > len(sd):
        return result

    _acl_rev, _acl_sbz1, _acl_size, ace_count, _acl_sbz2 = struct.unpack_from("<BBHHH", sd, off_dacl)
    pos = off_dacl + 8
    enrollees: set[str] = set()
    autoenrollees: set[str] = set()
    writers: Dict[str, set[str]] = {}

    for _ in range(ace_count):
        if pos + 4 > len(sd):
            break
        ace_type, _ace_flags, ace_size = struct.unpack_from("<BBH", sd, pos)
        if ace_size < 4 or pos + ace_size > len(sd):
            break
        ace_end = pos + ace_size

        if ace_type == 0x00 and ace_size >= 12:  # ACCESS_ALLOWED_ACE_TYPE
            mask = struct.unpack_from("<I", sd, pos + 4)[0]
            sid, _ = _parse_sid_bytes(sd, pos + 8)
            if sid:
                if mask & (ADS_RIGHT_GENERIC_ALL | ADS_RIGHT_DS_CONTROL_ACCESS):
                    enrollees.add(sid)
                    autoenrollees.add(sid)
                w_rights = _extract_write_rights(mask, obj_guid=None)
                if w_rights:
                    writers.setdefault(sid, set()).update(w_rights)

        elif ace_type == 0x05 and ace_size >= 16:  # ACCESS_ALLOWED_OBJECT_ACE_TYPE
            mask, obj_flags = struct.unpack_from("<II", sd, pos + 4)
            cursor = pos + 12
            obj_guid: Optional[str] = None
            if obj_flags & 0x01:
                if cursor + 16 > ace_end:
                    pos = ace_end
                    continue
                obj_guid = str(uuid.UUID(bytes_le=sd[cursor : cursor + 16])).lower()
                cursor += 16
            if obj_flags & 0x02:
                cursor += 16
            sid, _ = _parse_sid_bytes(sd, cursor)
            if sid:
                if mask & ADS_RIGHT_DS_CONTROL_ACCESS:
                    if obj_guid is None or obj_guid == GUID_ENROLL:
                        enrollees.add(sid)
                    if obj_guid is None or obj_guid == GUID_AUTOENROLL:
                        autoenrollees.add(sid)
                if mask & ADS_RIGHT_GENERIC_ALL:
                    enrollees.add(sid)
                    autoenrollees.add(sid)
                w_rights = _extract_write_rights(mask, obj_guid=obj_guid)
                if w_rights:
                    writers.setdefault(sid, set()).update(w_rights)

        pos = ace_end

    result["enrollees"] = sorted(enrollees)
    result["autoenrollees"] = sorted(autoenrollees)
    result["writers"] = {sid: sorted(r) for sid, r in writers.items()}
    return result


def _extract_write_rights(mask: int, obj_guid: Optional[str]) -> List[str]:
    rights: List[str] = []
    if mask & ADS_RIGHT_GENERIC_ALL:
        rights.append("GenericAll")
    if mask & ADS_RIGHT_GENERIC_WRITE:
        rights.append("GenericWrite")
    if mask & ADS_RIGHT_WRITE_DACL:
        rights.append("WriteDacl")
    if mask & ADS_RIGHT_WRITE_OWNER:
        rights.append("WriteOwner")
    if (mask & ADS_RIGHT_DS_WRITE_PROP) and obj_guid is None:
        rights.append("WriteAllProperties")
    return rights


def _evaluate_template(
    tpl: Dict[str, Any],
    sid_map: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Оценивает один шаблон по ESC1, ESC2, ESC3, ESC4, ESC9, ESC15 без ложных срабатываний."""
    checks: List[Dict[str, Any]] = []
    cn = tpl["template_name"]
    published = tpl["published"]
    cas = tpl["published_cas"]
    attrs = tpl["attributes"]
    perms = tpl["permissions"]

    low_enrollees = perms["low_priv_enrollees"]
    low_writers = perms["low_priv_writers"]
    ekus = set(attrs["ekus"])
    allows_auth = (not ekus) or bool(ekus & AUTH_EKUS)
    supplies_subject = attrs["enrollee_supplies_subject"]
    manager_approval = attrs["manager_approval"]
    ra_sig = attrs["ra_signature"]
    no_sec_ext = attrs["no_security_extension"]
    schema_ver = tpl["schema_version"]

    base_evidence = {
        "published": published,
        "published_cas": cas,
        "schema_version": schema_ver,
        "msPKI-Certificate-Name-Flag": attrs["name_flag"],
        "msPKI-Enrollment-Flag": attrs["enrollment_flag"],
        "msPKI-RA-Signature": ra_sig,
        "enrollee_supplies_subject": supplies_subject,
        "manager_approval_required": manager_approval,
        "no_security_extension": no_sec_ext,
        "ekus": attrs["ekus"],
        "eku_names": attrs["eku_names"],
        "low_priv_enrollees": [_format_sid(s, sid_map) for s in low_enrollees],
        "autoenroll_enabled": attrs["autoenroll_enabled"],
    }

    # --- ESC1: Published + Low-priv Enroll + Enrollee Supplies Subject + Auth EKU + No Manager Approval + RA=0 ---
    if published and low_enrollees and supplies_subject and allows_auth and (not manager_approval) and ra_sig == 0:
        checks.append(
            {
                "check_id": "ADCS-ESC1",
                "template_name": cn,
                "severity": "CRITICAL",
                "vulnerable": True,
                "exploitation_proven": False,
                "edge_relation": "CAN_ENROLL_ESC1",
                "principals_sids": low_enrollees,
                "findings": [
                    f"Шаблон '{cn}' опубликован на CA ({', '.join(cas)}) и доступен для регистрации непривилегированным субъектам.",
                    "Установлен флаг CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT — заявитель может указать произвольный SAN (UPN/DNS).",
                    f"EKU разрешает аутентификацию ({', '.join(attrs['eku_names']) or 'Any / SubCA'}).",
                    "Отсутствуют защитные ограничения: Manager Approval отключён и msPKI-RA-Signature = 0.",
                ],
                "evidence": dict(base_evidence),
                "recommendations": [
                    f"В certtmpl.msc для шаблона '{cn}' переключить Subject Name на 'Build from this Active Directory information' (снять CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT).",
                    "Либо включить 'CA certificate manager approval' (CT_FLAG_PEND_ALL_REQUESTS) и ограничить права Enroll только доверенным группам.",
                ],
            }
        )

    # --- ESC2: Published + Low-priv Enroll + (Any Purpose EKU or No EKU / SubCA) + No Manager Approval + RA=0 ---
    has_any_or_empty_eku = (not ekus) or (EKU_ANY_PURPOSE in ekus)
    if published and low_enrollees and has_any_or_empty_eku and (not manager_approval) and ra_sig == 0:
        eku_reason = "EKU не задан (SubCA / произвольное назначение)" if not ekus else "Указан EKU Any Purpose (2.5.29.37.0)"
        checks.append(
            {
                "check_id": "ADCS-ESC2",
                "template_name": cn,
                "severity": "HIGH",
                "vulnerable": True,
                "exploitation_proven": False,
                "edge_relation": "CAN_ENROLL_ESC2",
                "principals_sids": low_enrollees,
                "findings": [
                    f"Шаблон '{cn}' опубликован на CA ({', '.join(cas)}) и доступен непривилегированным субъектам для Enroll.",
                    f"{eku_reason} — сертификат применим для любых целей, включая аутентификацию и роль Enrollment Agent.",
                    "Manager Approval отключён и msPKI-RA-Signature = 0.",
                ],
                "evidence": dict(base_evidence),
                "recommendations": [
                    f"Ограничить список EKU шаблона '{cn}' минимально необходимыми OID (убрать Any Purpose / пустой EKU).",
                    "Ограничить права Enroll и/или включить одобрение менеджером CA.",
                ],
            }
        )

    # --- ESC3: Published + Low-priv Enroll + Certificate Request Agent EKU + No Manager Approval + RA=0 ---
    if published and low_enrollees and (EKU_CERT_REQUEST_AGENT in ekus) and (not manager_approval) and ra_sig == 0:
        checks.append(
            {
                "check_id": "ADCS-ESC3",
                "template_name": cn,
                "severity": "HIGH",
                "vulnerable": True,
                "exploitation_proven": False,
                "edge_relation": "CAN_ENROLL_ESC3",
                "principals_sids": low_enrollees,
                "findings": [
                    f"Шаблон '{cn}' опубликован на CA ({', '.join(cas)}) с правами Enroll у непривилегированных субъектов.",
                    "Содержит EKU Certificate Request Agent (1.3.6.1.4.1.311.20.2.1), позволяющий запрашивать сертификаты от имени других пользователей при наличии целевого шаблона.",
                    "Manager Approval отключён и msPKI-RA-Signature = 0.",
                ],
                "evidence": dict(base_evidence),
                "recommendations": [
                    f"Ограничить права Enroll на шаблоне '{cn}' исключительно выделенными учётками Enrollment Agents.",
                    "Включить 'CA certificate manager approval' и настроить Enrollment Agent Restrictions на уровне CA.",
                ],
            }
        )

    # --- ESC4: Low-priv Write/Owner ACL on Certificate Template ---
    if low_writers:
        writer_details = [
            f"{_format_sid(w['sid'], sid_map)}: {', '.join(w['rights'])}"
            for w in low_writers
        ]
        checks.append(
            {
                "check_id": "ADCS-ESC4",
                "template_name": cn,
                "severity": "CRITICAL" if published else "HIGH",
                "vulnerable": True,
                "exploitation_proven": False,
                "edge_relation": "CAN_MODIFY_TEMPLATE_ESC4",
                "principals_sids": [w["sid"] for w in low_writers],
                "findings": [
                    f"Непривилегированные субъекты имеют права изменения ACL/свойств или владения шаблоном '{cn}'.",
                    f"Опасные права: {'; '.join(writer_details)}.",
                    "Изменение флагов шаблона позволяет перевести его в уязвимую конфигурацию (например, ESC1).",
                ],
                "evidence": {
                    **base_evidence,
                    "owner": _format_sid(perms["owner_sid"], sid_map) if perms["owner_sid"] else None,
                    "low_priv_writers": writer_details,
                },
                "recommendations": [
                    f"Удалить права Write/WriteDacl/WriteOwner/GenericAll для непривилегированных субъектов в DACL шаблона '{cn}'.",
                    "Назначить владельцем шаблона (Owner) Enterprise Admins или Domain Admins.",
                ],
            }
        )

    # --- ESC9: Published + Low-priv Enroll + CT_FLAG_NO_SECURITY_EXTENSION + Auth EKU + No Manager Approval + RA=0 ---
    if published and low_enrollees and no_sec_ext and allows_auth and (not manager_approval) and ra_sig == 0:
        checks.append(
            {
                "check_id": "ADCS-ESC9",
                "template_name": cn,
                "severity": "HIGH",
                "vulnerable": True,
                "exploitation_proven": False,
                "edge_relation": "CAN_ENROLL_ESC9",
                "principals_sids": low_enrollees,
                "findings": [
                    f"Шаблон '{cn}' опубликован на CA ({', '.join(cas)}) и доступен для Enroll непривилегированным субъектам.",
                    "Установлен флаг CT_FLAG_NO_SECURITY_EXTENSION (0x80000): в выпускаемые сертификаты не добавляется расширение szOID_NTDS_CA_SECURITY_EXT (SID).",
                    "При наличии прав изменения UPN целевой учётки это ослабляет строгую привязку сертификата к SID (KB5014754).",
                ],
                "evidence": dict(base_evidence),
                "recommendations": [
                    f"Удалить флаг CT_FLAG_NO_SECURITY_EXTENSION (0x80000) из msPKI-Enrollment-Flag шаблона '{cn}'.",
                    "Перевести контроллеры домена в режим StrongCertificateBindingEnforcement = 2 (Full Enforcement).",
                ],
            }
        )

    # --- ESC15 (CVE-2024-49019 / EKUwu): Published + Low-priv Enroll + Schema v1 + Enrollee Supplies Subject + No Manager Approval + RA=0 ---
    if published and low_enrollees and schema_ver == 1 and supplies_subject and (not manager_approval) and ra_sig == 0:
        checks.append(
            {
                "check_id": "ADCS-ESC15",
                "template_name": cn,
                "severity": "HIGH",
                "vulnerable": True,
                "exploitation_proven": False,
                "edge_relation": "CAN_ENROLL_ESC15",
                "principals_sids": low_enrollees,
                "findings": [
                    f"Шаблон '{cn}' использует Schema Version 1 и опубликован на CA ({', '.join(cas)}) с правами Enroll для непривилегированных субъектов.",
                    "Установлен флаг CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT без Manager Approval и RA-подписей (риск CVE-2024-49019 / EKUwu).",
                ],
                "evidence": dict(base_evidence),
                "recommendations": [
                    "Установить обновления безопасности Windows (ноябрь 2024+, CVE-2024-49019).",
                    f"Отключить публикацию устаревшего шаблона Schema v1 '{cn}' или пересоздать его на базе Schema v2+ без Enrollee Supplies Subject.",
                ],
            }
        )

    return checks


def assess_adcs_templates(
    conn,
    search_base: str,
    sid_map: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Read-only перечисление CA и Certificate Templates в AD с оценкой ESC1/2/3/4/9/15."""
    pki_base = f"CN=Public Key Services,CN=Services,CN=Configuration,{search_base}"
    ca_base = f"CN=Enrollment Services,{pki_base}"
    tpl_base = f"CN=Certificate Templates,{pki_base}"

    cas_info: List[Dict[str, Any]] = []
    published_cas: Dict[str, List[str]] = {}

    if conn.search(
        search_base=ca_base,
        search_filter="(objectClass=pKIEnrollmentService)",
        search_scope=SUBTREE,
        attributes=["cn", "dNSHostName", "certificateTemplates"],
    ):
        for ca_entry in conn.entries:
            ca_attrs = ca_entry.entry_attributes_as_dict
            ca_name = str(_first_val(ca_attrs, "cn", "CA"))
            ca_dns = str(_first_val(ca_attrs, "dNSHostName", ""))
            tpls = _as_list(ca_attrs, "certificateTemplates")
            cas_info.append(
                {
                    "name": ca_name,
                    "dns_hostname": ca_dns,
                    "published_templates_count": len(tpls),
                }
            )
            for tpl in tpls:
                published_cas.setdefault(tpl.lower(), []).append(ca_name)

    ok = conn.search(
        search_base=tpl_base,
        search_filter="(objectClass=pKICertificateTemplate)",
        search_scope=SUBTREE,
        attributes=[
            "cn",
            "displayName",
            "msPKI-Certificate-Name-Flag",
            "msPKI-Enrollment-Flag",
            "msPKI-RA-Signature",
            "msPKI-Template-Schema-Version",
            "pKIExtendedKeyUsage",
            "msPKI-Certificate-Application-Policy",
            "nTSecurityDescriptor",
        ],
        controls=SD_OWNER_DACL_CONTROL,
    )

    templates_out: List[Dict[str, Any]] = []
    all_findings: List[Dict[str, Any]] = []
    checks_counter: Dict[str, int] = {}

    if ok and conn.entries:
        for entry in conn.entries:
            attrs = entry.entry_attributes_as_dict
            raw = entry.entry_raw_attributes
            cn = str(_first_val(attrs, "cn", "unknown"))
            display_name = str(_first_val(attrs, "displayName", cn))
            name_flag = int(_first_val(attrs, "msPKI-Certificate-Name-Flag", 0) or 0)
            enroll_flag = int(_first_val(attrs, "msPKI-Enrollment-Flag", 0) or 0)
            ra_sig = int(_first_val(attrs, "msPKI-RA-Signature", 0) or 0)
            schema_ver = int(_first_val(attrs, "msPKI-Template-Schema-Version", 1) or 1)

            ekus = _as_list(attrs, "pKIExtendedKeyUsage")
            app_policies = _as_list(attrs, "msPKI-Certificate-Application-Policy")
            effective_ekus = ekus if ekus else app_policies
            eku_names = [EKU_LABELS.get(oid, oid) for oid in effective_ekus]

            sd_list = raw.get("nTSecurityDescriptor") or []
            parsed_sd = parse_template_security_descriptor(sd_list[0]) if sd_list else {
                "owner_sid": None,
                "enrollees": [],
                "autoenrollees": [],
                "writers": {},
            }

            low_priv_enrollees = [s for s in parsed_sd["enrollees"] if not _is_privileged_sid(s)]
            low_priv_autoenrollees = [s for s in parsed_sd["autoenrollees"] if not _is_privileged_sid(s)]

            low_priv_writers: List[Dict[str, Any]] = []
            for sid, rights in parsed_sd["writers"].items():
                if not _is_privileged_sid(sid):
                    low_priv_writers.append({"sid": sid, "rights": rights})
            owner_sid = parsed_sd["owner_sid"]
            if owner_sid and not _is_privileged_sid(owner_sid):
                existing = next((w for w in low_priv_writers if w["sid"] == owner_sid), None)
                if existing:
                    if "Owner" not in existing["rights"]:
                        existing["rights"].append("Owner")
                else:
                    low_priv_writers.append({"sid": owner_sid, "rights": ["Owner"]})

            cas_for_tpl = published_cas.get(cn.lower(), [])
            is_published = bool(cas_for_tpl)

            tpl_record: Dict[str, Any] = {
                "template_name": cn,
                "display_name": display_name,
                "published": is_published,
                "published_cas": cas_for_tpl,
                "schema_version": schema_ver,
                "attributes": {
                    "name_flag": name_flag,
                    "enrollment_flag": enroll_flag,
                    "ra_signature": ra_sig,
                    "enrollee_supplies_subject": bool(
                        name_flag & (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT | CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT_ALT_NAME)
                    ),
                    "manager_approval": bool(enroll_flag & CT_FLAG_PEND_ALL_REQUESTS),
                    "autoenroll_enabled": bool(enroll_flag & CT_FLAG_AUTO_ENROLLMENT),
                    "no_security_extension": bool(enroll_flag & CT_FLAG_NO_SECURITY_EXTENSION),
                    "ekus": effective_ekus,
                    "eku_names": eku_names,
                    "application_policies": app_policies,
                },
                "permissions": {
                    "owner_sid": owner_sid,
                    "owner": _format_sid(owner_sid, sid_map) if owner_sid else None,
                    "enrollees": [_format_sid(s, sid_map) for s in parsed_sd["enrollees"]],
                    "autoenrollees": [_format_sid(s, sid_map) for s in parsed_sd["autoenrollees"]],
                    "low_priv_enrollees": low_priv_enrollees,
                    "low_priv_enrollees_display": [_format_sid(s, sid_map) for s in low_priv_enrollees],
                    "low_priv_autoenrollees": low_priv_autoenrollees,
                    "low_priv_writers": low_priv_writers,
                },
            }

            checks = _evaluate_template(tpl_record, sid_map=sid_map)
            sev_order = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
            max_sev = max((c["severity"] for c in checks), key=lambda s: sev_order.get(s, -1), default="NONE")

            tpl_record["vulnerable"] = bool(checks)
            tpl_record["severity"] = max_sev
            tpl_record["checks"] = checks

            for c in checks:
                checks_counter[c["check_id"]] = checks_counter.get(c["check_id"], 0) + 1
                all_findings.append(c)

            templates_out.append(tpl_record)

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}
    templates_out.sort(key=lambda t: (not t["vulnerable"], sev_rank.get(t["severity"], 9), not t["published"], t["template_name"].lower()))

    published_count = sum(1 for t in templates_out if t["published"])
    vuln_count = sum(1 for t in templates_out if t["vulnerable"])
    safe_published_count = sum(1 for t in templates_out if t["published"] and not t["vulnerable"])

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "search_base": search_base,
        "mode": "read_only_assessment",
        "cas": cas_info,
        "summary": {
            "total_templates": len(templates_out),
            "published_templates": published_count,
            "vulnerable_templates": vuln_count,
            "safe_published_templates": safe_published_count,
            "checks_triggered": checks_counter,
        },
        "templates": templates_out,
        "findings": all_findings,
    }


def save_adcs_assessment(assessment: Dict[str, Any], out_path: Optional[Path] = None) -> Path:
    target = out_path or DEFAULT_ASSESSMENT_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(assessment, ensure_ascii=False, indent=2), encoding="utf-8")
    return target
