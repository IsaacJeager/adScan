from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Dict, List

from ldap3 import BASE, SUBTREE

log = logging.getLogger("ad-scanner.advanced")

# Флаги шаблонов сертификатов ADCS
CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
CT_FLAG_PEND_ALL_REQUESTS = 0x00000002

AUTH_EKUS = {
    "1.3.6.1.5.5.7.3.2",       # Client Authentication
    "1.3.6.1.5.2.3.4",         # PKINIT Client Authentication
    "1.3.6.1.4.1.311.20.2.2",  # Smart Card Logon
    "2.5.29.37.0",             # Any Purpose
}

ACL_RELATION_META = {
    "DCSYNC": ("critical", "DCSync Replication Rights (ACL)", "T1003.006"),
    "GENERIC_ALL": ("high", "Excessive ACL: GenericAll", "T1222.001"),
    "WRITEDACL": ("high", "Excessive ACL: WriteDacl", "T1222.001"),
    "WRITE_OWNER": ("high", "Excessive ACL: WriteOwner", "T1222.001"),
    "OWNS": ("medium", "Non-Privileged Object Ownership", "T1222.001"),
}


def _first_val(attrs: Dict[str, Any], key: str, default: Any = None) -> Any:
    val = attrs.get(key)
    if isinstance(val, list):
        return val[0] if val else default
    return val if val is not None else default


def _as_list(attrs: Dict[str, Any], key: str) -> List[str]:
    val = attrs.get(key)
    if not val:
        return []
    if isinstance(val, list):
        return [str(v) for v in val if v]
    return [str(val)]


def _audit_machine_account_quota(conn, search_base: str, result, Finding):
    try:
        conn.search(
            search_base=search_base,
            search_filter="(objectClass=domain)",
            search_scope=BASE,
            attributes=["ms-DS-MachineAccountQuota"],
        )
        if not conn.entries:
            return
        maq_raw = _first_val(conn.entries[0].entry_attributes_as_dict, "ms-DS-MachineAccountQuota")
        if maq_raw is None:
            return
        maq = int(maq_raw)
        if maq > 0:
            result.add_finding(
                Finding(
                    username="Domain Policy",
                    display_name=f"ms-DS-MachineAccountQuota = {maq}",
                    status="vulnerable",
                    vulnerability="Non-Zero MachineAccountQuota (T1136.002)",
                    severity="medium",
                    description=(
                        f"Обычные доменные пользователи могут добавить до {maq} учётных записей компьютеров "
                        "в домен (значение по умолчанию), что облегчает атаки делегирования (RBCD)."
                    ),
                    remediation=(
                        "Обнулить квоту на контроллере домена: "
                        "Set-ADDomain -Identity (Get-ADDomain) -Replace @{'ms-DS-MachineAccountQuota'='0'}"
                    ),
                    category="policy",
                )
            )
        else:
            result.add_finding(
                Finding(
                    username="Domain Policy",
                    display_name="ms-DS-MachineAccountQuota = 0",
                    status="safe",
                    vulnerability=None,
                    severity="none",
                    description="Добавление новых компьютеров в домен обычными пользователями запрещено (MAQ = 0).",
                    remediation="Изменений не требуется.",
                    category="policy",
                )
            )
    except Exception as exc:
        log.debug("MAQ audit skipped: %s", exc)


def _audit_ldap_signing(cfg, dc_ip: str, result, Finding):
    if not cfg.use_ssl and int(cfg.ldap_port) == 389:
        result.add_finding(
            Finding(
                username=dc_ip or cfg.domain,
                display_name="LDAP Transport Security (Port 389)",
                status="vulnerable",
                vulnerability="Unsigned Plaintext LDAP Allowed (T1557)",
                severity="high",
                description=(
                    f"Контроллер домена {dc_ip} принял аутентифицированное подключение по незашифрованному "
                    "LDAP (порт 389) без обязательного LDAP Signing / LDAPS, что создаёт риск NTLM Relay."
                ),
                remediation=(
                    "Включить обязательную подпись LDAP через GPO: "
                    "Domain controller: LDAP server signing requirements = Require signing "
                    "и перевести клиенты на LDAPS (порт 636)."
                ),
                category="network",
            )
        )


def _audit_krbtgt_age(conn, search_base: str, result, Finding):
    try:
        conn.search(
            search_base=search_base,
            search_filter="(&(objectClass=user)(sAMAccountName=krbtgt))",
            search_scope=SUBTREE,
            attributes=["sAMAccountName", "pwdLastSet"],
        )
        if not conn.entries:
            return
        pwd_last_set = _first_val(conn.entries[0].entry_attributes_as_dict, "pwdLastSet")
        if not isinstance(pwd_last_set, datetime):
            return
        if pwd_last_set.tzinfo is None:
            pwd_last_set = pwd_last_set.replace(tzinfo=timezone.utc)
        age_days = (datetime.now(timezone.utc) - pwd_last_set).days
        if age_days > 180:
            result.add_finding(
                Finding(
                    username="krbtgt",
                    display_name=f"krbtgt (возраст пароля: {age_days} дн.)",
                    status="vulnerable",
                    vulnerability="Stale KRBTGT Password > 180 Days (T1558.001)",
                    severity="medium",
                    description=(
                        f"Пароль сервисной учётной записи Kerberos (krbtgt) не обновлялся {age_days} дней "
                        "(рекомендуемый интервал ротации — не реже 180 дней)."
                    ),
                    remediation=(
                        "Выполнить двойную ротацию пароля krbtgt с интервалом не менее 10 часов "
                        "(официальный скрипт Microsoft Reset-KrbTgt-Password-For-RWDCs-And-RODCs.ps1)."
                    ),
                    category="account",
                )
            )
        else:
            result.add_finding(
                Finding(
                    username="krbtgt",
                    display_name=f"krbtgt (возраст пароля: {age_days} дн.)",
                    status="safe",
                    vulnerability=None,
                    severity="none",
                    description=f"Пароль krbtgt обновлялся {age_days} дн. назад (в пределах нормы <= 180 дн.).",
                    remediation="Продолжать плановую ротацию раз в 180 дней.",
                    category="account",
                )
            )
    except Exception as exc:
        log.debug("krbtgt audit skipped: %s", exc)


def _audit_laps_coverage(conn, search_base: str, result, Finding):
    try:
        conn.search(
            search_base=search_base,
            search_filter="(objectClass=computer)",
            search_scope=SUBTREE,
            attributes=[
                "sAMAccountName",
                "dNSHostName",
                "userAccountControl",
                "ms-Mcs-AdmPwdExpirationTime",
                "msLAPS-PasswordExpirationTime",
            ],
        )
        workstations = 0
        laps_enabled = 0
        for entry in conn.entries:
            attrs = entry.entry_attributes_as_dict
            uac = int(_first_val(attrs, "userAccountControl", 0) or 0)
            if uac & 0x2000:  # Пропускаем контроллеры домена
                continue
            workstations += 1
            has_legacy = bool(_first_val(attrs, "ms-Mcs-AdmPwdExpirationTime"))
            has_win_laps = bool(_first_val(attrs, "msLAPS-PasswordExpirationTime"))
            if has_legacy or has_win_laps:
                laps_enabled += 1

        if workstations == 0:
            return

        if laps_enabled < workstations:
            result.add_finding(
                Finding(
                    username="Workstations",
                    display_name=f"LAPS Coverage ({laps_enabled}/{workstations})",
                    status="vulnerable",
                    vulnerability="LAPS Not Deployed on Workstations (T1021.002)",
                    severity="medium",
                    description=(
                        f"Решение Windows LAPS обнаружено только на {laps_enabled} из {workstations} "
                        "рабочих станций домена. Одинаковые локальные пароли администратора повышают риск Lateral Movement."
                    ),
                    remediation=(
                        "Развернуть встроенный Windows LAPS через GPO "
                        "(Computer Configuration -> Policies -> Administrative Templates -> System -> LAPS)."
                    ),
                    category="policy",
                )
            )
        else:
            result.add_finding(
                Finding(
                    username="Workstations",
                    display_name=f"LAPS Coverage ({laps_enabled}/{workstations})",
                    status="safe",
                    vulnerability=None,
                    severity="none",
                    description=f"LAPS активен на всех обнаруженных рабочих станциях ({laps_enabled}/{workstations}).",
                    remediation="Регулярно проверять ротацию паролей LAPS.",
                    category="policy",
                )
            )
    except Exception as exc:
        log.debug("LAPS audit skipped: %s", exc)


def _audit_adcs_templates(conn, search_base: str, result, Finding):
    """Пассивный read-only аудит шаблонов сертификатов ADCS (ESC1 / ESC2)."""
    config_base = f"CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,{search_base}"
    try:
        ok = conn.search(
            search_base=config_base,
            search_filter="(objectClass=pKICertificateTemplate)",
            search_scope=SUBTREE,
            attributes=[
                "cn",
                "displayName",
                "msPKI-Certificate-Name-Flag",
                "msPKI-Enrollment-Flag",
                "msPKI-RA-Signature",
                "pKIExtendedKeyUsage",
            ],
        )
        if not ok or not conn.entries:
            return

        vulnerable_templates = 0
        for entry in conn.entries:
            attrs = entry.entry_attributes_as_dict
            cn = str(_first_val(attrs, "cn", "unknown"))
            name_flag = int(_first_val(attrs, "msPKI-Certificate-Name-Flag", 0) or 0)
            enroll_flag = int(_first_val(attrs, "msPKI-Enrollment-Flag", 0) or 0)
            ra_sig = int(_first_val(attrs, "msPKI-RA-Signature", 0) or 0)
            ekus = set(_as_list(attrs, "pKIExtendedKeyUsage"))

            enrollee_supplies_subject = bool(name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
            manager_approval = bool(enroll_flag & CT_FLAG_PEND_ALL_REQUESTS)
            allows_auth = (not ekus) or bool(ekus & AUTH_EKUS)

            if enrollee_supplies_subject and allows_auth and not manager_approval and ra_sig == 0:
                vulnerable_templates += 1
                result.add_finding(
                    Finding(
                        username=f"ADCS:{cn}",
                        display_name=f"ADCS Template '{cn}'",
                        status="vulnerable",
                        vulnerability="ADCS Misconfigured Template (ESC1 Risk / T1649)",
                        severity="critical",
                        description=(
                            f"Шаблон сертификата '{cn}' разрешает заявителю указывать произвольный SAN "
                            "(ENROLLEE_SUPPLIES_SUBJECT) для клиентской аутентификации без одобрения менеджера CA."
                        ),
                        remediation=(
                            f"В оснастке certtmpl.msc для шаблона '{cn}' отключить 'Supply in the request' "
                            "или включить 'CA certificate manager approval' и ограничить права Enroll."
                        ),
                        category="policy",
                    )
                )

        if vulnerable_templates == 0:
            result.add_finding(
                Finding(
                    username="ADCS",
                    display_name=f"ADCS Templates ({len(conn.entries)} проверено)",
                    status="safe",
                    vulnerability=None,
                    severity="none",
                    description=f"Проверено {len(conn.entries)} шаблонов ADCS: критичных конфигураций ESC1 не выявлено.",
                    remediation="Поддерживать контроль прав Enroll на шаблонах сертификатов.",
                    category="policy",
                )
            )
    except Exception as exc:
        log.debug("ADCS audit skipped (ADCS may not be installed): %s", exc)


def _audit_acl_edges_from_graph(result, Finding):
    payload = getattr(result, "graph_payload", None)
    if not payload:
        return
    nodes_by_id = {n["id"]: n for n in payload.get("nodes", [])}
    seen = set()
    for edge in payload.get("edges", []):
        rel = edge.get("relation")
        if rel not in ACL_RELATION_META:
            continue
        src = nodes_by_id.get(edge.get("from"), {})
        dst = nodes_by_id.get(edge.get("to"), {})
        if src.get("isTierZero"):
            continue
        key = (src.get("label"), rel, dst.get("label"))
        if key in seen:
            continue
        seen.add(key)
        sev, title, mitre = ACL_RELATION_META[rel]
        result.add_finding(
            Finding(
                username=src.get("label", edge.get("from", "")),
                display_name=f"{src.get('label')} -> {dst.get('label')}",
                status="vulnerable",
                vulnerability=f"{title} ({mitre})",
                severity=sev,
                description=(
                    f"Непривилегированный субъект '{src.get('label')}' обладает правом {rel} "
                    f"на объект '{dst.get('label')}' (Tier Zero: {bool(dst.get('isTierZero'))})."
                ),
                remediation=(
                    f"Удалить избыточное право {rel} для '{src.get('label')}' в ACL объекта '{dst.get('label')}' "
                    "через Active Directory Users and Computers (вкладка Security) или dsacls."
                ),
                category="account",
            )
        )


def run_advanced_audits(conn, cfg, dc_ip: str, result, Finding):
    """Запускает набор безопасных read-only проверок AD (MAQ, LDAP Signing, krbtgt, LAPS, ADCS, ACL)."""
    _audit_machine_account_quota(conn, cfg.search_base, result, Finding)
    _audit_ldap_signing(cfg, dc_ip, result, Finding)
    _audit_krbtgt_age(conn, cfg.search_base, result, Finding)
    _audit_laps_coverage(conn, cfg.search_base, result, Finding)
    _audit_adcs_templates(conn, cfg.search_base, result, Finding)
    _audit_acl_edges_from_graph(result, Finding)
