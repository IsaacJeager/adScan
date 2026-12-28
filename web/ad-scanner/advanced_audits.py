from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from ldap3 import BASE, SUBTREE

log = logging.getLogger("ad-scanner.advanced")

DATA_DIR = Path(__file__).resolve().parents[2] / "data"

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
    "FORCE_CHANGE_PASSWORD": ("high", "Excessive ACL: ForceChangePassword", "T1098"),
    "ADD_MEMBER": ("high", "Excessive ACL: AddMember", "T1098"),
    "ADD_KEY_CREDENTIAL_LINK": ("high", "Shadow Credentials ACL", "T1098"),
    "ALLOWED_TO_ACT": ("high", "RBCD AllowedToAct Configured", "T1558"),
    "GPO_ABUSE": ("high", "Writable Linked GPO", "T1484.001"),
}

EOL_OS_PATTERNS = (
    "windows xp",
    "windows vista",
    "windows 7",
    "windows 8",
    "server 2003",
    "server 2008",
    "server 2012",
)

PRIVILEGED_GROUP_NAMES = {
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "account operators",
    "backup operators",
    "server operators",
    "print operators",
    "domain controllers",
    "read-only domain controllers",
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


def _to_utc_dt(val: Any) -> datetime | None:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    return None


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
        pwd_last_set = _to_utc_dt(_first_val(conn.entries[0].entry_attributes_as_dict, "pwdLastSet"))
        if not pwd_last_set:
            return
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
                        "(скрипт Microsoft Reset-KrbTgt-Password-For-RWDCs-And-RODCs.ps1)."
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


def _audit_laps_and_os_inventory(conn, search_base: str, domain: str, result, Finding):
    """Собирает инвентарь компьютеров/ОС (сохраняет в data/latest_inventory.json), проверяет LAPS и EOL ОС."""
    try:
        conn.search(
            search_base=search_base,
            search_filter="(objectClass=computer)",
            search_scope=SUBTREE,
            attributes=["*"],
        )
        workstations = 0
        laps_enabled = 0
        inventory_hosts: List[Dict[str, Any]] = []
        eol_hosts: List[str] = []

        for entry in conn.entries:
            attrs = entry.entry_attributes_as_dict
            sam = str(_first_val(attrs, "sAMAccountName", "")).rstrip("$")
            dns = str(_first_val(attrs, "dNSHostName", "") or sam)
            os_name = str(_first_val(attrs, "operatingSystem", "Unknown OS"))
            os_ver = str(_first_val(attrs, "operatingSystemVersion", ""))
            uac = int(_first_val(attrs, "userAccountControl", 0) or 0)
            enabled = not bool(uac & 0x0002)
            is_dc = bool(uac & 0x2000)
            last_logon = _to_utc_dt(_first_val(attrs, "lastLogonTimestamp"))
            has_laps = bool(_first_val(attrs, "ms-Mcs-AdmPwdExpirationTime")) or bool(
                _first_val(attrs, "msLAPS-PasswordExpirationTime")
            )

            role = "Domain Controller" if is_dc else ("Server" if "server" in os_name.lower() else "Workstation")
            is_eol = any(pat in os_name.lower() for pat in EOL_OS_PATTERNS)

            inventory_hosts.append(
                {
                    "hostname": dns,
                    "sam": sam,
                    "role": role,
                    "os": os_name,
                    "os_version": os_ver,
                    "enabled": enabled,
                    "laps": has_laps,
                    "is_eol": is_eol,
                    "last_logon": last_logon.strftime("%Y-%m-%d %H:%M UTC") if last_logon else "N/A",
                }
            )

            if is_eol and enabled:
                eol_hosts.append(f"{dns} ({os_name})")
                result.add_finding(
                    Finding(
                        username=dns,
                        display_name=f"{dns} — {os_name}",
                        status="vulnerable",
                        vulnerability="Unsupported / EOL Operating System (T1210)",
                        severity="high",
                        description=(
                            f"Хост {dns} работает под управлением устаревшей ОС ({os_name} {os_ver}), "
                            "не получающей обновлений безопасности (CIS Benchmark / NIST SI-2)."
                        ),
                        remediation="Запланировать обновление ОС до поддерживаемой версии Windows 10/11 или Windows Server 2019/2022.",
                        category="network",
                    )
                )

            if not is_dc:
                workstations += 1
                if has_laps:
                    laps_enabled += 1

        # Сохраняем инвентарь для UI и отчёта
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            (DATA_DIR / "latest_inventory.json").write_text(
                json.dumps(
                    {
                        "generated_at": datetime.now(timezone.utc).isoformat(),
                        "domain": domain,
                        "total_hosts": len(inventory_hosts),
                        "eol_count": len(eol_hosts),
                        "hosts": inventory_hosts,
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
                encoding="utf-8",
            )
        except Exception as save_err:
            log.debug("Could not save latest_inventory.json: %s", save_err)

        if workstations > 0:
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
        log.debug("LAPS/OS inventory audit skipped: %s", exc)


def _audit_kerberos_encryption(conn, search_base: str, result, Finding):
    """Ищет активные учётные записи с устаревшим шифрованием Kerberos (DES или только RC4)."""
    try:
        conn.search(
            search_base=search_base,
            search_filter="(&(objectClass=user)(!(objectClass=computer))(msDS-SupportedEncryptionTypes=*))",
            search_scope=SUBTREE,
            attributes=["sAMAccountName", "userAccountControl", "msDS-SupportedEncryptionTypes"],
        )
        for entry in conn.entries:
            attrs = entry.entry_attributes_as_dict
            sam = str(_first_val(attrs, "sAMAccountName", ""))
            uac = int(_first_val(attrs, "userAccountControl", 0) or 0)
            if uac & 0x0002:  # disabled
                continue
            enc = int(_first_val(attrs, "msDS-SupportedEncryptionTypes", 0) or 0)
            if enc == 0:
                continue
            has_des = bool(enc & 0x03)
            only_rc4 = bool(enc & 0x04) and not bool(enc & 0x18)
            if has_des or only_rc4:
                algo = "DES" if has_des else "RC4-only (без AES)"
                result.add_finding(
                    Finding(
                        username=sam,
                        display_name=f"{sam} (Kerberos: {algo})",
                        status="vulnerable",
                        vulnerability="Weak Kerberos Encryption Types (T1558)",
                        severity="medium",
                        description=(
                            f"Учётная запись '{sam}' разрешает устаревшее шифрование Kerberos ({algo}, "
                            f"msDS-SupportedEncryptionTypes={enc}), что ускоряет оффлайн-подбор билетов."
                        ),
                        remediation=(
                            f"Включить AES-128/AES-256: Set-ADUser -Identity '{sam}' "
                            "-KerberosEncryptionType AES128,AES256"
                        ),
                        category="account",
                    )
                )
    except Exception as exc:
        log.debug("Kerberos encryption audit skipped: %s", exc)


def _audit_orphaned_admincount(conn, search_base: str, result, Finding):
    """Ищет активных пользователей с adminCount=1, не входящих в привилегированные группы."""
    try:
        conn.search(
            search_base=search_base,
            search_filter="(&(objectClass=user)(!(objectClass=computer))(adminCount=1))",
            search_scope=SUBTREE,
            attributes=["sAMAccountName", "userAccountControl", "memberOf"],
        )
        for entry in conn.entries:
            attrs = entry.entry_attributes_as_dict
            sam = str(_first_val(attrs, "sAMAccountName", ""))
            uac = int(_first_val(attrs, "userAccountControl", 0) or 0)
            if (uac & 0x0002) or sam.lower() in {"administrator", "krbtgt"}:
                continue
            groups = [g.split(",")[0].replace("CN=", "").replace("cn=", "").lower() for g in _as_list(attrs, "memberOf")]
            if not any(g in PRIVILEGED_GROUP_NAMES for g in groups):
                result.add_finding(
                    Finding(
                        username=sam,
                        display_name=f"{sam} (adminCount=1)",
                        status="vulnerable",
                        vulnerability="Orphaned adminCount=1 / AdminSDHolder Residue (T1098)",
                        severity="medium",
                        description=(
                            f"Учётная запись '{sam}' имеет атрибут adminCount=1, но не состоит в защищённых группах. "
                            "Наследование ACL отключено процессом AdminSDHolder (возможные скрытые права)."
                        ),
                        remediation=(
                            f"Проверить права и очистить атрибут: Set-ADUser -Identity '{sam}' -Clear adminCount "
                            "и включить наследование ACL в ADUC."
                        ),
                        category="account",
                    )
                )
    except Exception as exc:
        log.debug("Orphaned adminCount audit skipped: %s", exc)


def _audit_stale_accounts(conn, search_base: str, result, Finding):
    """Ищет активные учётные записи пользователей без входа более 90 дней."""
    try:
        conn.search(
            search_base=search_base,
            search_filter="(&(objectClass=user)(!(objectClass=computer))(lastLogonTimestamp=*))",
            search_scope=SUBTREE,
            attributes=["sAMAccountName", "userAccountControl", "lastLogonTimestamp"],
        )
        now = datetime.now(timezone.utc)
        for entry in conn.entries:
            attrs = entry.entry_attributes_as_dict
            sam = str(_first_val(attrs, "sAMAccountName", ""))
            uac = int(_first_val(attrs, "userAccountControl", 0) or 0)
            if (uac & 0x0002) or sam.lower() in {"krbtgt", "guest"}:
                continue
            last_logon = _to_utc_dt(_first_val(attrs, "lastLogonTimestamp"))
            if not last_logon:
                continue
            days = (now - last_logon).days
            if days > 90:
                result.add_finding(
                    Finding(
                        username=sam,
                        display_name=f"{sam} (неактивен {days} дн.)",
                        status="vulnerable",
                        vulnerability="Stale Active User Account > 90 Days (T1078)",
                        severity="medium",
                        description=(
                            f"Активная учётная запись '{sam}' не использовалась {days} дней, "
                            "что увеличивает поверхность атаки (CIS 1.1 / NIST AC-2)."
                        ),
                        remediation=f"Отключить неиспользуемую учётку: Disable-ADAccount -Identity '{sam}'",
                        category="account",
                    )
                )
    except Exception as exc:
        log.debug("Stale accounts audit skipped: %s", exc)


def _audit_sensitive_groups(conn, search_base: str, result, Finding):
    """Проверяет состав чувствительных групп (DnsAdmins, Pre-Windows 2000, Backup/Print/Server Operators)."""
    watched = {
        "DnsAdmins": ("high", "Члены DnsAdmins могут загружать произвольные DLL на контроллере домена (T1078.002)."),
        "Pre-Windows 2000 Compatible Access": ("medium", "Расширяет права чтения каталога AD (риск перечисления объектов, T1087.002)."),
        "Backup Operators": ("high", "Позволяет читать NTDS.dit и резервные копии реестра SAM/SYSTEM (T1003.003)."),
        "Print Operators": ("medium", "Позволяет загружать драйверы на контроллере домена (T1078.002)."),
        "Server Operators": ("high", "Позволяет управлять службами контроллера домена (T1543.003)."),
    }
    try:
        for grp_name, (sev, desc) in watched.items():
            conn.search(
                search_base=search_base,
                search_filter=f"(&(objectClass=group)(cn={grp_name}))",
                search_scope=SUBTREE,
                attributes=["cn", "member"],
            )
            if not conn.entries:
                continue
            members = _as_list(conn.entries[0].entry_attributes_as_dict, "member")
            if not members:
                continue
            member_names = [m.split(",")[0].replace("CN=", "").replace("cn=", "") for m in members]
            # Для Pre-Windows 2000 опасны Authenticated Users (S-1-5-11) / Everyone (S-1-1-0) / Anonymous
            if grp_name == "Pre-Windows 2000 Compatible Access":
                risky = [m for m in member_names if any(k in m.lower() for k in ("s-1-5-11", "s-1-1-0", "s-1-5-7", "authenticated", "everyone", "anonymous"))]
                if not risky:
                    continue
                member_names = risky
            result.add_finding(
                Finding(
                    username=grp_name,
                    display_name=f"{grp_name} ({len(member_names)} участн.)",
                    status="vulnerable",
                    vulnerability=f"Sensitive Group Has Members: {grp_name} (T1078.002)",
                    severity=sev,
                    description=f"{desc} Текущие участники: {', '.join(member_names[:5])}.",
                    remediation=f"Провести ревизию состава группы: Get-ADGroupMember -Identity '{grp_name}' и удалить лишних участников.",
                    category="account",
                )
            )
    except Exception as exc:
        log.debug("Sensitive groups audit skipped: %s", exc)


def _audit_adcs_templates(conn, search_base: str, result, Finding):
    """Пассивный read-only аудит шаблонов сертификатов AD CS (ESC1, ESC2, ESC3, ESC4, ESC9, ESC15)."""
    from graph.adcs_assessor import assess_adcs_templates, save_adcs_assessment

    try:
        assessment = assess_adcs_templates(conn, search_base)
        save_adcs_assessment(assessment)

        summary = assessment.get("summary", {})
        findings = assessment.get("findings", [])

        for f in findings:
            tpl = f["template_name"]
            check_id = f["check_id"]
            sev = str(f.get("severity", "HIGH")).lower()
            cas = ", ".join(f.get("evidence", {}).get("published_cas") or ["AD CS"])
            result.add_finding(
                Finding(
                    username=f"ADCS:{tpl}",
                    display_name=f"ADCS Template '{tpl}' ({cas})",
                    status="vulnerable",
                    vulnerability=f"{check_id}: ADCS Misconfigured Template (T1649)",
                    severity=sev,
                    description=" ".join(f.get("findings", [])),
                    remediation=" ".join(f.get("recommendations", [])),
                    category="policy",
                )
            )

        if not findings and summary.get("total_templates", 0) > 0:
            checked_pub = summary.get("published_templates", 0)
            result.add_finding(
                Finding(
                    username="ADCS",
                    display_name=f"ADCS Templates ({checked_pub} опубликовано)",
                    status="safe",
                    vulnerability=None,
                    severity="none",
                    description=(
                        f"Проверено {checked_pub} опубликованных шаблонов AD CS "
                        "(ESC1, ESC2, ESC3, ESC4, ESC9, ESC15): уязвимых конфигураций не выявлено."
                    ),
                    remediation="Поддерживать контроль прав Enroll и настроек Subject Name / EKU на шаблонах.",
                    category="policy",
                )
            )
    except Exception as exc:
        log.debug("ADCS audit skipped: %s", exc)



def _audit_adcs_esc8_http(dc_ip: str, result, Finding):
    """Пассивная проверка доступности HTTP Web Enrollment (/certsrv/) — риск ADCS ESC8."""
    if not dc_ip:
        return
    url = f"http://{dc_ip}/certsrv/"
    try:
        req = urllib.request.Request(url, method="HEAD")
        with urllib.request.urlopen(req, timeout=2) as resp:
            status = resp.status
    except urllib.error.HTTPError as http_err:
        status = http_err.code
    except Exception:
        return

    if status in (200, 401):
        result.add_finding(
            Finding(
                username=dc_ip,
                display_name=f"ADCS Web Enrollment ({url})",
                status="vulnerable",
                vulnerability="ADCS HTTP Web Enrollment Exposed (ESC8 Risk / T1649)",
                severity="high",
                description=(
                    f"Служба веб-регистрации сертификатов доступна по незашифрованному HTTP ({url}, код {status}), "
                    "что создаёт риск атак NTLM Relay на центр сертификации (ESC8)."
                ),
                remediation="Отключить HTTP Web Enrollment в IIS или включить обязательный HTTPS + Extended Protection for Authentication (EPA).",
                category="network",
            )
        )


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
                    "через ADUC (вкладка Security) или dsacls."
                ),
                category="account",
            )
        )



def _audit_smb_signing_passive(dc_ip: str, result, Finding):
    """Пассивная проверка SMB Signing по TCP 445 через единый анализатор network_discovery.check_smb_signing."""
    if not dc_ip:
        return
    try:
        from network_discovery import check_smb_signing
        info = check_smb_signing(dc_ip)
    except Exception:
        return
    if info.get("reachable") and info.get("vulnerable_to_relay"):
        result.add_finding(
            Finding(
                username=f"SMB@{dc_ip}",
                display_name=f"SMB Signing ({dc_ip}:445)",
                status="vulnerable",
                vulnerability="SMB Signing Not Required (T1557.001)",
                severity="high",
                description=(
                    f"Хост {dc_ip} отвечает по SMB2 без обязательного SMB Signing "
                    f"(signing_enabled={info.get('signing_enabled')}, required=False), риск NTLM Relay (MITRE ATT&CK T1557.001)."
                ),
                remediation="Включить GPO: Microsoft network server: Digitally sign communications (always) = Enabled.",
                category="network",
            )
        )


def _audit_sysvol_cpassword_passive(cfg, dc_ip: str, result, Finding):
    """Пассивный поиск устаревших cpassword в XML-файлах SYSVOL (если смонтировано или доступно)."""
    import re
    sysvol_candidates = [
        Path("/mnt/sysvol") / cfg.domain / "Policies",
        Path("/var/lib/adscan/sysvol") / cfg.domain / "Policies",
    ]
    pat = re.compile(r'''cpassword\s*=\s*["'][^"']+["']''', re.IGNORECASE)
    for base in sysvol_candidates:
        if not base.exists():
            continue
        for xml_file in base.rglob("*.xml"):
            try:
                content = xml_file.read_text(encoding="utf-8", errors="ignore")
                if pat.search(content):
                    result.add_finding(
                        Finding(
                            username=xml_file.name,
                            display_name=f"SYSVOL cpassword ({xml_file.parent.name})",
                            status="vulnerable",
                            vulnerability="GPP cpassword Found in SYSVOL (T1552.006)",
                            severity="critical",
                            description=f"В файле политик {xml_file} найден атрибут cpassword.",
                            remediation="Удалить XML с cpassword, сменить пароль учётной записи и перейти на LAPS/gMSA.",
                            category="policy",
                        )
                    )
            except Exception:
                continue

def run_advanced_audits(conn, cfg, dc_ip: str, result, Finding):
    """Запускает полный набор безопасных read-only проверок гигиены и инвентаризации AD."""
    _audit_machine_account_quota(conn, cfg.search_base, result, Finding)
    _audit_ldap_signing(cfg, dc_ip, result, Finding)
    _audit_krbtgt_age(conn, cfg.search_base, result, Finding)
    _audit_laps_and_os_inventory(conn, cfg.search_base, cfg.domain, result, Finding)
    _audit_kerberos_encryption(conn, cfg.search_base, result, Finding)
    _audit_orphaned_admincount(conn, cfg.search_base, result, Finding)
    _audit_stale_accounts(conn, cfg.search_base, result, Finding)
    _audit_sensitive_groups(conn, cfg.search_base, result, Finding)
    _audit_adcs_templates(conn, cfg.search_base, result, Finding)
    _audit_adcs_esc8_http(dc_ip, result, Finding)
    _audit_smb_signing_passive(dc_ip, result, Finding)
    _audit_sysvol_cpassword_passive(cfg, dc_ip, result, Finding)
    _audit_acl_edges_from_graph(result, Finding)


def _audit_ldaps_availability_passive(cfg, dc_ip: str, result, Finding):
    """Пассивная проверка доступности защищённого канала LDAPS (TCP 636 / TLS) на DC."""
    import socket
    import ssl

    if not dc_ip:
        return

    ldaps_ok = False
    ldaps_err = ""
    tls_version = ""
    cipher_name = ""
    cert_days_left: Optional[int] = None
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((dc_ip, 636), timeout=2) as sock:
            with ctx.wrap_socket(sock, server_hostname=dc_ip) as ssock:
                cipher = ssock.cipher()
                tls_version = ssock.version() or ""
                cipher_name = cipher[0] if cipher else "TLS"
                der_cert = ssock.getpeercert(binary_form=True)
                if der_cert:
                    try:
                        from cryptography import x509
                        cert = x509.load_der_x509_certificate(der_cert)
                        exp = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
                        cert_days_left = (exp - datetime.now(timezone.utc)).days
                    except Exception:
                        cert_days_left = None
                ldaps_ok = True
    except Exception as exc:
        ldaps_err = str(exc)

    if ldaps_ok:
        weak_tls = tls_version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
        cert_expired = cert_days_left is not None and cert_days_left < 0
        cert_expiring_soon = cert_days_left is not None and 0 <= cert_days_left <= 30

        if weak_tls or cert_expired:
            issues = []
            if weak_tls:
                issues.append(f"устаревший протокол {tls_version}")
            if cert_expired:
                issues.append(f"просроченный сертификат ({cert_days_left} дн.)")
            result.add_finding(
                Finding(
                    username=f"LDAPS@{dc_ip}",
                    display_name=f"Небезопасная конфигурация LDAPS ({dc_ip}:636)",
                    status="vulnerable",
                    vulnerability="Weak LDAPS TLS/Certificate Configuration (T1557)",
                    severity="high",
                    description=(
                        f"На контроллере домена {dc_ip} порт LDAPS (636) открыт, но обнаружены проблемы: "
                        f"{', '.join(issues)} (MITRE ATT&CK T1557). "
                        f"Evidence: protocol={tls_version}, cipher={cipher_name}, cert_days_left={cert_days_left}."
                    ),
                    remediation="Отключить TLS 1.0/1.1 через Schannel (IISCrypto/GPO), использовать TLS 1.2/1.3 и перевыпустить сертификат контроллера домена.",
                    category="network",
                )
            )
        elif cert_expiring_soon:
            result.add_finding(
                Finding(
                    username=f"LDAPS@{dc_ip}",
                    display_name=f"Сертификат LDAPS истекает ({dc_ip}:636)",
                    status="vulnerable",
                    vulnerability="LDAPS Certificate Expiring Soon (CIS Baseline)",
                    severity="medium",
                    description=(
                        f"Сертификат LDAPS на {dc_ip} истекает через {cert_days_left} дн. "
                        f"Evidence: protocol={tls_version}, cipher={cipher_name}, cert_days_left={cert_days_left}."
                    ),
                    remediation="Выполнить ротацию/автопродление сертификата контроллера домена в AD CS.",
                    category="network",
                )
            )
        else:
            cert_note = f", сертификат действителен ещё {cert_days_left} дн." if cert_days_left is not None else ""
            result.add_finding(
                Finding(
                    username=f"LDAPS@{dc_ip}",
                    display_name=f"Защищённый канал LDAPS ({dc_ip}:636)",
                    status="safe",
                    vulnerability=None,
                    severity="none",
                    description=(
                        f"Контроллер домена {dc_ip} поддерживает защищённое подключение LDAPS (порт 636, "
                        f"протокол: {tls_version or 'TLS'}, шифр: {cipher_name}{cert_note}). "
                        f"Evidence: TLS handshake on {dc_ip}:636 succeeded."
                    ),
                    remediation="Поддерживать обязательное использование LDAPS/LDAP Signing и регулярную ротацию сертификата DC.",
                    category="network",
                )
            )
    else:
        result.add_finding(
            Finding(
                username=f"LDAPS@{dc_ip}",
                display_name=f"Отсутствует LDAPS ({dc_ip}:636)",
                status="vulnerable",
                vulnerability="LDAPS Not Available (Plaintext LDAP Exposure / T1557)",
                severity="medium",
                description=(
                    f"Контроллер домена {dc_ip} не принимает TLS-подключения по LDAPS (порт 636 недоступен), "
                    f"что вынуждает клиентов использовать незашифрованный LDAP (порт 389) и повышает риск "
                    f"перехвата/NTLM Relay (MITRE ATT&CK T1557). Evidence: TCP/TLS 636 error: {ldaps_err}."
                ),
                remediation=(
                    "Развернуть сертификат контроллера домена (Kerberos Authentication / Domain Controller template) "
                    "для включения LDAPS (636/tcp) и включить GPO: Domain controller: LDAP server signing requirements = Require signing."
                ),
                category="network",
            )
        )


def _build_dns_axfr_query(domain: str) -> bytes:
    """Формирует минимальный DNS-запрос типа AXFR (QTYPE=252, QCLASS=IN) по TCP (RFC 1035)."""
    import struct

    tx_id = 0x4144
    flags = 0x0000
    header = struct.pack("!HHHHHH", tx_id, flags, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii", errors="ignore")
        for label in domain.strip(".").split(".")
        if label
    ) + b"\x00"
    question = qname + struct.pack("!HH", 252, 1)  # QTYPE=AXFR (252), QCLASS=IN (1)
    payload = header + question
    return struct.pack("!H", len(payload)) + payload


def _audit_dns_axfr_passive(domain: str, dc_ip: str, result, Finding):
    """Read-only проверка конфигурации DNS Zone Transfer (AXFR) на TCP 53 (анализ RCODE)."""
    import socket
    import struct

    if not dc_ip or not domain or "." not in domain:
        return

    try:
        query = _build_dns_axfr_query(domain)
        with socket.create_connection((dc_ip, 53), timeout=2) as sock:
            sock.settimeout(2)
            sock.sendall(query)
            len_hdr = sock.recv(2)
            if len(len_hdr) < 2:
                return
            resp_len = struct.unpack("!H", len_hdr)[0]
            resp = sock.recv(min(resp_len, 512))
            if len(resp) < 12:
                return
            _, resp_flags, _, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
            rcode = resp_flags & 0x000F
    except Exception:
        return

    if rcode == 0 and ancount > 0:
        result.add_finding(
            Finding(
                username=f"DNS@{dc_ip}",
                display_name=f"DNS Zone Transfer ({domain})",
                status="vulnerable",
                vulnerability="Unauthorized DNS Zone Transfer (AXFR / T1590.002)",
                severity="high",
                description=(
                    f"DNS-сервер {dc_ip} разрешает неавторизованный перенос зоны (AXFR) для домена {domain}, "
                    f"раскрывая внутреннюю топологию узлов и сервисов (MITRE ATT&CK T1590.002). "
                    f"Evidence: TCP/53 AXFR RCODE=0 (NOERROR), ANCOUNT={ancount}."
                ),
                remediation=(
                    "В оснастке DNS Manager -> Properties зоны -> вкладка Zone Transfers "
                    "ограничить перенос зоны только авторизованным вторичным DNS-серверам или отключить Allow zone transfers."
                ),
                category="network",
            )
        )
    else:
        result.add_finding(
            Finding(
                username=f"DNS@{dc_ip}",
                display_name=f"DNS Zone Transfer ({domain})",
                status="safe",
                vulnerability=None,
                severity="none",
                description=(
                    f"Неавторизованный перенос DNS-зоны {domain} на {dc_ip} запрещён. "
                    f"Evidence: TCP/53 AXFR RCODE={rcode}, ANCOUNT={ancount}."
                ),
                remediation="Поддерживать запрет неавторизованного AXFR на всех DNS-серверах домена.",
                category="network",
            )
        )


def _audit_exposed_mgmt_surface_passive(discovered_hosts: List[Dict[str, Any]], dc_ip: str, result, Finding):
    """Пассивный анализ открытой поверхности удалённого управления по данным network_discovery."""
    checked_ips = set()
    for host in discovered_hosts or []:
        ip = host.get("ip")
        if not ip or ip in checked_ips:
            continue
        checked_ips.add(ip)
        ports = set(host.get("open_ports") or [])

        if 5985 in ports:
            result.add_finding(
                Finding(
                    username=f"WinRM@{ip}",
                    display_name=f"WinRM HTTP ({ip}:5985)",
                    status="vulnerable",
                    vulnerability="Unencrypted WinRM HTTP Exposed (T1021.006)",
                    severity="medium",
                    description=(
                        f"На узле {ip} открыт порт WinRM по HTTP (5985/tcp) из пользовательского сегмента, "
                        "что расширяет поверхность удалённого управления и бокового перемещения (MITRE ATT&CK T1021.006). "
                        f"Evidence: open_ports={sorted(ports)}."
                    ),
                    remediation="Ограничить доступ к WinRM (5985/5986) сетевыми правилами Windows Firewall только для административных подсетей (PAW/Tier 0) и перевести WinRM на HTTPS (5986).",
                    category="network",
                )
            )

        if ip == dc_ip and 3389 in ports:
            result.add_finding(
                Finding(
                    username=f"RDP@{ip}",
                    display_name=f"RDP на контроллере домена ({ip}:3389)",
                    status="vulnerable",
                    vulnerability="RDP Exposed on Domain Controller (T1021.001)",
                    severity="medium",
                    description=(
                        f"На контроллере домена {ip} доступен порт RDP (3389/tcp) из неавторизованного сегмента сети "
                        "(MITRE ATT&CK T1021.001). Evidence: DC open_ports contains 3389."
                    ),
                    remediation="Ограничить доступ к TCP 3389 на контроллере домена через Windows Firewall только с выделенных административных станций (PAW) и включить NLA.",
                    category="network",
                )
            )




def _audit_smbv1_passive(hosts: List[str], result, Finding):
    """Пассивная проверка поддержки устаревшего протокола SMBv1 (CIS / MS Baseline, T1210)."""
    try:
        from network_discovery import check_smbv1_enabled
    except Exception:
        return

    for ip in hosts:
        info = check_smbv1_enabled(ip)
        if not info.get("reachable"):
            continue
        if info.get("smbv1_enabled"):
            result.add_finding(
                Finding(
                    username=f"SMBv1@{ip}",
                    display_name=f"Устаревший протокол SMBv1 ({ip}:445)",
                    status="vulnerable",
                    vulnerability="Deprecated SMBv1 Protocol Enabled (T1210)",
                    severity="high",
                    description=(
                        f"Узел {ip} принимает согласование устаревшего протокола SMBv1 (диалект NT LM 0.12), "
                        "что нарушает рекомендации Microsoft Security Baseline и CIS Benchmark и повышает риск "
                        f"эксплуатации сетевых служб (MITRE ATT&CK T1210). Evidence: SMB1 Negotiate nt_status={info.get('nt_status')}."
                    ),
                    remediation="Отключить SMBv1 через PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force и удалить компонент FS-SMB1.",
                    category="network",
                )
            )
        else:
            result.add_finding(
                Finding(
                    username=f"SMBv1@{ip}",
                    display_name=f"Протокол SMBv1 отключён ({ip}:445)",
                    status="safe",
                    vulnerability=None,
                    severity="none",
                    description=f"На узле {ip} устаревший протокол SMBv1 отключён. Evidence: {info.get('nt_status')}.",
                    remediation="Поддерживать запрет SMBv1 на всех контроллерах домена и рабочих станциях.",
                    category="network",
                )
            )




def _fetch_http_passive(url: str, timeout: float = 2.0):
    """Безопасный read-only HTTP GET без редиректа авторизации и перебора паролей."""
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url, headers={"User-Agent": "adScan-Passive/2.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(65536).decode("utf-8", errors="ignore")
            return resp.status, headers, body
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        try:
            body = exc.read(65536).decode("utf-8", errors="ignore")
        except Exception:
            body = ""
        return exc.code, headers, body
    except Exception:
        return None, {}, ""


def _audit_tomcat_passive(hosts: List[str], result, Finding):
    """
    Пассивная оценка Apache Tomcat на порту 8080:
    1) Извлечение версии из корневой страницы, заголовка Server или типовой страницы 404.
    2) Проверка ветки Tomcat (<= 8 как EOL, 9.x как legacy branch, >= 10 как info).
    3) Проверка удалённой доступности /manager/html и /host-manager/html (200/401 vs 403).
    Примечание: точная проверка свежих CVE для патч-уровня требует внешней базы (например, nuclei/NVD).
    """
    import re

    ver_pat = re.compile(r"Apache Tomcat/(\d+)\.(\d+)(?:\.(\d+))?", re.IGNORECASE)

    for ip in hosts:
        base_url = f"http://{ip}:8080"
        code, headers, body = _fetch_http_passive(f"{base_url}/")
        if code is None:
            continue

        server_hdr = headers.get("server", "")
        version_match = ver_pat.search(body) or ver_pat.search(server_hdr)
        err_body = ""
        if not version_match:
            _, err_hdrs, err_body = _fetch_http_passive(f"{base_url}/adscan-version-probe")
            version_match = ver_pat.search(err_body) or ver_pat.search(err_hdrs.get("server", ""))

        is_tomcat = bool(
            version_match
            or "tomcat" in body.lower()
            or "tomcat" in err_body.lower()
            or "coyote" in server_hdr.lower()
        )

        if version_match:
            major = int(version_match.group(1))
            ver_str = version_match.group(0).split("/", 1)[1]
            if major <= 8:
                result.add_finding(
                    Finding(
                        username=f"Tomcat@{ip}",
                        display_name=f"Apache Tomcat {ver_str} ({ip}:8080)",
                        status="vulnerable",
                        vulnerability=f"Outdated / EOL Apache Tomcat {ver_str} (T1190)",
                        severity="high",
                        description=(
                            f"На узле {ip}:8080 обнаружена устаревшая ветка Apache Tomcat {ver_str} "
                            f"(major={major}), для которой обычно прекращён выпуск обновлений безопасности. "
                            f"Evidence: HTTP {code}, version={ver_str}, Server='{server_hdr}'."
                        ),
                        remediation="Обновить Apache Tomcat до актуальной поддерживаемой ветки (10.1.x / 11.0.x), скрыть версию (ErrorReportValve showServerInfo='false') и ограничить доступ к порту 8080.",
                        category="network",
                    )
                )
            elif major == 9:
                result.add_finding(
                    Finding(
                        username=f"Tomcat@{ip}",
                        display_name=f"Apache Tomcat {ver_str} ({ip}:8080)",
                        status="vulnerable",
                        vulnerability=f"Legacy Apache Tomcat Branch {ver_str} / Version Disclosure (T1592.002)",
                        severity="medium",
                        description=(
                            f"На узле {ip}:8080 доступна старая мажорная ветка Apache Tomcat {ver_str} с раскрытием точной версии "
                            f"(MITRE ATT&CK T1592.002). Ветка 9.0.x старше 10.1.x/11.0.x; для проверки конкретных CVE "
                            f"требуется сверка патч-уровня {ver_str} с актуальными бюллетенями Apache / NVD (или nuclei). "
                            f"Evidence: HTTP {code}, version={ver_str}, Server='{server_hdr}'."
                        ),
                        remediation="Спланировать переход на актуальную ветку Tomcat 10.1.x / 11.0.x, сверять патч-уровень с Apache Security Advisories, установить showServerInfo='false' в server.xml и удалить штатные приложения docs/examples.",
                        category="network",
                    )
                )
            else:
                result.add_finding(
                    Finding(
                        username=f"Tomcat@{ip}",
                        display_name=f"Apache Tomcat {ver_str} ({ip}:8080)",
                        status="safe",
                        vulnerability=None,
                        severity="info",
                        description=(
                            f"На узле {ip}:8080 обнаружен Apache Tomcat {ver_str} (современная мажорная ветка, "
                            f"но версия раскрывается в ответе HTTP). Evidence: HTTP {code}, Server='{server_hdr}'."
                        ),
                        remediation="Рекомендуется отключить вывод версии (showServerInfo='false') и регулярно проверять патч-уровень по бюллетеням Apache.",
                        category="network",
                    )
                )
        elif is_tomcat:
            result.add_finding(
                Finding(
                    username=f"Tomcat@{ip}",
                    display_name=f"Apache Tomcat ({ip}:8080)",
                    status="safe",
                    vulnerability=None,
                    severity="info",
                    description=f"На узле {ip}:8080 обнаружен Apache Tomcat; точная версия в HTTP-ответах скрыта. Evidence: HTTP {code}, Server='{server_hdr}'.",
                    remediation="Ограничить доступ к порту 8080 правилами Windows Firewall и проверять обновления локально.",
                    category="network",
                )
            )

        # Проверка удалённого доступа к панелям управления Tomcat
        if is_tomcat:
            for path in ("/manager/html", "/host-manager/html"):
                m_code, m_hdrs, m_body = _fetch_http_passive(f"{base_url}{path}")
                if m_code is None or m_code == 404:
                    continue
                if m_code == 200:
                    result.add_finding(
                        Finding(
                            username=f"TomcatManager@{ip}",
                            display_name=f"Tomcat {path} ({ip}:8080)",
                            status="vulnerable",
                            vulnerability=f"Apache Tomcat Manager Open Without Auth ({path}, T1190)",
                            severity="critical",
                            description=(
                                f"Административный интерфейс {base_url}{path} доступен удалённо без аутентификации "
                                f"(HTTP 200), что позволяет загрузить произвольный WAR-файл (RCE). Evidence: HTTP {m_code}."
                            ),
                            remediation="Удалить приложения manager/host-manager либо ограничить доступ в context.xml (RemoteAddrValve) и включить строгую аутентификацию.",
                            category="network",
                        )
                    )
                elif m_code == 401:
                    result.add_finding(
                        Finding(
                            username=f"TomcatManager@{ip}",
                            display_name=f"Tomcat {path} ({ip}:8080)",
                            status="vulnerable",
                            vulnerability=f"Exposed Apache Tomcat Manager Interface ({path}, T1190)",
                            severity="high",
                            description=(
                                f"Интерфейс управления {base_url}{path} доступен из сети с запросом аутентификации (HTTP 401, "
                                f"WWW-Authenticate: {m_hdrs.get('www-authenticate', '')}). При слабых учётных данных возможен "
                                f"удалённый деплой WAR (MITRE ATT&CK T1190). Evidence: HTTP {m_code}."
                            ),
                            remediation="Ограничить доступ к /manager и /host-manager в context.xml только с 127.0.0.1 или административных IP, либо удалить эти приложения с рабочих станций.",
                            category="network",
                        )
                    )
                elif m_code == 403 and path == "/manager/html":
                    result.add_finding(
                        Finding(
                            username=f"TomcatManager@{ip}",
                            display_name=f"Tomcat Manager защищён ({ip}:8080)",
                            status="safe",
                            vulnerability=None,
                            severity="none",
                            description=f"Доступ к {base_url}{path} из сети заблокирован (HTTP 403, вероятно RemoteAddrValve).",
                            remediation="Поддерживать ограничение доступа к панелям управления Tomcat по IP.",
                            category="network",
                        )
                    )




def _audit_service_fingerprints_passive(discovered_hosts: List[Dict[str, Any]], result, Finding):
    """Пассивная идентификация ПО/версий (CPE) и сверка с офлайн-базой data/service_advisories.json."""
    from service_fingerprint import (
        BANNER_PORTS,
        HTTP_PORTS,
        fingerprint_host_services,
        load_advisories,
        match_advisories,
    )

    advisories = load_advisories()
    relevant_ports = HTTP_PORTS | BANNER_PORTS

    for host in discovered_hosts or []:
        ip = host.get("ip")
        open_ports = [int(p) for p in (host.get("open_ports") or []) if int(p) in relevant_ports]
        if not ip or not open_ports:
            continue

        for fp in fingerprint_host_services(ip, open_ports):
            vendor = fp.get("vendor", "")
            product = fp.get("product", "")
            ver = fp.get("version", "")
            port = fp.get("port")
            cpe = fp.get("cpe", "")
            matched = match_advisories(vendor, product, ver, advisories)

            if matched:
                for adv in matched:
                    cve_id = adv.get("cve_id", "ADVISORY")
                    sev = str(adv.get("severity") or "medium").lower()
                    if sev not in {"critical", "high", "medium", "low", "info"}:
                        sev = "medium"
                    result.add_finding(
                        Finding(
                            username=f"Service@{ip}:{port}",
                            display_name=f"{vendor.title()} {product} {ver} ({ip}:{port})",
                            status="vulnerable",
                            vulnerability=f"Potential CVE {cve_id} ({product} {ver}, unverified)",
                            severity=sev,
                            description=(
                                f"Обнаружен сервис {vendor} {product} {ver} (CPE: {cpe}). "
                                f"Совпадение по номеру версии с бюллетенем {cve_id}: {adv.get('summary', '')} "
                                f"Статус проверки: version-only (unverified — возможны бэкпортированные патчи). "
                                f"Evidence: {fp.get('source')}, match='{fp.get('matched_text')}', Server='{fp.get('server_header')}'."
                            ),
                            remediation=adv.get("remediation") or "Проверить патч-уровень и обновить сервис по бюллетеню вендора.",
                            category="network",
                        )
                    )
            elif ver and not (product == "tomcat" and port == 8080):
                # Tomcat 8080 уже отражается отдельной находкой _audit_tomcat_passive
                result.add_finding(
                    Finding(
                        username=f"Service@{ip}:{port}",
                        display_name=f"{vendor.title()} {product} {ver} ({ip}:{port})",
                        status="vulnerable",
                        vulnerability=f"Service Version Disclosure ({product} {ver}, T1592.002)",
                        severity="low",
                        description=(
                            f"На узле {ip}:{port} раскрывается версия сервиса {vendor} {product} {ver} (CPE: {cpe}, "
                            f"MITRE ATT&CK T1592.002). Совпадений в локальной базе data/service_advisories.json нет. "
                            f"Evidence: {fp.get('source')}, match='{fp.get('matched_text')}', Server='{fp.get('server_header')}'."
                        ),
                        remediation="Скрыть заголовок Server/баннер версии, ограничить сетевой доступ и сверить версию с бюллетенями вендора.",
                        category="network",
                    )
                )
            elif product != "tomcat":
                result.add_finding(
                    Finding(
                        username=f"Service@{ip}:{port}",
                        display_name=f"{vendor.title()} {product} ({ip}:{port})",
                        status="safe",
                        vulnerability=None,
                        severity="info",
                        description=(
                            f"Обнаружен сервис {vendor} {product} на {ip}:{port}; точная версия скрыта. "
                            f"Evidence: {fp.get('source')}, Server='{fp.get('server_header')}'."
                        ),
                        remediation="Поддерживать актуальные обновления и ограничить доступ к порту правилами межсетевого экрана.",
                        category="network",
                    )
                )


def _audit_web_tls_and_headers_passive(discovered_hosts: List[Dict[str, Any]], result, Finding):
    """
    Пассивная проверка HTTPS TLS-протокола/сертификата (443, 8443, 7002) и базовых
    HTTP Security Headers (80, 443, 8080, 8443, 7001, 7002) без активного фаззинга.
    """
    import socket
    import ssl
    from service_fingerprint import HTTP_PORTS, HTTPS_PORTS, _fetch_http_headers_and_snippet

    for host in discovered_hosts or []:
        ip = host.get("ip")
        open_ports = sorted(set(int(p) for p in (host.get("open_ports") or [])))
        if not ip or not open_ports:
            continue

        # 1. Пассивный аудит HTTPS TLS / X.509 сертификата
        for port in [p for p in open_ports if p in HTTPS_PORTS]:
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((ip, port), timeout=2.0) as sock:
                    with ctx.wrap_socket(sock, server_hostname=ip) as ssock:
                        proto = ssock.version() or ""
                        der = ssock.getpeercert(binary_form=True)
                issues: List[str] = []
                severity = "low"
                if proto in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}:
                    issues.append(f"устаревший протокол {proto}")
                    severity = "high"

                cert_info = ""
                if der:
                    try:
                        from cryptography import x509

                        cert = x509.load_der_x509_certificate(der)
                        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
                        now_utc = datetime.now(timezone.utc)
                        if not_after < now_utc:
                            issues.append(f"просроченный сертификат (истёк {not_after.strftime('%Y-%m-%d')})")
                            if severity != "high":
                                severity = "medium"
                        if cert.issuer == cert.subject:
                            issues.append("самоподписанный сертификат")
                        cert_info = f"valid_until={not_after.strftime('%Y-%m-%d')}"
                    except Exception:
                        pass

                if issues:
                    result.add_finding(
                        Finding(
                            username=f"HTTPS@{ip}:{port}",
                            display_name=f"HTTPS TLS/Сертификат ({ip}:{port})",
                            status="vulnerable",
                            vulnerability=f"Weak HTTPS TLS / Certificate ({ip}:{port})",
                            severity=severity,
                            description=(
                                f"На веб-порту {ip}:{port} выявлены проблемы TLS/сертификата: {', '.join(issues)}. "
                                f"Evidence: protocol={proto or 'unknown'}{', ' + cert_info if cert_info else ''}."
                            ),
                            remediation="Отключить TLS 1.0/1.1, использовать TLS 1.2/1.3 и выпустить действующий сертификат от доверенного корпоративного CA.",
                            category="network",
                        )
                    )
                else:
                    result.add_finding(
                        Finding(
                            username=f"HTTPS@{ip}:{port}",
                            display_name=f"HTTPS TLS ({ip}:{port})",
                            status="safe",
                            vulnerability=None,
                            severity="none",
                            description=f"Веб-служба {ip}:{port} использует актуальный протокол {proto or 'TLS'}{' (' + cert_info + ')' if cert_info else ''}.",
                            remediation="Поддерживать своевременное обновление TLS-сертификатов.",
                            category="network",
                        )
                    )
            except Exception:
                continue

        # 2. Пассивная проверка базовых HTTP Security Headers
        for port in [p for p in open_ports if p in HTTP_PORTS]:
            scheme = "https" if port in HTTPS_PORTS else "http"
            code, headers, _ = _fetch_http_headers_and_snippet(f"{scheme}://{ip}:{port}/", timeout=2.0)
            if code is None:
                continue
            expected = ["x-frame-options", "x-content-type-options", "content-security-policy"]
            if scheme == "https":
                expected.append("strict-transport-security")
            missing = [h for h in expected if not headers.get(h)]
            if len(missing) >= 2:
                result.add_finding(
                    Finding(
                        username=f"HTTPHeaders@{ip}:{port}",
                        display_name=f"HTTP Security Headers ({ip}:{port})",
                        status="vulnerable",
                        vulnerability=f"Missing HTTP Security Headers ({ip}:{port})",
                        severity="low",
                        description=(
                            f"Веб-сервис {scheme}://{ip}:{port}/ (HTTP {code}) не возвращает базовые защитные заголовки: "
                            f"{', '.join(missing)}. Это ослабляет защиту клиентских браузеров от clickjacking/MIME-sniffing/XSS."
                        ),
                        remediation="Настроить веб-сервер (IIS/Tomcat/nginx/Apache) на отправку X-Content-Type-Options: nosniff, X-Frame-Options: SAMEORIGIN и Content-Security-Policy.",
                        category="network",
                    )
                )


def run_blackbox_passive_audits(cfg, dc_ip: str, result, Finding, domain: str = ""):
    """
    Набор пассивных (read-only) проверок конфигурации AD для режима Blackbox
    без предварительно выданных учётных данных.
    """
    target_domain = domain or getattr(cfg, "domain", "") or getattr(result, "target_domain", "")

    # 1. Пассивная проверка ADCS Web Enrollment (ESC8 HTTP) на DC и хостах с портом 80
    http_hosts = [dc_ip] if dc_ip else []
    for h in getattr(result, "discovered_hosts", []) or []:
        ip = h.get("ip")
        if ip and ip not in http_hosts and 80 in (h.get("open_ports") or []):
            http_hosts.append(ip)
    for host_ip in http_hosts:
        _audit_adcs_esc8_http(host_ip, result, Finding)

    # 2. Доступность LDAPS (636/tcp)
    _audit_ldaps_availability_passive(cfg, dc_ip, result, Finding)

    # 3. Конфигурация DNS Zone Transfer (AXFR)
    _audit_dns_axfr_passive(target_domain, dc_ip, result, Finding)

    # 4. Анализ открытых административных сервисов из discovered_hosts
    _audit_exposed_mgmt_surface_passive(getattr(result, "discovered_hosts", []) or [], dc_ip, result, Finding)

    # 5. Пассивная проверка устаревшего протокола SMBv1 на DC и обнаруженных хостах с портом 445
    smb_hosts = [h["ip"] for h in (getattr(result, "discovered_hosts", []) or []) if h.get("ip") and 445 in (h.get("open_ports") or [])]
    if dc_ip and dc_ip not in smb_hosts:
        smb_hosts.insert(0, dc_ip)
    _audit_smbv1_passive(smb_hosts, result, Finding)

    # 6. Пассивный аудит Apache Tomcat на обнаруженных хостах с открытым портом 8080
    tomcat_hosts = [h["ip"] for h in (getattr(result, "discovered_hosts", []) or []) if h.get("ip") and 8080 in (h.get("open_ports") or [])]
    if tomcat_hosts:
        _audit_tomcat_passive(tomcat_hosts, result, Finding)

    # 7. Пассивный фингерпринтинг прочих веб-/баннерных сервисов и сверка с data/service_advisories.json
    _audit_service_fingerprints_passive(getattr(result, 'discovered_hosts', []) or [], result, Finding)

    # 8. Пассивная проверка HTTPS TLS-сертификатов и базовых HTTP Security Headers
    _audit_web_tls_and_headers_passive(getattr(result, "discovered_hosts", []) or [], result, Finding)
