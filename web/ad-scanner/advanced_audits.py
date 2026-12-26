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
    """Пассивная проверка SMB Signing по TCP 445 (без эксплуатации)."""
    import socket
    if not dc_ip:
        return
    try:
        with socket.create_connection((dc_ip, 445), timeout=2) as s:
            # SMB2 Negotiate (минимальная проверка доступности порта/сервиса)
            s.settimeout(2)
            req = bytes.fromhex(
                "00000064fe534d42400000000000000000000000"
                "0000000000000000000000000000000000000000"
                "2400010002021002000000000000000000000000"
                "0000000000000000000000000000000000000000"
            )
            s.sendall(req)
            resp = s.recv(256)
            if len(resp) >= 72 and resp[4:8] == b"\xfeSMB":
                flags = resp[44]
                signing_required = bool(flags & 0x02)
                if not signing_required:
                    result.add_finding(
                        Finding(
                            username=dc_ip,
                            display_name=f"SMB Signing ({dc_ip}:445)",
                            status="vulnerable",
                            vulnerability="SMB Signing Not Required (T1557.001)",
                            severity="high",
                            description=f"Хост {dc_ip} отвечает по SMB2 без обязательного SMB Signing (риск NTLM Relay).",
                            remediation="Включить GPO: Microsoft network server: Digitally sign communications (always) = Enabled.",
                            category="network",
                        )
                    )
    except Exception:
        return


def _audit_sysvol_cpassword_passive(cfg, dc_ip: str, result, Finding):
    """Пассивный поиск устаревших cpassword в XML-файлах SYSVOL (если смонтировано или доступно)."""
    import re
    sysvol_candidates = [
        Path("/mnt/sysvol") / cfg.domain / "Policies",
        Path("/var/lib/adscan/sysvol") / cfg.domain / "Policies",
    ]
    pat = re.compile(r"cpassword\s*=\s*["'][^"']+["']", re.IGNORECASE)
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
