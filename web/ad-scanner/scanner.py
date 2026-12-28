"""
Сервис динамического сканирования и аудита безопасности Active Directory.
Полностью динамический анализ без хардкода:
1. Автоматическое определение целевого контроллера домена и параметров каталога.
2. Математический анализ флагов userAccountControl и атрибутов LDAP "на лету":
   - AS-REP Roasting: побитовое И (uac & 0x400000 / 4194304) -> DONT_REQ_PREAUTH
   - Kerberoasting: наличие зарегистрированных Service Principal Names (SPN)
   - Unconstrained Delegation: побитовое И (uac & 0x80000 / 524288) -> TRUSTED_FOR_DELEGATION
   - Constrained Delegation (Protocol Transition): побитовое И (uac & 0x1000000 / 16777216)
   - Password Not Required: побитовое И (uac & 0x0020 / 32) -> PASSWD_NOTREQD
   - Password Never Expires: побитовое И (uac & 0x10000 / 65536) -> DONT_EXPIRE_PASSWORD
   - Account Disabled: побитовое И (uac & 0x0002 / 2) -> ACCOUNTDISABLE
   - Аудит привилегированных аккаунтов (adminCount=1)
3. Неаутентифицированный аудит (RootDSE, Anonymous LDAP Query, SMB Signing).
"""
import logging
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Dict, List, Optional

from ldap3 import Server, Connection, ALL, NTLM
from ldap3.core.exceptions import (
    LDAPException,
    LDAPSocketOpenError,
    LDAPBindError,
    LDAPInvalidCredentialsResult,
    LDAPOperationsErrorResult,
    LDAPInsufficientAccessRightsResult,
)

from config import (
    TargetConfig,
    CURRENT_TARGET,
    FLAG_ACCOUNT_DISABLED,
    FLAG_DONT_REQ_PREAUTH,
    FLAG_PWD_NOT_REQD,
    FLAG_DONT_EXPIRE_PASSWORD,
    FLAG_TRUSTED_FOR_DELEGATION,
    FLAG_TRUSTED_TO_AUTH_FOR_DELEGATION,
)
from network_discovery import auto_discover_target, check_smb_signing

log = logging.getLogger("scanner")


@dataclass
class Finding:
    username: str
    display_name: str
    status: str            # "vulnerable" | "safe"
    vulnerability: Optional[str]
    severity: str          # "critical" | "high" | "medium" | "info" | "none"
    description: str
    remediation: str = ""
    category: str = "account"  # "account" | "delegation" | "network" | "policy"


@dataclass
class ScanResult:
    status: str = "ok"     # "ok" | "error"
    error: Optional[str] = None
    target_dc: str = ""
    target_domain: str = ""
    target_scope: str = ""
    scan_mode: str = "authenticated"  # "authenticated" | "unauthenticated"
    discovered_hosts: List[Dict[str, Any]] = field(default_factory=list)
    total: int = 0
    vulnerable: int = 0
    safe: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    findings: List[Finding] = field(default_factory=list)
    graph_file: Optional[str] = None
    graph_payload: Optional[Dict[str, Any]] = None
    _on_finding: Optional[Callable[[Finding], None]] = field(default=None, repr=False)

    def add_finding(self, f: Finding):
        self.findings.append(f)
        if f.status == "vulnerable":
            self.vulnerable += 1
            if f.severity == "critical":
                self.critical_count += 1
            elif f.severity == "high":
                self.high_count += 1
            elif f.severity == "medium":
                self.medium_count += 1
        elif f.status == "safe":
            self.safe += 1
        self.total = len(self.findings)
        if self._on_finding:
            try:
                self._on_finding(f)
            except Exception:
                pass

    def as_dict(self):
        return {
            "status": self.status,
            "error": self.error,
            "target_dc": self.target_dc,
            "target_domain": self.target_domain,
            "target_scope": self.target_scope,
            "scan_mode": self.scan_mode,
            "discovered_hosts": self.discovered_hosts,
            "total": self.total,
            "vulnerable": self.vulnerable,
            "safe": self.safe,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "findings": [asdict(f) for f in self.findings],
            "graph_file": self.graph_file,
        }


def _run_smb_signing_audit(result: ScanResult, hosts_to_check: List[str]):
    """Проверка требования цифровой подписи SMB Signing на целевых хостах."""
    for host in hosts_to_check:
        smb_info = check_smb_signing(host)
        if not smb_info.get("reachable"):
            continue

        if smb_info.get("vulnerable_to_relay"):
            result.add_finding(Finding(
                username=f"SMB@{host}",
                display_name=f"Служба SMB на {host}",
                status="vulnerable",
                vulnerability="SMB Signing Not Required",
                severity="high",
                description=(
                    f"На узле {host} цифровая подпись SMB (SMB Signing) не является обязательной "
                    f"(SecurityMode: enabled={smb_info.get('signing_enabled')}, required=False). "
                    "Атакующий в локальной сети может провести атаку NTLM Relay (MITRE ATT&CK T1557.001) "
                    "и перенаправить сессию аутентификации пользователя для несанкционированного доступа к ресурсам."
                ),
                remediation=(
                    "Включить обязательную подпись SMB в групповой политике: "
                    "Computer Configuration -> Windows Settings -> Security Settings -> Local Policies -> "
                    "Security Options -> 'Microsoft network server: Digitally sign communications (always)' = Enabled."
                ),
                category="network",
            ))
        else:
            result.add_finding(Finding(
                username=f"SMB@{host}",
                display_name=f"Служба SMB на {host}",
                status="safe",
                vulnerability=None,
                severity="none",
                description=f"На узле {host} требование цифровой подписи SMB активно (SMB Signing Enforced). Атаки NTLM Relay нейтрализованы.",
                remediation="Поддерживать политику обязательной подписи SMB для всех доменных систем.",
                category="network",
            ))



def _build_blackbox_graph_payload(
    cfg: TargetConfig,
    result: ScanResult,
    dc_ip: str,
    dns_hostname: str = "",
) -> Dict[str, Any]:
    """Формирует совместимый с attack_graph.v2 граф результатов Blackbox-аудита для Neo4j."""
    domain = result.target_domain or cfg.domain or "unknown.local"
    dc_label = dns_hostname or dc_ip or "DomainController"
    dc_node_id = f"dc:{dc_ip or dc_label}"
    domain_node_id = f"domain:{domain}"
    unauth_id = "unauth_net"

    nodes_by_id: Dict[str, Dict[str, Any]] = {
        unauth_id: {
            "id": unauth_id,
            "label": "[Unauthenticated Network]",
            "kind": "Network",
            "domain": domain,
            "isTierZero": False,
        },
        dc_node_id: {
            "id": dc_node_id,
            "label": dc_label,
            "kind": "Computer",
            "domain": domain,
            "isTierZero": True,
        },
        domain_node_id: {
            "id": domain_node_id,
            "label": domain,
            "kind": "Domain",
            "domain": domain,
            "isTierZero": True,
        },
    }
    edges: List[Dict[str, Any]] = []
    seen_edges = set()

    def _add_edge(src_id: str, dst_id: str, relation: str):
        key = (src_id, dst_id, relation)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"from": src_id, "to": dst_id, "relation": relation})

    for h in result.discovered_hosts or []:
        ip = h.get("ip")
        if not ip or ip == dc_ip:
            continue
        hid = f"host:{ip}"
        nodes_by_id.setdefault(
            hid,
            {
                "id": hid,
                "label": h.get("hostname") or ip,
                "kind": "Computer",
                "domain": domain,
                "isTierZero": False,
            },
        )

    for f in result.findings:
        if f.status != "vulnerable":
            continue
        vuln = (f.vulnerability or "").lower()
        uname = f.username or ""

        if "anonymous ldap" in vuln:
            _add_edge(unauth_id, domain_node_id, "ANONYMOUS_LDAP_READ")
        elif "smb signing" in vuln:
            host_ip = uname.split("@", 1)[1] if "@" in uname else dc_ip
            target_id = dc_node_id if host_ip == dc_ip else f"host:{host_ip}"
            if target_id not in nodes_by_id:
                nodes_by_id[target_id] = {
                    "id": target_id,
                    "label": host_ip,
                    "kind": "Computer",
                    "domain": domain,
                    "isTierZero": host_ip == dc_ip,
                }
            _add_edge(unauth_id, target_id, "SMB_SIGNING_DISABLED")
        elif "esc8" in vuln:
            _add_edge(unauth_id, dc_node_id, "ADCS_ESC8_HTTP")
            _add_edge(dc_node_id, domain_node_id, "ADCS_ESCALATES_TO_DOMAIN")
        elif "smbv1" in vuln:
            host_ip = uname.split("@", 1)[1] if "@" in uname else dc_ip
            target_id = dc_node_id if host_ip == dc_ip else f"host:{host_ip}"
            if target_id not in nodes_by_id:
                nodes_by_id[target_id] = {
                    "id": target_id,
                    "label": host_ip,
                    "kind": "Computer",
                    "domain": domain,
                    "isTierZero": host_ip == dc_ip,
                }
            _add_edge(unauth_id, target_id, "SMBV1_ENABLED")
        elif "potential cve" in vuln or "service version disclosure" in vuln:
            raw_host = uname.split("@", 1)[1] if "@" in uname else dc_ip
            host_ip = raw_host.split(":", 1)[0]
            target_id = dc_node_id if host_ip == dc_ip else f"host:{host_ip}"
            if target_id not in nodes_by_id:
                nodes_by_id[target_id] = {
                    "id": target_id,
                    "label": host_ip,
                    "kind": "Computer",
                    "domain": domain,
                    "isTierZero": host_ip == dc_ip,
                }
            edge_type = "POTENTIAL_SERVICE_CVE" if "potential cve" in vuln else "SERVICE_VERSION_DISCLOSURE"
            _add_edge(unauth_id, target_id, edge_type)
        elif "tomcat" in vuln:
            host_ip = uname.split("@", 1)[1] if "@" in uname else dc_ip
            target_id = dc_node_id if host_ip == dc_ip else f"host:{host_ip}"
            if target_id not in nodes_by_id:
                nodes_by_id[target_id] = {
                    "id": target_id,
                    "label": host_ip,
                    "kind": "Computer",
                    "domain": domain,
                    "isTierZero": host_ip == dc_ip,
                }
            edge_type = "EXPOSED_TOMCAT_MANAGER" if "manager" in vuln else "OUTDATED_TOMCAT"
            _add_edge(unauth_id, target_id, edge_type)
        elif "weak ldaps" in vuln:
            _add_edge(unauth_id, dc_node_id, "WEAK_TLS_LDAPS")
        elif "ldaps" in vuln:
            _add_edge(unauth_id, dc_node_id, "LDAPS_UNAVAILABLE")
        elif "axfr" in vuln or "zone transfer" in vuln:
            _add_edge(unauth_id, domain_node_id, "DNS_AXFR_ALLOWED")
        elif "winrm" in vuln or "rdp" in vuln:
            host_ip = uname.split("@", 1)[1] if "@" in uname else dc_ip
            target_id = dc_node_id if host_ip == dc_ip else f"host:{host_ip}"
            if target_id not in nodes_by_id:
                nodes_by_id[target_id] = {
                    "id": target_id,
                    "label": host_ip,
                    "kind": "Computer",
                    "domain": domain,
                    "isTierZero": host_ip == dc_ip,
                }
            rel = "EXPOSED_WINRM_HTTP" if "winrm" in vuln else "EXPOSED_RDP_DC"
            _add_edge(unauth_id, target_id, rel)

    return {
        "schema_version": "2.0",
        "domain": domain,
        "dc_ip": dc_ip,
        "dc_fqdn": dc_label,
        "scan_mode": "unauthenticated",
        "nodes": list(nodes_by_id.values()),
        "edges": edges,
    }


def _run_unauthenticated_scan(
    cfg: TargetConfig,
    result: ScanResult,
    dc_ip: str,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> ScanResult:
    """
    Выполняет неаутентифицированный аудит (Blackbox / внешняя разведка Active Directory без учётных данных).
    """
    def _step(pct: int, msg: str):
        if progress_cb:
            try:
                progress_cb(pct, msg)
            except Exception:
                pass

    log.info("Запуск неаутентифицированного аудита для %s...", dc_ip)
    _step(35, f"Этап 2/5: Анонимный опрос RootDSE и проверка LDAP ({dc_ip})...")

    # 1. Анонимный опрос RootDSE
    default_naming_context = cfg.search_base
    dns_hostname = ""
    domain_func = ""

    try:
        server = Server(
            dc_ip,
            port=cfg.ldap_port,
            use_ssl=cfg.use_ssl,
            get_info=ALL,
            connect_timeout=6,
        )
        conn = Connection(server, auto_bind=True, receive_timeout=10)

        if server.info and server.info.other:
            dns_hostname = str(server.info.other.get("dnsHostName", [""])[0] if isinstance(server.info.other.get("dnsHostName"), list) else server.info.other.get("dnsHostName", ""))
            default_nc_raw = server.info.other.get("defaultNamingContext", [""])
            if isinstance(default_nc_raw, list) and default_nc_raw:
                default_naming_context = str(default_nc_raw[0])
            elif isinstance(default_nc_raw, str):
                default_naming_context = default_nc_raw

            func_level = server.info.other.get("domainFunctionality", [""])
            domain_func = str(func_level[0] if isinstance(func_level, list) else func_level)

        result.add_finding(Finding(
            username=f"RootDSE@{dc_ip}",
            display_name="Анонимный опрос каталога (RootDSE)",
            status="safe",
            vulnerability=None,
            severity="info",
            description=(
                f"Получена базовая топология домена через анонимный RootDSE: "
                f"DNS Host: {dns_hostname or 'не указан'}, "
                f"Default Naming Context: {default_naming_context}, "
                f"Функциональный уровень: {domain_func or 'стандартный'}."
            ),
            remediation="RootDSE доступен анонимно по стандарту RFC 4512. Не содержит конфиденциальных данных пользователей.",
            category="network",
        ))

        # 2. Проверка уязвимости: разрешен ли анонимный поиск объектов домена (Anonymous LDAP Search)
        try:
            conn.search(
                search_base=default_naming_context or cfg.search_base,
                search_filter="(&(objectCategory=person)(objectClass=user))",
                attributes=["sAMAccountName", "displayName"],
                size_limit=10,
            )
            if conn.entries and len(conn.entries) > 0:
                result.add_finding(Finding(
                    username="Anonymous@LDAP",
                    display_name="Анонимный доступ LDAP",
                    status="vulnerable",
                    vulnerability="Anonymous LDAP Query Allowed",
                    severity="critical",
                    description=(
                        f"Контроллер домена {dc_ip} разрешает анонимные LDAP-запросы к доменному разделу "
                        f"({len(conn.entries)} объектов прочитано без аутентификации!). "
                        "Неавторизованный злоумышленник может без пароля полностью выгрузить список всех учетных записей, групп и компьютеров домена (MITRE ATT&CK T1087.002)."
                    ),
                    remediation=(
                        "Установить седьмой бит атрибута dSHeuristics в '0000000' или удалить право READ для NT AUTHORITY\\ANONYMOUS LOGON "
                        "в корне домена через ADSI Edit."
                    ),
                    category="network",
                ))
            else:
                result.add_finding(Finding(
                    username="Anonymous@LDAP",
                    display_name="Анонимный доступ LDAP",
                    status="safe",
                    vulnerability=None,
                    severity="none",
                    description="Анонимный поиск объектов каталога заблокирован сервером (доступ запрещен). Конфиденциальные данные защищены.",
                    remediation="Поддерживать запрет анонимных запросов к доменному разделу.",
                    category="network",
                ))
        except (LDAPInsufficientAccessRightsResult, LDAPOperationsErrorResult):
            result.add_finding(Finding(
                username="Anonymous@LDAP",
                display_name="Анонимный доступ LDAP",
                status="safe",
                vulnerability=None,
                severity="none",
                description="Анонимные запросы к доменным объектам отклоняются контроллером домена (Access Denied).",
                remediation="Поддерживать запрет анонимных запросов к доменному разделу.",
                category="network",
            ))
        except Exception as e:
            log.warning("Ошибка проверки анонимного LDAP поиска: %s", e)

        try:
            conn.unbind()
        except Exception:
            pass

    except (LDAPSocketOpenError, TimeoutError, OSError) as e:
        result.add_finding(Finding(
            username=f"LDAP@{dc_ip}",
            display_name=f"Служба LDAP на {dc_ip}",
            status="safe",
            vulnerability=None,
            severity="info",
            description=f"Порт LDAP {cfg.ldap_port} не ответил на анонимное подключение: {e}",
            remediation="Убедитесь в сетевой доступности контроллера домена.",
            category="network",
        ))

    # 3. Аудит SMB Signing в неаутентифицированном режиме
    _step(55, "Этап 3/5: Проверка SMB Signing на обнаруженных хостах...")
    if cfg.audit_smb:
        hosts_to_check = [h["ip"] for h in result.discovered_hosts if 445 in h.get("open_ports", [])]
        if not hosts_to_check and dc_ip:
            hosts_to_check = [dc_ip]
        _run_smb_signing_audit(result, hosts_to_check)

    # 4. Расширенные пассивные проверки конфигурации (ADCS ESC8 HTTP, LDAPS, DNS AXFR, Management Surface)
    _step(72, "Этап 4/5: Пассивные проверки (LDAPS, DNS AXFR, SMBv1, Tomcat, HTTP/TLS, CPE)...")
    try:
        from advanced_audits import run_blackbox_passive_audits

        run_blackbox_passive_audits(
            cfg,
            dc_ip,
            result,
            Finding,
            domain=result.target_domain or cfg.domain,
        )
    except Exception as exc:
        log.warning("Ошибка расширенных пассивных проверок Blackbox: %s", exc)

    # 5. Формирование графа Blackbox для автозагрузки в Neo4j
    _step(90, "Этап 5/5: Формирование графа атак и загрузка в Neo4j...")
    result.graph_payload = _build_blackbox_graph_payload(cfg, result, dc_ip, dns_hostname=dns_hostname)

    return result


def _run_authenticated_scan(
    cfg: TargetConfig,
    result: ScanResult,
    dc_ip: str,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> ScanResult:
    """
    Выполняет динамический аутентифицированный аудит Active Directory:
    Математический анализ флагов userAccountControl и атрибутов всех пользователей каталога.
    Никаких статических списков пользователей!
    """
    ntlm_user = cfg.get_formatted_ntlm_user()
    log.info(
        "Подключение к контроллеру домена LDAP: %s:%s (SSL=%s) от имени %s",
        dc_ip, cfg.ldap_port, cfg.use_ssl, ntlm_user
    )

    if not ntlm_user:
        result.status = "error"
        result.error = "Для аутентифицированного сканирования необходимо указать логин доменного пользователя."
        return result

    if not cfg.password:
        result.status = "error"
        result.error = "Для аутентифицированного сканирования (NTLM) необходимо указать пароль учетной записи."
        return result

    if "\\" not in ntlm_user:
        result.status = "error"
        result.error = (
            f"Для NTLM-аутентификации имя пользователя должно содержать домен: DOMAIN\\user или user@domain "
            f"(получено: '{ntlm_user}')."
        )
        return result

    try:
        server = Server(
            dc_ip,
            port=cfg.ldap_port,
            use_ssl=cfg.use_ssl,
            get_info=ALL,
            connect_timeout=8,
        )
        conn = Connection(
            server,
            user=ntlm_user,
            password=cfg.password,
            authentication=NTLM,
            auto_bind=True,
            receive_timeout=15,
        )
    except (LDAPSocketOpenError, TimeoutError) as e:
        err_msg = f"Не удалось установить сетевое соединение с контроллером домена {dc_ip}:{cfg.ldap_port}: {e}"
        log.error(err_msg)
        result.status = "error"
        result.error = err_msg
        return result
    except (LDAPBindError, LDAPInvalidCredentialsResult) as e:
        err_msg = f"Ошибка NTLM-аутентификации в Active Directory для {ntlm_user}: неверные учетные данные или блокировка"
        log.error(err_msg)
        result.status = "error"
        result.error = err_msg
        return result
    except LDAPException as e:
        err_msg = f"Ошибка LDAP-подключения: {e}"
        log.error(err_msg)
        result.status = "error"
        result.error = err_msg
        return result

    try:
        # 1. Аудит доменной парольной политики (Domain Password Policy)
        if cfg.audit_passwords and cfg.search_base:
            try:
                conn.search(
                    search_base=cfg.search_base,
                    search_filter="(objectClass=domainDNS)",
                    attributes=[
                        "minPwdLength",
                        "pwdProperties",
                        "lockoutThreshold",
                        "lockoutDuration",
                        "maxPwdAge",
                        "minPwdAge",
                    ],
                )
                if conn.entries:
                    policy_entry = conn.entries[0]
                    def _get_int_attr(entry, attr_name: str, default: int = 0) -> int:
                        attr = getattr(entry, attr_name, None)
                        if attr is None:
                            return default
                        val = attr.value if hasattr(attr, "value") else attr
                        if isinstance(val, (list, tuple)) and val:
                            val = val[0]
                        try:
                            return int(val) if val is not None else default
                        except (ValueError, TypeError):
                            return default

                    min_len = _get_int_attr(policy_entry, "minPwdLength", 0)
                    lockout = _get_int_attr(policy_entry, "lockoutThreshold", 0)

                    if min_len < 10:
                        result.add_finding(Finding(
                            username="DomainPasswordPolicy",
                            display_name="Политика минимальной длины пароля",
                            status="vulnerable",
                            vulnerability="Weak Password Length Policy",
                            severity="medium",
                            description=(
                                f"Минимальная длина пароля в домене установлена в {min_len} символов (рекомендуется >= 12-14). "
                                "Короткие пароли уязвимы к оффлайн-брутфорсу и атакам по словарям."
                            ),
                            remediation="В Default Domain Policy увеличить минимальную длину пароля до 12-16 символов.",
                            category="policy",
                        ))
                    else:
                        result.add_finding(Finding(
                            username="DomainPasswordPolicy",
                            display_name="Политика минимальной длины пароля",
                            status="safe",
                            vulnerability=None,
                            severity="none",
                            description=f"Минимальная длина пароля соответствует стандарту: {min_len} символов.",
                            remediation="Поддерживать регулярный аудит длины паролей.",
                            category="policy",
                        ))

                    if lockout == 0:
                        result.add_finding(Finding(
                            username="DomainLockoutPolicy",
                            display_name="Политика блокировки учётных записей",
                            status="vulnerable",
                            vulnerability="No Account Lockout Threshold",
                            severity="high",
                            description=(
                                "Порог блокировки учётных записей (lockoutThreshold) равен 0. "
                                "Блокировка аккаунтов при подборе паролей отключена, что позволяет злоумышленнику "
                                "проводить онлайн Password Spraying и брутфорс без риска блокировки."
                            ),
                            remediation="Настроить Account Lockout Threshold на 5-10 неверных попыток в Default Domain Policy.",
                            category="policy",
                        ))
                    else:
                        result.add_finding(Finding(
                            username="DomainLockoutPolicy",
                            display_name="Политика блокировки учётных записей",
                            status="safe",
                            vulnerability=None,
                            severity="none",
                            description=f"Порог блокировки учётных записей активен: {lockout} попыток.",
                            remediation="Контролировать события блокировок (Event ID 4740).",
                            category="policy",
                        ))
            except Exception as pol_err:
                log.warning("Не удалось прочитать парольную политику домена: %s", pol_err)

        # 2. Динамический аудит ВСЕХ пользователей каталога
        attributes = [
            "sAMAccountName",
            "displayName",
            "userAccountControl",
            "distinguishedName",
            "servicePrincipalName",
            "mail",
            "msDS-AllowedToDelegateTo",
            "adminCount",
        ]

        # Paged-поиск всех пользователей в search_base
        entry_generator = conn.extend.standard.paged_search(
            search_base=cfg.search_base,
            search_filter="(&(objectCategory=person)(objectClass=user))",
            attributes=attributes,
            paged_size=1000,
            generator=True,
        )

        for entry_response in entry_generator:
            if entry_response.get("type") != "searchResEntry":
                continue

            entry_attrs = entry_response.get("attributes", {})
            username = str(entry_attrs.get("sAMAccountName") or "?")
            display = str(entry_attrs.get("displayName") or username)

            # Пропускаем машинные учетные записи компьютеров (заканчивающиеся на $)
            if username.endswith("$"):
                continue

            uac_raw = entry_attrs.get("userAccountControl")
            uac = int(uac_raw) if uac_raw is not None else 0
            spns = entry_attrs.get("servicePrincipalName") or []
            admin_count = entry_attrs.get("adminCount")
            is_admin = admin_count in (1, "1")
            priv_badge = " [Привилегированный аккаунт]" if is_admin else ""

            # 2.1 Отключенная учётная запись (uac & 0x0002)
            if uac & FLAG_ACCOUNT_DISABLED:
                result.add_finding(Finding(
                    username=username,
                    display_name=display + priv_badge,
                    status="safe",
                    vulnerability=None,
                    severity="info",
                    description="Учётная запись отключена (Account Disabled). Векторы атак деактивированы.",
                    remediation="Рекомендуется удалить неиспользуемый аккаунт или переместить в Disabled OU.",
                    category="account",
                ))
                continue

            has_user_vuln = False

            # 2.2 AS-REP Roasting (Побитовое И: uac & 0x400000 / DONT_REQ_PREAUTH)
            if uac & FLAG_DONT_REQ_PREAUTH:
                has_user_vuln = True
                result.add_finding(Finding(
                    username=username,
                    display_name=display + priv_badge,
                    status="vulnerable",
                    vulnerability="AS-REP Roasting",
                    severity="critical",
                    description=(
                        f"Учётная запись не требует предварительной аутентификации Kerberos (uac & 0x400000 / DONT_REQ_PREAUTH). "
                        "Любой неаутентифицированный атакующий в сети может запросить зашифрованный AS-REP ответ у KDC "
                        "и провести оффлайн-брутфорс пароля без риска обнаружения (MITRE ATT&CK T1558.004 / hashcat -m 18200)."
                    ),
                    remediation=(
                        "В оснастке ADUC снять флаг 'Do not require Kerberos preauthentication' "
                        f"либо через PowerShell: Set-ADAccountControl -Identity '{username}' -DoesNotRequirePreAuth $false. "
                        "Сменить пароль учетной записи на сложный (25+ символов)."
                    ),
                    category="account",
                ))

            # 2.3 Kerberoasting (Динамическая проверка наличия SPN у пользователя)
            if spns and len(spns) > 0:
                has_user_vuln = True
                spn_list_str = ", ".join(spns[:3]) + ("..." if len(spns) > 3 else "")
                result.add_finding(Finding(
                    username=username,
                    display_name=display + priv_badge,
                    status="vulnerable",
                    vulnerability="Kerberoasting",
                    severity="critical",
                    description=(
                        f"Учётная запись имеет зарегистрированные Service Principal Names (SPN: {spn_list_str}). "
                        "Любой доменный пользователь может запросить сервисный билет TGS и провести "
                        "оффлайн-подбор пароля сервиса по словарю (MITRE ATT&CK T1558.003 / hashcat -m 13100)."
                    ),
                    remediation=(
                        "Перевести сервис на Group Managed Service Accounts (gMSA) или использовать "
                        "стойкий пароль длиной от 25-30 символов с регулярной ротацией."
                    ),
                    category="account",
                ))

            # 2.4 Неограниченное делегирование (Побитовое И: uac & 0x80000 / TRUSTED_FOR_DELEGATION)
            if cfg.audit_delegation and (uac & FLAG_TRUSTED_FOR_DELEGATION):
                has_user_vuln = True
                result.add_finding(Finding(
                    username=username,
                    display_name=display + priv_badge,
                    status="vulnerable",
                    vulnerability="Unconstrained Delegation",
                    severity="critical",
                    description=(
                        "Учётная запись настроена с флагом TRUSTED_FOR_DELEGATION (Unconstrained Delegation). "
                        "При обращении к сервису под этой учётной записью TGT-билет аутентифицированного пользователя "
                        "кэшируется в памяти LSASS, что позволяет скомпрометировать Domain Admin при принудительной аутентификации (MITRE ATT&CK T1558.001)."
                    ),
                    remediation=(
                        f"Отключить флаг Unconstrained Delegation: "
                        f"Set-ADAccountControl -Identity '{username}' -TrustedForDelegation $false. "
                        "Перевести на Resource-Based Constrained Delegation (RBCD)."
                    ),
                    category="delegation",
                ))

            # 2.5 Ограниченное делегирование с переходом протоколов (uac & 0x1000000)
            if cfg.audit_delegation and (uac & FLAG_TRUSTED_TO_AUTH_FOR_DELEGATION):
                has_user_vuln = True
                result.add_finding(Finding(
                    username=username,
                    display_name=display + priv_badge,
                    status="vulnerable",
                    vulnerability="Constrained Delegation (Protocol Transition)",
                    severity="high",
                    description=(
                        "Учётная запись настроена с правом Protocol Transition (TRUSTED_TO_AUTH_FOR_DELEGATION / S4U2Self). "
                        "Позволяет сервису олицетворять любого пользователя домена без его пароля к целевым службам."
                    ),
                    remediation="Ограничить список целевых SPN и включить флаг 'Account is sensitive and cannot be delegated' для привилегированных аккаунтов.",
                    category="delegation",
                ))

            # 2.6 Пустой пароль разрешен (Побитовое И: uac & 0x0020 / PASSWD_NOTREQD)
            if uac & FLAG_PWD_NOT_REQD:
                has_user_vuln = True
                result.add_finding(Finding(
                    username=username,
                    display_name=display + priv_badge,
                    status="vulnerable",
                    vulnerability="Password Not Required",
                    severity="high",
                    description="Установлен бит PASSWD_NOTREQD, разрешающий создание и использование пустого пароля для аккаунта.",
                    remediation=(
                        f"Снять флаг: Set-ADAccountControl -Identity '{username}' -PasswordNotRequired $false "
                        "и задать пароль в соответствии с доменной политикой."
                    ),
                    category="account",
                ))

            # 2.7 Бессрочный пароль (Побитовое И: uac & 0x10000 / DONT_EXPIRE_PASSWORD)
            if (uac & FLAG_DONT_EXPIRE_PASSWORD) and not (uac & FLAG_DONT_REQ_PREAUTH):
                has_user_vuln = True
                result.add_finding(Finding(
                    username=username,
                    display_name=display + priv_badge,
                    status="vulnerable",
                    vulnerability="Password Never Expires",
                    severity="medium",
                    description=(
                        "Пароль учётной записи имеет неограниченный срок действия (флаг DONT_EXPIRE_PASSWORD), "
                        "что нарушает политику регулярной ротации секретов."
                    ),
                    remediation=(
                        f"Отключить бессрочность пароля: Set-ADAccountControl -Identity '{username}' -PasswordNeverExpires $false "
                        "и внедрить Fine-Grained Password Policy (FGPP)."
                    ),
                    category="account",
                ))

            # Если объект чист
            if not has_user_vuln:
                result.add_finding(Finding(
                    username=username,
                    display_name=display + priv_badge,
                    status="safe",
                    vulnerability=None,
                    severity="none",
                    description="Pre-authentication включена, SPN отсутствуют, делегирование защищено.",
                    remediation="Регулярно проводить плановый аудит привилегий.",
                    category="account",
                ))

        # 3. Аудит SMB Signing
        if cfg.audit_smb:
            hosts_to_check = [h["ip"] for h in result.discovered_hosts if 445 in h.get("open_ports", [])]
            if not hosts_to_check and dc_ip:
                hosts_to_check = [dc_ip]
            _run_smb_signing_audit(result, hosts_to_check)

        # 4. Безопасный read-only сбор графа AD (объекты, членство, ACL, векторы рисков)
        try:
            from graph.ad_graph_builder import build_ad_graph_from_ldap
            result.graph_payload = build_ad_graph_from_ldap(
                conn=conn,
                search_base=cfg.search_base,
                domain=cfg.domain,
                dc_ip=dc_ip,
            )
            log.info(
                "Граф AD собран: %d узлов, %d рёбер",
                len(result.graph_payload.get("nodes", [])),
                len(result.graph_payload.get("edges", [])),
            )
        except Exception as graph_err:
            log.warning("Не удалось собрать граф AD: %s", graph_err)

        # 5. Расширенный пассивный аудит (MAQ, LDAP Signing, krbtgt, LAPS, ADCS, ACL)
        try:
            from advanced_audits import run_advanced_audits
            run_advanced_audits(conn, cfg, dc_ip, result, Finding)
        except Exception as adv_err:
            log.warning("Ошибка расширенного аудита AD: %s", adv_err)

    except LDAPException as e:
        log.exception("Ошибка при выполнении LDAP-поиска")
        result.status = "error"
        result.error = f"Ошибка поискового LDAP-запроса: {e}"
    finally:
        try:
            conn.unbind()
        except Exception:
            pass

    return result


def run_scanner(
    target: Optional[TargetConfig] = None,
    progress_cb: Optional[Callable[[int, str], None]] = None,
    event_cb: Optional[Callable[[str, Dict[str, Any]], None]] = None,
) -> ScanResult:
    """
    Основная точка входа сканера.
    Выполняет:
    1. Автообнаружение контроллера домена и параметров (Auto-Discovery), если не заданы вручную.
    2. Выполнение сканирования в выбранном режиме (аутентифицированный или неаутентифицированный).
    """
    def _step(pct: int, msg: str):
        if progress_cb:
            try:
                progress_cb(pct, msg)
            except Exception:
                pass

    def _emit_host(host_dict: Dict[str, Any]):
        if event_cb:
            try:
                event_cb("host", dict(host_dict))
            except Exception:
                pass

    def _emit_finding(f: Finding):
        if event_cb:
            try:
                event_cb("finding", asdict(f))
            except Exception:
                pass

    cfg = target or CURRENT_TARGET
    active_scope = cfg.target_scope or cfg.dc_ip

    result = ScanResult(
        target_dc=cfg.dc_ip,
        target_domain=cfg.domain,
        target_scope=active_scope,
        scan_mode=cfg.scan_mode or "authenticated",
        _on_finding=_emit_finding if event_cb else None,
    )

    _step(10, f"Этап 1/5: Разведка контроллера домена и хостов в '{active_scope}'...")

    # 1. Если DC или Search Base еще не определены — выполняем автоматическую разведку
    if not cfg.dc_ip or not cfg.search_base or not cfg.domain:
        log.info("Параметры AD не заданы вручную, запускается Auto-Discovery для '%s'...", active_scope)
        disc_info = auto_discover_target(active_scope, use_mock=cfg.use_mock, on_host_found=_emit_host)
        if disc_info.get("status") == "ok":
            if not cfg.dc_ip:
                cfg.dc_ip = disc_info.get("dc_ip", "")
            if not cfg.domain:
                cfg.domain = disc_info.get("domain", "")
            if not cfg.search_base:
                cfg.search_base = disc_info.get("search_base", "")
            result.target_dc = cfg.dc_ip
            result.target_domain = cfg.domain
            result.discovered_hosts = disc_info.get("discovered_hosts", [])
        else:
            result.status = "error"
            result.error = disc_info.get("error", f"Не удалось автоматически обнаружить контроллер домена для '{active_scope}'.")
            return result
    elif result.scan_mode == "unauthenticated" and active_scope:
        # В режиме Blackbox всегда собираем список хостов и открытых портов в целевой области
        log.info("Blackbox: запуск обнаружения хостов и портов для '%s'...", active_scope)
        try:
            disc_info = auto_discover_target(active_scope, use_mock=cfg.use_mock, on_host_found=_emit_host)
            hosts = list(disc_info.get("discovered_hosts") or [])
            if not hosts and disc_info.get("dc_ip"):
                dc_fallback = {
                    "ip": disc_info["dc_ip"],
                    "hostname": disc_info.get("dc_hostname") or disc_info.get("dns_hostname") or disc_info["dc_ip"],
                    "is_dc": True,
                    "open_ports": disc_info.get("open_ports") or [],
                    "services": disc_info.get("services") or [],
                }
                hosts.append(dc_fallback)
                _emit_host(dc_fallback)
            result.discovered_hosts = hosts
        except Exception as exc:
            log.warning("Blackbox discovery завершился с предупреждением: %s", exc)

    dc_ip = cfg.dc_ip
    result.target_dc = dc_ip
    result.target_domain = cfg.domain

    if not dc_ip:
        result.status = "error"
        result.error = f"Не удалось определить контроллер домена в указанной области '{active_scope}'."
        return result

    # 2. Выполнение сканирования в зависимости от выбранного режима
    if cfg.scan_mode == "unauthenticated":
        return _run_unauthenticated_scan(cfg, result, dc_ip, progress_cb=progress_cb)
    else:
        _step(40, f"Этап 2/5: Подключение NTLM к {dc_ip} и аудит объектов каталога...")
        return _run_authenticated_scan(cfg, result, dc_ip, progress_cb=progress_cb)
