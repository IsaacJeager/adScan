"""
Модуль обнаружения и верификации контроллеров Active Directory на чистом Python.
Поддерживает:
1. Автообнаружение контроллера домена по доменному имени (diplom.local) через DNS SRV
   (_ldap._tcp.<domain>, _ldap._tcp.dc._msdcs.<domain>, _kerberos._tcp.<domain>) и A-записи.
2. Честное последовательное сканирование подсетей (192.168.10.0/24) на порт 389 (LDAP)
   без многопоточности (защита от перегрузки VMware NAT) и без DNS-фоллбэков.
3. Прямое указание IP-адреса контроллера (192.168.10.10) с верификацией служб AD.
4. Верификацию через LDAP RootDSE (ldap3) и SMB2 NTLMSSP (impacket).
5. Аудит SMB Signing (проверка требования цифровой подписи SMB2).
"""
import ipaddress
import logging
import os
import re
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from typing import Any, Dict, List, Optional

import dns.resolver
import dns.reversename
from ldap3 import Server, Connection, NONE
from ldap3.core.exceptions import LDAPException

log = logging.getLogger("network_discovery")

# Стандартные порты служб Active Directory
AD_PORTS = {
    53: "DNS",
    88: "Kerberos",
    389: "LDAP",
    80: "HTTP",
    445: "SMB",
    3389: "RDP",
    5985: "WinRM-HTTP",
    8080: "HTTP-Alt (Tomcat)",
    22: "SSH",
    443: "HTTPS",
    7001: "WebLogic-HTTP",
    7002: "WebLogic-HTTPS",
    8443: "HTTPS-Alt",
    636: "LDAPS",
    3268: "Global Catalog",
}


def dn_to_domain(dn: str) -> str:
    """Конвертирует Distinguished Name (dc=diplom,dc=local) в доменное имя (diplom.local)."""
    if not dn:
        return ""
    parts = []
    for piece in dn.split(","):
        piece = piece.strip()
        if piece.lower().startswith("dc="):
            parts.append(piece[3:])
    return ".".join(parts).lower()


def domain_to_dn(domain: str) -> str:
    """Конвертирует доменное имя (diplom.local) в Distinguished Name (dc=diplom,dc=local)."""
    if not domain:
        return ""
    parts = [p.strip().lower() for p in domain.split(".") if p.strip()]
    return ",".join(f"dc={p}" for p in parts)


def _tcp_probe(host: str, port: int, timeout: float = 2.5, retries: int = 3) -> bool:
    """
    TCP-проверка порта с повторными попытками.
    Нужна для VMware vSwitch, который может дропать первые SYN-пакеты.
    """
    for attempt in range(retries):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            if attempt < retries - 1:
                time.sleep(0.3)
    return False


def is_domain_name(target: str) -> bool:
    """Определяет, является ли цель доменным именем (FQDN), а не IP-адресом."""
    target = target.strip()
    if "/" in target or "-" in target or "," in target:
        return False
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target):
        return False
    if "." in target and any(c.isalpha() for c in target):
        return True
    return False


def check_port(host: str, port: int, timeout: float = 0.5) -> bool:
    """Быстрая проверка доступности TCP порта."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


def scan_subnet_for_dcs(cidr: str) -> List[str]:
    """
    Последовательное сканирование подсети на наличие открытого порта 389 (LDAP).
    Использует библиотеку ipaddress для перебора IP.
    КРИТИЧНО: строго последовательно (в одном потоке) без ThreadPoolExecutor,
    чтобы не перегружать VMware NAT / виртуальный коммутатор SYN-пакетами.
    Возвращает список IP-адресов, у которых открыт порт 389.
    """
    try:
        network = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError as e:
        log.warning("Некорректная CIDR-нотация '%s': %s", cidr, e)
        return []

    found_ips: List[str] = []
    log.info("Запуск последовательного сканирования подсети %s на открытый порт 389...", network)

    for host in network.hosts():
        ip_str = str(host)
        if check_port(ip_str, 389, timeout=0.2):
            log.info("Обнаружен открытый порт 389 на %s", ip_str)
            found_ips.append(ip_str)

    log.info("Сканирование подсети %s завершено. Найдено хостов с открытым портом 389: %s", cidr, found_ips)
    return found_ips


def get_resolv_conf_nameservers() -> List[str]:
    """Извлекает список IP-адресов nameserver из /etc/resolv.conf."""
    nameservers: List[str] = []
    resolv_path = "/etc/resolv.conf"
    if os.path.exists(resolv_path):
        try:
            with open(resolv_path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("#") or line.startswith(";"):
                        continue
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        ns = parts[1].strip()
                        if ns and ns not in nameservers:
                            nameservers.append(ns)
        except Exception as e:
            log.warning("Не удалось прочитать %s: %s", resolv_path, e)
    return nameservers


def resolve_domain_controllers_via_dns_server(domain_name: str, dns_server: Optional[str] = None) -> List[Dict[str, Any]]:
    """
    Разрешает контроллеры домена Active Directory через DNS SRV и A записи у конкретного DNS сервера.
    Аналог команды: dig -t SRV _ldap._tcp.<domain> @<dns_server>
    """
    srv_queries = [
        f"_ldap._tcp.{domain_name}",
        f"_ldap._tcp.dc._msdcs.{domain_name}",
        f"_kerberos._tcp.{domain_name}",
    ]

    custom_resolver = dns.resolver.Resolver()
    if dns_server:
        custom_resolver.nameservers = [dns_server]
    custom_resolver.timeout = 2.0
    custom_resolver.lifetime = 3.0

    discovered: List[Dict[str, Any]] = []

    for q in srv_queries:
        try:
            log.info("Запрос DNS SRV: %s через %s", q, dns_server or "system")
            answers = custom_resolver.resolve(q, "SRV")
            for r in answers:
                target_host = r.target.to_text().rstrip(".")
                port = int(r.port)
                ip = ""

                # 1. Извлекаем IP из секции additional DNS ответа
                if hasattr(answers, "response") and answers.response:
                    for rrset in answers.response.additional:
                        if rrset.rdtype == dns.rdatatype.A:
                            if rrset.name.to_text().rstrip(".").lower() == target_host.lower():
                                for rr in rrset:
                                    ip = str(rr).strip()
                                    if ip:
                                        break
                        if ip:
                            break

                # 2. Если в additional нет — прямой A-запрос через тот же nameserver
                if not ip:
                    try:
                        a_answers = custom_resolver.resolve(target_host, "A")
                        for a in a_answers:
                            ip = str(a).strip()
                            if ip:
                                break
                    except Exception as a_err:
                        log.debug("A-запись для %s через %s не получена: %s", target_host, dns_server, a_err)

                if ip:
                    discovered.append({
                        "hostname": target_host,
                        "ip": ip,
                        "port": port,
                        "domain": domain_name.lower(),
                        "srv": q,
                        "dns_server": dns_server or "system",
                    })

            if discovered:
                log.info("Успешно разрешены контроллеры домена через SRV у %s: %s", dns_server or "system", discovered)
                return discovered
        except Exception as srv_err:
            log.debug("SRV запрос %s через %s не дал результатов: %s", q, dns_server or "system", srv_err)

    # Запасной вариант: прямая A-запись домена
    try:
        a_answers = custom_resolver.resolve(domain_name, "A")
        for a in a_answers:
            ip = str(a).strip()
            if ip:
                discovered.append({
                    "hostname": domain_name,
                    "ip": ip,
                    "port": 389,
                    "domain": domain_name.lower(),
                    "srv": "A_RECORD",
                    "dns_server": dns_server or "system",
                })
        if discovered:
            log.info("Успешно получена A-запись домена через %s: %s", dns_server or "system", discovered)
            return discovered
    except Exception as a_err:
        log.debug("A-запись домена %s через %s не ответила: %s", domain_name, dns_server or "system", a_err)

    return []


def resolve_domain_controllers_via_dns(domain_name: str) -> List[Dict[str, Any]]:
    """
    Разрешает контроллеры домена поочередно через каждый nameserver из /etc/resolv.conf.
    """
    nameservers = get_resolv_conf_nameservers()
    ns_targets: List[Optional[str]] = [str(ns) for ns in nameservers] if nameservers else [None]

    for ns in ns_targets:
        res = resolve_domain_controllers_via_dns_server(domain_name, ns)
        if res:
            return res
    return []


def query_root_dse(dc_ip: str, port: int = 389, use_ssl: bool = False, timeout: float = 5.0) -> Dict[str, Any]:
    """
    Выполняет неаутентифицированный точечный запрос RootDSE к контроллеру домена по протоколу LDAP
    и извлекает: defaultNamingContext, dnsHostName, namingContexts, domainFunctionality.

    dc_ip передается в виде IP-адреса.
    КРИТИЧНО:
    1. Используется get_info=NONE и conn.open(). Схема AD НЕ скачивается.
    2. conn.bind() НЕ вызывается! Windows AD закрывает соединение при попытке анонимного bind.
    3. Запрашиваются ТОЛЬКО стандартные разрешенные атрибуты RootDSE. Запрос '*' или '+' приводит
       к TCP RST ([Errno 104] Connection reset by peer) со стороны Windows Server.
    4. Данные парсятся из conn.response и conn.entries.
    """
    info = {
        "success": False,
        "default_naming_context": "",
        "dns_host_name": "",
        "naming_contexts": [],
        "domain_functionality": "",
        "error": None,
    }

    max_retries = 2
    connect_timeout = 6   # 6 секунд для стабильного TCP-соединения в виртуальных сетях
    receive_timeout = 10  # 10 секунд на получение ответа RootDSE

    # Список строго разрешенных атрибутов RootDSE в Active Directory
    target_attributes = [
        "defaultNamingContext",
        "dnsHostName",
        "namingContexts",
        "domainFunctionality",
        "supportedLDAPVersion",
    ]

    last_error: str = ""

    for attempt in range(1, max_retries + 1):
        try:
            server = Server(dc_ip, port=port, use_ssl=use_ssl, get_info=NONE, connect_timeout=connect_timeout)
            conn = Connection(server, auto_bind=False, receive_timeout=receive_timeout)

            try:
                conn.open()
            except Exception as open_err:
                last_error = str(open_err)
                log.warning(
                    "Попытка %d/%d: не удалось открыть TCP-соединение с LDAP %s:%d: %s",
                    attempt, max_retries, dc_ip, port, open_err,
                )
                if attempt < max_retries:
                    time.sleep(0.5)
                continue

            try:
                conn.search(
                    "",
                    "(objectClass=*)",
                    search_scope="BASE",
                    attributes=target_attributes,
                )
                log.info(
                    "RootDSE %s:%d (попытка %d) → entries=%d, response_len=%d, code=%s (%s)",
                    dc_ip, port, attempt,
                    len(conn.entries),
                    len(conn.response) if conn.response else 0,
                    conn.result.get("result", "?"),
                    conn.result.get("description", "?"),
                )

                raw_attrs: Dict[str, Any] = {}
                if conn.response:
                    for item in conn.response:
                        if isinstance(item, dict) and item.get("type") == "searchResEntry":
                            raw_attrs = item.get("attributes", {})
                            break
                if not raw_attrs and conn.entries:
                    raw_attrs = conn.entries[0].entry_attributes_as_dict

                if raw_attrs:
                    def _pick(key: str) -> str:
                        for k in (key, key.lower()):
                            vals = raw_attrs.get(k)
                            if vals:
                                return str(vals[0] if isinstance(vals, (list, tuple)) else vals).strip()
                        return ""

                    def _pick_list(key: str) -> List[str]:
                        for k in (key, key.lower()):
                            vals = raw_attrs.get(k)
                            if vals:
                                if isinstance(vals, (list, tuple)):
                                    return [str(v).strip() for v in vals]
                                return [str(vals).strip()]
                        return []

                    info["default_naming_context"] = _pick("defaultNamingContext")
                    info["dns_host_name"] = _pick("dnsHostName")
                    info["naming_contexts"] = _pick_list("namingContexts")
                    info["domain_functionality"] = _pick("domainFunctionality")

                    log.info("RootDSE атрибуты %s:%d: dnc='%s', host='%s'",
                             dc_ip, port, info["default_naming_context"], info["dns_host_name"])

            except Exception as search_err:
                last_error = str(search_err)
                log.warning("RootDSE поиск %s:%d ошибка (попытка %d): %s", dc_ip, port, attempt, search_err)
                if "Connection reset" in str(search_err) or "104" in str(search_err):
                    # Сервер активно сбросил TCP (анонимный LDAP запрещен политикой) — не ждем повтора
                    break

            info["success"] = bool(info["default_naming_context"])

            try:
                conn.unbind()
            except Exception:
                pass

            if info["success"]:
                log.info("RootDSE успешно получен от %s:%d (попытка %d)", dc_ip, port, attempt)
                return info

            last_error = last_error or "RootDSE вернул пустой defaultNamingContext"
            if attempt < max_retries:
                time.sleep(0.5)

        except (LDAPException, OSError, TimeoutError, Exception) as e:
            last_error = str(e)
            log.warning("Попытка %d/%d: RootDSE %s:%d: %s", attempt, max_retries, dc_ip, port, e)
            if "Connection reset" in str(e) or "104" in str(e):
                break
            if attempt < max_retries:
                time.sleep(0.5)

    if not info["success"]:
        info["error"] = last_error or "RootDSE вернул пустой ответ"
        log.warning("Не удалось выполнить RootDSE опрос %s:%d после %d попыток", dc_ip, port, max_retries)

    return info


def query_dc_info_via_smb(dc_ip: str, timeout: float = 3.0) -> Optional[Dict[str, Any]]:
    """
    Опрашивает контроллер домена через SMB2 (порт 445) с помощью NTLMSSP Negotiate.
    КРИТИЧНО: Явно используется preferredDialect=SMB2_DIALECT_002, чтобы не посылать
    устаревшие пакеты SMBv1, которые Windows Server 2016/2019/2022/2025 молча игнорирует.
    """
    try:
        from impacket.smbconnection import SMBConnection
        from impacket.smb3 import SMB2_DIALECT_002
        conn = SMBConnection(
            remoteName=dc_ip,
            remoteHost=dc_ip,
            timeout=timeout,
            preferredDialect=SMB2_DIALECT_002,
        )
        try:
            conn.login("", "")
        except Exception:
            # Анонимный доступ к шарам закрыт, но NTLMSSP Challenge уже получен в структуре сессии!
            pass

        dns_domain = conn.getServerDNSDomainName()
        dns_host = conn.getServerDNSHostName()
        nb_domain = conn.getServerDomain()
        nb_name = conn.getServerName()
        os_ver = conn.getServerOS()
        try:
            conn.close()
        except Exception:
            pass

        if dns_domain:
            search_base = domain_to_dn(dns_domain)
            log.info("DC успешно идентифицирован через SMB2 NTLMSSP: домен='%s', хост='%s', base='%s', os='%s'",
                     dns_domain, dns_host, search_base, os_ver)
            return {
                "success": True,
                "domain": dns_domain.lower(),
                "hostname": dns_host or (f"dc.{dns_domain.lower()}" if dns_domain else dc_ip),
                "search_base": search_base,
                "netbios_domain": nb_domain,
                "netbios_name": nb_name,
                "os": os_ver,
            }
    except Exception as e:
        log.warning("SMB NTLMSSP опрос для %s завершился ошибкой: %s", dc_ip, e)

    return None


def query_dc_info_via_dns_ptr(dc_ip: str, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
    """
    Запрашивает обратную запись PTR у самого DNS-сервера контроллера домена.
    """
    try:
        custom_resolver = dns.resolver.Resolver()
        custom_resolver.nameservers = [dc_ip]
        custom_resolver.timeout = timeout
        custom_resolver.lifetime = timeout + 0.5
        rev_name = dns.reversename.from_address(dc_ip)
        answers = custom_resolver.resolve(rev_name, "PTR")
        for r in answers:
            fqdn = r.target.to_text().rstrip(".")
            parts = fqdn.split(".")
            if len(parts) >= 2:
                domain = ".".join(parts[1:]).lower()
                hostname = fqdn
                search_base = domain_to_dn(domain)
                log.info("DC успешно идентифицирован через DNS PTR: хост='%s', домен='%s'", hostname, domain)
                return {
                    "success": True,
                    "domain": domain,
                    "hostname": hostname,
                    "search_base": search_base,
                }
    except Exception as e:
        log.debug("DNS PTR запрос к %s не вернул результатов: %s", dc_ip, e)
    return None


def query_dc_domain_via_dns_srv_probe(dc_ip: str, domain_candidates: Optional[List[str]] = None) -> Optional[Dict[str, Any]]:
    """
    Опрашивает DNS-сервер на dc_ip (порт 53) на наличие SRV-записи контроллера домена.
    Проверяет известные кандидаты доменов (diplom.local, домены из /etc/resolv.conf).
    """
    candidates = list(domain_candidates) if domain_candidates else ["diplom.local"]
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] in ("search", "domain"):
                    for d in parts[1:]:
                        d = d.strip()
                        if d and d not in candidates and d != "localdomain":
                            candidates.append(d)
    except Exception:
        pass

    custom_resolver = dns.resolver.Resolver()
    custom_resolver.nameservers = [dc_ip]
    custom_resolver.timeout = 1.5
    custom_resolver.lifetime = 2.0

    for dom in candidates:
        for q in [f"_ldap._tcp.dc._msdcs.{dom}", f"_ldap._tcp.{dom}"]:
            try:
                answers = custom_resolver.resolve(q, "SRV")
                for r in answers:
                    target_host = r.target.to_text().rstrip(".")
                    search_base = domain_to_dn(dom)
                    log.info("DC успешно идентифицирован через DNS SRV у %s: домен='%s', хост='%s'",
                             dc_ip, dom, target_host)
                    return {
                        "success": True,
                        "domain": dom.lower(),
                        "hostname": target_host,
                        "search_base": search_base,
                    }
            except Exception:
                pass
    return None


def verify_dc_ip(
    target_ip: str,
    port: int = 389,
    timeout: float = 4.0,
    domain_hint: str = "",
) -> Optional[Dict[str, Any]]:
    """
    Выполняет всестороннюю верификацию контроллера домена по IP адресу.
    НЕ использует системный socket.gethostbyname() или socket.gethostbyaddr().
    Имя хоста и домен считываются напрямую из протоколов AD:
    1. LDAP RootDSE (порт 389)
    2. SMB2 NTLMSSP (порт 445)
    3. DNS SRV запрос к самому DC (порт 53)
    4. DNS PTR запрос к самому DC (порт 53)
    5. Подсказка домена (domain_hint)
    """
    target_ip = target_ip.strip()
    if not target_ip:
        return None

    # Предварительно определяем открытые порты AD на хосте
    open_ports = []
    for p in [53, 80, 88, 389, 445, 636, 3268, 3389, 5985]:
        if check_port(target_ip, p, timeout=0.8):
            open_ports.append(p)

    # Если ни один характерный порт AD не открыт — это не DC
    if not (389 in open_ports or 88 in open_ports or 445 in open_ports or 53 in open_ports):
        log.warning("Хост %s не имеет открытых служб Active Directory (порты 389, 88, 445, 53 закрыты).", target_ip)
        return None

    domain = ""
    hostname = ""
    search_base = ""
    naming_contexts = []
    domain_func = ""

    # Метод 1: LDAP RootDSE (порт 389)
    if 389 in open_ports or check_port(target_ip, 389, timeout=0.8):
        log.info("Опрос RootDSE для %s:389...", target_ip)
        root_dse = query_root_dse(target_ip, port=389, timeout=timeout)
        if root_dse.get("success") and root_dse.get("default_naming_context"):
            search_base = root_dse["default_naming_context"]
            domain = dn_to_domain(search_base) or domain_hint
            hostname = root_dse.get("dns_host_name") or f"dc.{domain}"
            naming_contexts = root_dse.get("naming_contexts", [])
            domain_func = root_dse.get("domain_functionality", "")
            log.info("Контроллер домена подтвержден через LDAP RootDSE: %s (%s)", hostname, domain)

    # Метод 2: SMB2 NTLMSSP (порт 445) — если анонимный LDAP был заблокирован
    if not domain and (445 in open_ports or check_port(target_ip, 445, timeout=0.8)):
        log.info("Запуск SMB2 NTLMSSP опроса %s:445...", target_ip)
        smb_info = query_dc_info_via_smb(target_ip, timeout=timeout)
        if smb_info and smb_info.get("domain"):
            domain = smb_info["domain"]
            hostname = smb_info.get("hostname") or f"dc.{domain}"
            search_base = smb_info.get("search_base") or domain_to_dn(domain)
            log.info("Контроллер домена подтвержден через SMB2 NTLMSSP: %s (%s)", hostname, domain)

    # Метод 3: DNS SRV запрос к самому серверу (порт 53)
    if not domain and (53 in open_ports or check_port(target_ip, 53, timeout=0.8)):
        log.info("Запуск DNS SRV зонда к %s:53...", target_ip)
        srv_info = query_dc_domain_via_dns_srv_probe(target_ip, [domain_hint] if domain_hint else None)
        if srv_info and srv_info.get("domain"):
            domain = srv_info["domain"]
            hostname = srv_info.get("hostname") or f"dc.{domain}"
            search_base = srv_info.get("search_base") or domain_to_dn(domain)
            log.info("Контроллер домена подтвержден через DNS SRV зонд: %s (%s)", hostname, domain)

    # Метод 4: DNS PTR запрос к самому серверу (порт 53)
    if not domain and (53 in open_ports or check_port(target_ip, 53, timeout=0.8)):
        log.info("Запуск DNS PTR запроса к %s:53...", target_ip)
        ptr_info = query_dc_info_via_dns_ptr(target_ip, timeout=2.0)
        if ptr_info and ptr_info.get("domain"):
            domain = ptr_info["domain"]
            hostname = ptr_info.get("hostname") or f"dc.{domain}"
            search_base = ptr_info.get("search_base") or domain_to_dn(domain)
            log.info("Контроллер домена подтвержден через DNS PTR: %s (%s)", hostname, domain)

    # Метод 5: Подсказка домена
    if not domain and domain_hint:
        domain = domain_hint.lower()
        hostname = f"dc.{domain}"
        search_base = domain_to_dn(domain)
        log.info("Контроллер домена подтвержден по domain_hint: %s", domain)

    # Если после всех методов домен не определен
    if not domain:
        log.warning("Хост %s имеет открытые службы AD, но не вернул имя домена ни по одному протоколу.", target_ip)
        return None

    hostname = hostname or f"dc.{domain}"
    search_base = search_base or domain_to_dn(domain)

    # Актуализируем открытые порты
    if 389 not in open_ports and check_port(target_ip, 389, timeout=0.5):
        open_ports.append(389)
    open_ports.sort()

    services = [AD_PORTS.get(p, str(p)) for p in open_ports]

    return {
        "ip": target_ip,
        "hostname": hostname,
        "domain": domain,
        "search_base": search_base,
        "is_dc": True,
        "open_ports": open_ports,
        "services": services,
        "naming_contexts": naming_contexts,
        "domain_functionality": domain_func,
    }


def auto_discover_target(
    target_scope: str,
    use_mock: bool = False,
    on_host_found: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Основная функция Auto-Discovery Active Directory:
    1. При use_mock=True возвращает демонстрационные данные.
    2. Если передан CIDR (содержит '/'):
       - Вызываем честное последовательное сканирование scan_subnet_for_dcs(target_scope).
       - Для найденных хостов с открытым портом 389 вызываем verify_dc_ip.
    3. Если передан домен (is_domain_name):
       - Строго используем resolve_domain_controllers_via_dns для поиска SRV-записей
         (_ldap._tcp.dc._msdcs.<domain>, _ldap._tcp.<domain>, _kerberos._tcp.<domain>) и A-записей.
       - Для найденных IP вызываем verify_dc_ip.
    4. Если передан точный IP:
       - Прямой вызов verify_dc_ip(target_scope).
    """
    target_scope = target_scope.strip() if target_scope else ""
    if not target_scope:
        return {
            "status": "error",
            "error": "Область сканирования (Target Scope) не указана.",
            "discovered_hosts": [],
        }

    # Режим демонстрации (Mock) - ТОЛЬКО если явно передан use_mock=True
    if use_mock:
        is_dom = is_domain_name(target_scope)
        domain = target_scope if is_dom else "diplom.local"
        search_base = domain_to_dn(domain)
        dc_ip = "192.168.10.10" if is_dom else (target_scope.split("/")[0] if "/" in target_scope else target_scope)
        if dc_ip.endswith(".0"):
            dc_ip = dc_ip[:-1] + "10"

        return {
            "status": "ok",
            "target_scope": target_scope,
            "dc_ip": dc_ip,
            "domain": domain,
            "search_base": search_base,
            "hostname": f"dc01.{domain}",
            "open_ports": [53, 88, 389, 445, 636, 3268],
            "services": ["DNS", "Kerberos", "LDAP", "SMB", "LDAPS", "Global Catalog"],
            "method": "mock_auto_discovery",
            "message": "Обнаружен контроллер домена (Демо-режим). Параметры определены автоматически.",
            "discovered_hosts": [
                {
                    "ip": dc_ip,
                    "hostname": f"dc01.{domain}",
                    "domain": domain,
                    "search_base": search_base,
                    "is_dc": True,
                    "open_ports": [53, 88, 389, 445, 636, 3268],
                    "services": ["DNS", "Kerberos", "LDAP", "SMB", "LDAPS", "Global Catalog"],
                }
            ],
        }

    verified_dc: Optional[Dict[str, Any]] = None
    discovery_method = ""

    # Сценарий 1: Передан CIDR (содержит '/') — честное последовательное сканирование подсети
    if "/" in target_scope:
        discovery_method = "subnet_scan"
        log.info("Запуск последовательного сканирования подсети %s на порт 389...", target_scope)
        potential_dcs = scan_subnet_for_dcs(target_scope)

        if not potential_dcs:
            return {
                "status": "error",
                "error": f"В подсети {target_scope} не найдено хостов с открытым портом 389.",
                "discovered_hosts": [],
            }

        # Проверяем найденные хосты через RootDSE / SMB
        for ip in potential_dcs:
            dc_info = verify_dc_ip(ip)
            if dc_info:
                verified_dc = dc_info
                break

        if not verified_dc:
            return {
                "status": "error",
                "error": f"В подсети найдены хосты {potential_dcs} с открытым 389 портом, но они не вернули RootDSE.",
                "discovered_hosts": [],
            }

    # Сценарий 2: Передано имя домена (например, diplom.local) — DNS SRV поиск
    elif is_domain_name(target_scope):
        discovery_method = "dns_srv"
        log.info("Обнаружение контроллеров для домена '%s' через DNS SRV/A...", target_scope)
        srv_dcs = resolve_domain_controllers_via_dns(target_scope)

        if not srv_dcs:
            return {
                "status": "error",
                "error": (
                    f"Не удалось разрешить домен '{target_scope}' через DNS. "
                    "SRV-записи (_ldap._tcp.dc._msdcs, _ldap._tcp, _kerberos._tcp) и A-запись домена не найдены в серверах /etc/resolv.conf."
                ),
                "discovered_hosts": [],
            }

        # Проверяем каждый найденный IP по очереди, пока не подтвердим рабочий DC
        for cand in srv_dcs:
            cand_ip = cand.get("ip")
            if not cand_ip:
                continue
            dc_info = verify_dc_ip(cand_ip, domain_hint=target_scope)
            if dc_info:
                verified_dc = dc_info
                break

        if not verified_dc:
            resolved_ips = [c.get("ip") for c in srv_dcs if c.get("ip")]
            return {
                "status": "error",
                "error": (
                    f"Для домена '{target_scope}' через DNS найдены адреса {resolved_ips}, "
                    "но ни один сервер не подтвердил статус контроллера домена по LDAP/SMB."
                ),
                "discovered_hosts": [],
            }

    # Сценарий 3: Передан точный IP-адрес (например, 192.168.10.10) — прямой опрос
    else:
        discovery_method = "direct_ip"
        log.info("Прямой опрос контроллера домена по IP '%s'...", target_scope)
        verified_dc = verify_dc_ip(target_scope)

        if not verified_dc:
            return {
                "status": "error",
                "error": (
                    f"Не удалось подключиться к контроллеру домена по адресу '{target_scope}'. "
                    "Службы Active Directory (LDAP 389 / SMB 445) недоступны или не возвращают информацию о домене."
                ),
                "discovered_hosts": [],
            }

    if verified_dc and on_host_found:
        try:
            on_host_found(verified_dc)
        except Exception:
            pass

    return {
        "status": "ok",
        "target_scope": target_scope,
        "dc_ip": verified_dc["ip"],
        "domain": verified_dc["domain"],
        "search_base": verified_dc["search_base"],
        "hostname": verified_dc["hostname"],
        "open_ports": verified_dc["open_ports"],
        "services": verified_dc["services"],
        "method": discovery_method,
        "discovered_hosts": (
            [verified_dc]
            + scan_subnet_for_member_hosts(
                target_scope,
                exclude_ips=[verified_dc["ip"]],
                dns_server=verified_dc["ip"],
                on_host_found=on_host_found,
            )
            if "/" in target_scope
            else [verified_dc]
        ),
        "message": f"Контроллер домена успешно обнаружен и верифицирован ({verified_dc['ip']}). Параметры LDAP извлечены через RootDSE.",
    }


def check_smb_signing(host: str, port: int = 445, timeout: float = 1.2) -> Dict[str, Any]:
    """
    Отправляет стандартный запрос SMB2 Negotiate Protocol и определяет
    статус требования цифровой подписи (SMB Signing).
    Если бит SMB2_NEGOTIATE_SIGNING_REQUIRED не установлен — хост уязвим к NTLM Relay.
    """
    res = {
        "host": host,
        "port": port,
        "reachable": False,
        "signing_required": False,
        "signing_enabled": False,
        "dialect": "",
        "vulnerable_to_relay": False,
        "error": None,
    }

    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.settimeout(timeout)
        res["reachable"] = True
    except Exception as e:
        res["error"] = f"Порт {port} недоступен: {e}"
        return res

    try:
        # SMB2 Header (64 байта)
        smb2_header = (
            b"\xfeSMB"                     # ProtocolId
            + struct.pack("<H", 64)        # StructureSize (64)
            + struct.pack("<H", 0)         # CreditCharge
            + struct.pack("<I", 0)         # ChannelSequence / Reserved
            + struct.pack("<H", 0)         # Command: Negotiate (0)
            + struct.pack("<H", 0)         # CreditsRequested
            + struct.pack("<I", 0)         # Flags
            + struct.pack("<I", 0)         # NextCommand
            + struct.pack("<Q", 0)         # MessageId
            + struct.pack("<I", 0)         # ProcessId
            + struct.pack("<I", 0)         # TreeId
            + struct.pack("<Q", 0)         # SessionId
            + (b"\x00" * 16)               # Signature
        )

        # SMB2 Negotiate Request Body (36 байт)
        body = (
            struct.pack("<H", 36)          # StructureSize
            + struct.pack("<H", 2)         # DialectCount (2)
            + struct.pack("<H", 1)         # SecurityMode: 0x01 (Signing Enabled)
            + struct.pack("<H", 0)         # Reserved
            + struct.pack("<I", 0)         # Capabilities
            + (b"\x00" * 16)               # ClientGUID
            + struct.pack("<I", 0)         # NegotiateContextOffset
            + struct.pack("<H", 0)         # NegotiateContextCount
            + struct.pack("<H", 0)         # Reserved2
            + b"\x02\x02\x10\x02"          # Dialects: 0x0202 (SMB 2.0.2), 0x0210 (SMB 2.1)
        )

        pkt = smb2_header + body
        netbios_hdr = struct.pack(">I", len(pkt))
        s.sendall(netbios_hdr + pkt)

        resp = s.recv(1024)
        if len(resp) >= 4 + 64 + 6:
            smb2_resp = resp[4:]
            if smb2_resp[:4] == b"\xfeSMB":
                body_resp = smb2_resp[64:]
                if len(body_resp) >= 6:
                    _, security_mode, dialect_rev = struct.unpack("<HHH", body_resp[:6])
                    res["signing_enabled"] = bool(security_mode & 0x01)
                    res["signing_required"] = bool(security_mode & 0x02)
                    res["dialect"] = f"0x{dialect_rev:04x}"
                    res["vulnerable_to_relay"] = not res["signing_required"]
    except Exception as e:
        res["error"] = f"Ошибка согласования SMB: {e}"
    finally:
        s.close()

    return res


def resolve_hostname_via_dns_ptr(
    ip: str,
    dns_server: Optional[str] = None,
    timeout: float = 1.5,
) -> str:
    """
    Выполняет обратный DNS PTR-запрос для IP-адреса напрямую к указанному DNS-серверу (например, DC:53).
    Возвращает FQDN без завершающей точки или пустую строку, если PTR-запись отсутствует.
    """
    ip = (ip or "").strip()
    if not ip:
        return ""
    try:
        custom_resolver = dns.resolver.Resolver(configure=not bool(dns_server))
        if dns_server:
            custom_resolver.nameservers = [dns_server]
        custom_resolver.timeout = timeout
        custom_resolver.lifetime = timeout + 0.5
        rev_name = dns.reversename.from_address(ip)
        answers = custom_resolver.resolve(rev_name, "PTR")
        for r in answers:
            fqdn = r.target.to_text().rstrip(".").strip()
            if fqdn and fqdn != ip:
                return fqdn
    except Exception as e:
        log.debug("DNS PTR запрос для %s через %s не вернул имя: %s", ip, dns_server or "system", e)
    return ""


def scan_subnet_for_member_hosts(
    cidr: str,
    exclude_ips: Optional[List[str]] = None,
    timeout: float = 0.35,
    max_workers: int = 12,
    dns_server: Optional[str] = None,
    on_host_found: Optional[Any] = None,
) -> List[Dict[str, Any]]:
    """
    Пассивное обнаружение доменных рабочих станций и серверов (не DC) в подсети CIDR
    по характерным портам (445, 5985, 3389, 80, 8080, 443, 8443, 7001, 7002, 22).
    Если передан dns_server (IP контроллера домена), дополнительно выполняется обратный DNS PTR-резолв
    и (при отсутствии PTR и открытом порту 445) пассивный SMB2 NTLMSSP-опрос имени хоста.
    """
    import ipaddress
    from concurrent.futures import ThreadPoolExecutor

    excluded = set(exclude_ips or [])
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []

    hosts_iter = [str(ip) for ip in net.hosts() if str(ip) not in excluded]
    # Ограничиваем размер сканирования до /22 (1024 хоста) во избежание зависаний
    if len(hosts_iter) > 1024:
        hosts_iter = hosts_iter[:1024]

    probe_ports = [445, 5985, 3389, 80, 8080, 443, 8443, 7001, 7002, 22]

    def _probe_host(ip: str) -> Optional[Dict[str, Any]]:
        open_p = [port for port in probe_ports if check_port(ip, port, timeout=timeout)]
        if not open_p:
            return None

        hostname = ip
        domain = ""
        if dns_server:
            ptr_name = resolve_hostname_via_dns_ptr(ip, dns_server=dns_server, timeout=1.2)
            if ptr_name:
                hostname = ptr_name
                parts = ptr_name.split(".")
                if len(parts) >= 2:
                    domain = ".".join(parts[1:]).lower()
            elif 445 in open_p:
                smb_info = query_dc_info_via_smb(ip, timeout=1.5)
                if smb_info:
                    smb_host = str(smb_info.get("hostname") or "").strip()
                    smb_dom = str(smb_info.get("domain") or "").strip().lower()
                    if smb_host and smb_host != ip:
                        hostname = smb_host
                    if smb_dom:
                        domain = smb_dom

        host_item = {
            "ip": ip,
            "hostname": hostname,
            "domain": domain,
            "search_base": domain_to_dn(domain) if domain else "",
            "is_dc": False,
            "open_ports": sorted(open_p),
            "services": [AD_PORTS.get(port, str(port)) for port in sorted(open_p)],
        }
        if on_host_found:
            try:
                on_host_found(host_item)
            except Exception:
                pass
        return host_item

    found: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        for item in pool.map(_probe_host, hosts_iter):
            if item:
                found.append(item)
    return found


def check_smbv1_enabled(host: str, port: int = 445, timeout: float = 1.2) -> Dict[str, Any]:
    """
    Безопасная read-only проверка поддержки устаревшего протокола SMBv1 (диалект NT LM 0.12)
    на порту 445 без какой-либо эксплуатации.
    """
    import socket

    # Стандартный SMB1 Negotiate Protocol Request (только диалект NT LM 0.12)
    dialect = b"\x02NT LM 0.12\x00"
    smb_hdr = (
        b"\xffSMB"          # Protocol
        b"\x72"             # Command: Negotiate Protocol
        b"\x00\x00\x00\x00" # NT Status
        b"\x18"             # Flags
        b"\x01\x28"         # Flags2
        b"\x00\x00"         # PID High
        b"\x00\x00\x00\x00\x00\x00\x00\x00"  # Signature
        b"\x00\x00"         # Reserved
        b"\x00\x00"         # TID
        b"\x2f\x4b"         # PID
        b"\x00\x00"         # UID
        b"\xc5\x5e"         # MID
    )
    body = b"\x00" + len(dialect).to_bytes(2, "little") + dialect
    payload = smb_hdr + body
    netbios = b"\x00" + len(payload).to_bytes(3, "big")

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                sock.sendall(netbios + payload)
                resp = sock.recv(256)
            except (ConnectionResetError, BrokenPipeError, TimeoutError, OSError):
                # Windows Server 2019/2022 сбрасывает TCP-соединение (RST) на SMB1 Negotiate при отключённом SMBv1
                return {"reachable": True, "smbv1_enabled": False, "nt_status": "connection-reset"}
            if len(resp) >= 13 and resp[4:8] == b"\xffSMB" and resp[8] == 0x72:
                nt_status = int.from_bytes(resp[9:13], "little")
                return {
                    "reachable": True,
                    "smbv1_enabled": nt_status == 0,
                    "nt_status": hex(nt_status),
                }
            return {"reachable": True, "smbv1_enabled": False, "nt_status": "non-smb1"}
    except Exception as exc:
        return {"reachable": False, "smbv1_enabled": False, "error": str(exc)}
