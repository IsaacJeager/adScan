"""
Пассивный фингерпринтинг сервисов (HTTP/HTTPS-заголовки, страницы ошибок, TCP-баннеры),
сопоставление версий с офлайн-базой бюллетеней и парсер готовых JSONL-отчётов.
"""
from __future__ import annotations

import json
import re
import socket
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ADVISORIES_PATH = PROJECT_ROOT / "data" / "service_advisories.json"

HTTP_PORTS = {80, 443, 8080, 8443, 7001, 7002}
HTTPS_PORTS = {443, 8443, 7002}
BANNER_PORTS = {22}

# Порядок важен: Apache Tomcat проверяется раньше общего Apache httpd
HTTP_VERSION_SIGNATURES: List[Tuple[str, str, re.Pattern[str]]] = [
    ("apache", "tomcat", re.compile(r"Apache Tomcat/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("oracle", "weblogic_server", re.compile(r"WebLogic(?:\s+Server)?[/\s]+(\d+\.\d+(?:\.\d+){0,3})", re.IGNORECASE)),
    ("microsoft", "iis", re.compile(r"Microsoft-IIS/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("nginx", "nginx", re.compile(r"nginx/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("apache", "http_server", re.compile(r"Apache/(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
]

ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Не следует по 301/302-редиректам, чтобы читать заголовки напрямую и не выходить за scope."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _version_tuple(ver: str) -> Tuple[int, ...]:
    nums = [int(part) for part in re.findall(r"\d+", str(ver or ""))]
    return tuple(nums)


def _compare_versions(left: str, right: str) -> int:
    a = list(_version_tuple(left))
    b = list(_version_tuple(right))
    max_len = max(len(a), len(b))
    a.extend([0] * (max_len - len(a)))
    b.extend([0] * (max_len - len(b)))
    return (a > b) - (a < b)


def build_cpe(vendor: str, product: str, version: str = "") -> str:
    v = (vendor or "*").strip().lower()
    p = (product or "*").strip().lower()
    ver = (version or "*").strip()
    return f"cpe:2.3:a:{v}:{p}:{ver}:*:*:*:*:*:*:*"


def _fetch_http_headers_and_snippet(url: str, timeout: float = 2.0) -> Tuple[Optional[int], Dict[str, str], str]:
    handlers: List[Any] = [_NoRedirectHandler()]
    if url.startswith("https://"):
        ctx = ssl._create_unverified_context()
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "adScan-Passive/2.0"})
    try:
        with opener.open(req, timeout=timeout) as resp:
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


def _read_tcp_banner(ip: str, port: int, timeout: float = 1.5) -> str:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            return sock.recv(512).decode("utf-8", errors="ignore").strip()
    except Exception:
        return ""


def detect_http_service(headers: Dict[str, str], body: str) -> Optional[Dict[str, str]]:
    """Выделяет (vendor, product, version, cpe) из заголовков HTTP и фрагмента HTML."""
    header_blob = " | ".join(
        str(headers.get(k, ""))
        for k in ("server", "x-powered-by", "x-aspnet-version", "location", "www-authenticate")
    )
    combined = f"{header_blob}\n{body}"

    for vendor, product, pat in HTTP_VERSION_SIGNATURES:
        match = pat.search(header_blob) or pat.search(body)
        if match:
            ver = match.group(1)
            return {
                "vendor": vendor,
                "product": product,
                "version": ver,
                "cpe": build_cpe(vendor, product, ver),
                "matched_text": match.group(0),
            }

    low = combined.lower()
    if "tomcat" in low or "coyote" in low:
        return {"vendor": "apache", "product": "tomcat", "version": "", "cpe": build_cpe("apache", "tomcat"), "matched_text": "tomcat/coyote"}
    if "weblogic" in low or "x-oracle-dms-ecid" in headers:
        return {"vendor": "oracle", "product": "weblogic_server", "version": "", "cpe": build_cpe("oracle", "weblogic_server"), "matched_text": "weblogic"}
    if "microsoft-iis" in low or "asp.net" in low:
        return {"vendor": "microsoft", "product": "iis", "version": "", "cpe": build_cpe("microsoft", "iis"), "matched_text": "iis/asp.net"}
    if "nginx" in low:
        return {"vendor": "nginx", "product": "nginx", "version": "", "cpe": build_cpe("nginx", "nginx"), "matched_text": "nginx"}
    if "server" in headers and "apache" in headers["server"].lower():
        return {"vendor": "apache", "product": "http_server", "version": "", "cpe": build_cpe("apache", "http_server"), "matched_text": "apache"}
    return None


def detect_banner_service(banner: str) -> Optional[Dict[str, str]]:
    if not banner:
        return None
    m = re.search(r"SSH-\d+\.\d+-OpenSSH[_-](\d+\.\d+(?:p\d+|\.\d+)?)", banner, re.IGNORECASE)
    if m:
        ver = m.group(1)
        return {
            "vendor": "openbsd",
            "product": "openssh",
            "version": ver,
            "cpe": build_cpe("openbsd", "openssh", ver),
            "matched_text": m.group(0),
        }
    return None


def fingerprint_host_services(ip: str, open_ports: List[int], timeout: float = 2.0) -> List[Dict[str, Any]]:
    """Собирает пассивные отпечатки сервисов со всех релевантных открытых портов хоста."""
    results: List[Dict[str, Any]] = []
    for port in sorted(set(int(p) for p in open_ports)):
        if port in HTTP_PORTS:
            scheme = "https" if port in HTTPS_PORTS else "http"
            base = f"{scheme}://{ip}:{port}"
            code, headers, body = _fetch_http_headers_and_snippet(f"{base}/", timeout=timeout)
            if code is None:
                continue
            detected = detect_http_service(headers, body)
            if not detected or not detected.get("version"):
                _, err_hdrs, err_body = _fetch_http_headers_and_snippet(f"{base}/adscan-fp-probe", timeout=timeout)
                err_detected = detect_http_service({**headers, **err_hdrs}, err_body)
                if err_detected and (not detected or err_detected.get("version")):
                    detected = err_detected
            if detected:
                results.append(
                    {
                        "ip": ip,
                        "port": port,
                        "scheme": scheme,
                        "status_code": code,
                        "server_header": headers.get("server", ""),
                        "x_powered_by": headers.get("x-powered-by", ""),
                        "source": "passive-http",
                        **detected,
                    }
                )
        elif port in BANNER_PORTS:
            banner = _read_tcp_banner(ip, port, timeout=min(timeout, 1.5))
            detected = detect_banner_service(banner)
            if detected:
                results.append(
                    {
                        "ip": ip,
                        "port": port,
                        "scheme": "tcp",
                        "status_code": None,
                        "server_header": banner[:120],
                        "x_powered_by": "",
                        "source": "passive-banner",
                        **detected,
                    }
                )
    return results


def load_advisories(path: Optional[Path] = None, include_examples: bool = False) -> List[Dict[str, Any]]:
    """Загружает офлайн-базу бюллетеней из data/service_advisories.json."""
    target = Path(path) if path else DEFAULT_ADVISORIES_PATH
    if not target.exists():
        return []
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return []
    items = raw.get("advisories") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if item.get("example") and not include_examples:
            continue
        out.append(item)
    return out


def match_advisories(
    vendor: str,
    product: str,
    version: str,
    advisories: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Сопоставляет (vendor, product, version) с диапазонами версий из базы бюллетеней."""
    if not vendor or not product or not version or not _version_tuple(version):
        return []
    v_low = vendor.strip().lower()
    p_low = product.strip().lower()
    matched: List[Dict[str, Any]] = []

    for adv in advisories:
        if str(adv.get("vendor", "")).strip().lower() != v_low:
            continue
        if str(adv.get("product", "")).strip().lower() != p_low:
            continue
        affected_min = str(adv.get("affected_min") or "").strip()
        affected_below = str(adv.get("affected_below") or "").strip()
        affected_max = str(adv.get("affected_max") or "").strip()
        if not affected_below and not affected_max:
            continue
        if affected_min and _compare_versions(version, affected_min) < 0:
            continue
        if affected_below and _compare_versions(version, affected_below) >= 0:
            continue
        if affected_max and _compare_versions(version, affected_max) > 0:
            continue
        matched.append(adv)
    return matched


def _extract_host_ip(rec: Dict[str, Any]) -> str:
    ip = str(rec.get("ip") or "").strip()
    if ip:
        return ip
    for key in ("matched-at", "url", "host"):
        val = str(rec.get(key) or "").strip()
        if not val:
            continue
        parsed = urlparse(val if "://" in val else f"http://{val}")
        if parsed.hostname:
            return parsed.hostname
    return "unknown"


def parse_external_jsonl_findings(raw_text: str, source_name: str = "external-jsonl") -> Dict[str, Any]:
    """
    Парсит готовый JSONL-отчёт внешнего сканера (совместим с полями template-id, info, host, ip, matched-at)
    без запуска внешних утилит.
    """
    findings: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    skipped = 0

    for line in (raw_text or "").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            rec = json.loads(s)
        except Exception:
            skipped += 1
            continue
        if not isinstance(rec, dict):
            skipped += 1
            continue

        info = rec.get("info") if isinstance(rec.get("info"), dict) else {}
        classification = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        cve_raw = classification.get("cve-id") or rec.get("cve_id") or []
        cves = [str(c) for c in (cve_raw if isinstance(cve_raw, list) else [cve_raw]) if c]

        sev = str(info.get("severity") or rec.get("severity") or "info").strip().lower()
        if sev not in ALLOWED_SEVERITIES:
            sev = "info"

        host_ip = _extract_host_ip(rec)
        tpl_id = str(rec.get("template-id") or rec.get("id") or "external-finding").strip()
        title = str(info.get("name") or rec.get("name") or tpl_id).strip()
        matched_at = str(rec.get("matched-at") or rec.get("host") or host_ip).strip()
        desc = str(info.get("description") or rec.get("description") or "").strip()
        rem = str(info.get("remediation") or rec.get("remediation") or "Сверить с официальным бюллетенем вендора и применить обновление.").strip()

        item = {
            "source": source_name,
            "verification_status": "external-import (unverified)",
            "template_id": tpl_id,
            "title": title,
            "severity": sev,
            "host_ip": host_ip,
            "matched_at": matched_at,
            "cve_ids": cves,
            "description": desc,
            "remediation": rem,
        }
        findings.append(item)

        if sev in {"medium", "high", "critical"}:
            edges.append(
                {
                    "from_id": "unauth_net",
                    "to_id": f"host:{host_ip}",
                    "relation": "POTENTIAL_SERVICE_CVE",
                    "label": cves[0] if cves else tpl_id,
                    "source": source_name,
                    "verification_status": "external-import (unverified)",
                }
            )

    return {
        "source": source_name,
        "count": len(findings),
        "skipped_lines": skipped,
        "findings": findings,
        "graph_edges": edges,
    }
