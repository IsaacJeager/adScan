import json
import struct
import sys
import urllib.error
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = REPO_ROOT / "web" / "ad-scanner"
for p in (str(REPO_ROOT), str(WEB_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import advanced_audits  # noqa: E402
import scanner  # noqa: E402
from config import TargetConfig  # noqa: E402
from graph.ingest import load_graph_export  # noqa: E402


def _make_cfg() -> TargetConfig:
    return TargetConfig(
        dc_ip="192.168.10.10",
        domain="diplom.local",
        search_base="dc=diplom,dc=local",
        ldap_port=389,
        use_ssl=False,
        scan_mode="unauthenticated",
        audit_smb=True,
    )


def test_adcs_esc8_http_detects_401_and_ignores_404():
    res = scanner.ScanResult(scan_mode="unauthenticated", target_dc="192.168.10.10", target_domain="diplom.local")
    err_401 = urllib.error.HTTPError("http://192.168.10.10/certsrv/", 401, "Unauthorized", {}, None)
    with patch("urllib.request.urlopen", side_effect=err_401):
        advanced_audits._audit_adcs_esc8_http("192.168.10.10", res, scanner.Finding)

    assert res.vulnerable == 1
    assert "ESC8" in (res.findings[0].vulnerability or "")
    assert res.findings[0].severity == "high"

    res_safe = scanner.ScanResult(scan_mode="unauthenticated")
    err_404 = urllib.error.HTTPError("http://192.168.10.10/certsrv/", 404, "Not Found", {}, None)
    with patch("urllib.request.urlopen", side_effect=err_404):
        advanced_audits._audit_adcs_esc8_http("192.168.10.10", res_safe, scanner.Finding)
    assert res_safe.vulnerable == 0


def test_ldaps_availability_passive_vulnerable_and_safe():
    cfg = _make_cfg()
    res_vuln = scanner.ScanResult(scan_mode="unauthenticated")
    with patch("socket.create_connection", side_effect=OSError("Connection refused")):
        advanced_audits._audit_ldaps_availability_passive(cfg, "192.168.10.10", res_vuln, scanner.Finding)
    assert res_vuln.vulnerable == 1
    assert "T1557" in (res_vuln.findings[0].vulnerability or "")

    res_safe = scanner.ScanResult(scan_mode="unauthenticated")
    fake_ssock = MagicMock()
    fake_ssock.__enter__.return_value = fake_ssock
    fake_ssock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = fake_ssock
    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock
    with patch("socket.create_connection", return_value=fake_sock), patch("ssl.create_default_context", return_value=fake_ctx):
        advanced_audits._audit_ldaps_availability_passive(cfg, "192.168.10.10", res_safe, scanner.Finding)
    assert res_safe.vulnerable == 0
    assert res_safe.safe == 1


def test_dns_axfr_passive_allowed_vs_refused():
    # Фикстура ответа DNS: RCODE=0, ANCOUNT=2 (перенос зоны разрешён)
    allowed_hdr = struct.pack("!HHHHHH", 0x4144, 0x8400, 1, 2, 0, 0)
    allowed_wire = struct.pack("!H", len(allowed_hdr)) + allowed_hdr
    sock_allow = MagicMock()
    sock_allow.__enter__.return_value = sock_allow
    sock_allow.recv.side_effect = [allowed_wire[:2], allowed_wire[2:]]

    res_vuln = scanner.ScanResult(scan_mode="unauthenticated")
    with patch("socket.create_connection", return_value=sock_allow):
        advanced_audits._audit_dns_axfr_passive("diplom.local", "192.168.10.10", res_vuln, scanner.Finding)
    assert res_vuln.vulnerable == 1
    assert "T1590.002" in (res_vuln.findings[0].vulnerability or "")

    # Фикстура ответа DNS: RCODE=5 (REFUSED), ANCOUNT=0
    refused_hdr = struct.pack("!HHHHHH", 0x4144, 0x8405, 1, 0, 0, 0)
    refused_wire = struct.pack("!H", len(refused_hdr)) + refused_hdr
    sock_refuse = MagicMock()
    sock_refuse.__enter__.return_value = sock_refuse
    sock_refuse.recv.side_effect = [refused_wire[:2], refused_wire[2:]]

    res_safe = scanner.ScanResult(scan_mode="unauthenticated")
    with patch("socket.create_connection", return_value=sock_refuse):
        advanced_audits._audit_dns_axfr_passive("diplom.local", "192.168.10.10", res_safe, scanner.Finding)
    assert res_safe.vulnerable == 0
    assert res_safe.safe == 1


def test_unauthenticated_scan_end_to_end_and_neo4j_ingest_compatibility(tmp_path):
    cfg = _make_cfg()
    res = scanner.ScanResult(
        scan_mode="unauthenticated",
        target_dc="192.168.10.10",
        target_domain="diplom.local",
        discovered_hosts=[
            {"ip": "192.168.10.10", "hostname": "WIN-VG40QU2H943.diplom.local", "open_ports": [53, 80, 389, 445, 3389]},
            {"ip": "192.168.10.20", "hostname": "WS01.diplom.local", "open_ports": [445, 5985]},
        ],
    )

    fake_server = MagicMock()
    fake_server.info = SimpleNamespace(
        other={
            "dnsHostName": ["WIN-VG40QU2H943.diplom.local"],
            "defaultNamingContext": ["DC=diplom,DC=local"],
            "domainFunctionality": ["7"],
        }
    )
    fake_conn = MagicMock()
    fake_conn.entries = []

    def fake_smb(host: str):
        if host == "192.168.10.10":
            return {"reachable": True, "signing_enabled": True, "vulnerable_to_relay": False}
        return {"reachable": True, "signing_enabled": True, "vulnerable_to_relay": True}

    err_401 = urllib.error.HTTPError("http://192.168.10.10/certsrv/", 401, "Unauthorized", {}, None)

    with (
        patch.object(scanner, "Server", return_value=fake_server),
        patch.object(scanner, "Connection", return_value=fake_conn),
        patch.object(scanner, "check_smb_signing", side_effect=fake_smb),
        patch("urllib.request.urlopen", side_effect=err_401),
        patch("socket.create_connection", side_effect=OSError("closed")),
    ):
        out = scanner._run_unauthenticated_scan(cfg, res, "192.168.10.10")

    # Проверяем, что найдены SMB Signing на WS01, ESC8, LDAPS, WinRM 5985 и RDP 3389 на DC
    vulns = [f.vulnerability for f in out.findings if f.status == "vulnerable"]
    assert any("SMB Signing" in (v or "") for v in vulns)
    assert any("ESC8" in (v or "") for v in vulns)
    assert any("LDAPS" in (v or "") for v in vulns)
    assert any("WinRM" in (v or "") for v in vulns)
    assert any("RDP" in (v or "") for v in vulns)

    # Проверяем совместимость graph_payload с graph/ingest.py
    assert out.graph_payload is not None
    export_file = tmp_path / "blackbox_graph.json"
    export_file.write_text(json.dumps(out.graph_payload), encoding="utf-8")
    normalized = load_graph_export(export_file)
    assert len(normalized["nodes"]) >= 4
    edge_types = {e["type"] for e in normalized["edges"]}
    assert "SMB_SIGNING_DISABLED" in edge_types
    assert "ADCS_ESC8_HTTP" in edge_types
    assert "LDAPS_UNAVAILABLE" in edge_types
