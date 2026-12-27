import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = REPO_ROOT / "web" / "ad-scanner"
for p in (str(REPO_ROOT), str(WEB_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import advanced_audits  # noqa: E402
import network_discovery  # noqa: E402
import scanner  # noqa: E402
from graph.risk_engine import (  # noqa: E402
    compute_exact_min_cut,
    compute_noisy_or_risk,
    compute_optimal_remediation_plan,
)


def test_noisy_or_and_exact_min_cut_on_blackbox_graph():
    nodes = [
        {"id": "unauth_net", "label": "[Unauthenticated Network]", "high_value": False},
        {"id": "dc:192.168.10.10", "label": "DC01.diplom.local", "high_value": True},
        {"id": "domain:diplom.local", "label": "diplom.local", "high_value": True},
    ]
    edges = [
        {"from_id": "unauth_net", "to_id": "dc:192.168.10.10", "relation": "EXPOSED_WINRM_HTTP"},
        {"from_id": "unauth_net", "to_id": "dc:192.168.10.10", "relation": "SMBV1_ENABLED"},
    ]
    plan = compute_optimal_remediation_plan(nodes, edges, max_hops=4, max_steps=5)
    assert plan["initial_paths"] >= 1
    assert plan["remaining_paths"] == 0
    assert plan["full_mitigation_achieved"] is True
    assert 0.0 < plan["initial_compromise_prob"] <= 1.0
    assert plan["projected_compromise_prob"] == 0.0
    assert plan["exact_min_cut_cost"] == 2.7  # 1.5 (WinRM) + 1.2 (SMBv1)
    assert plan["approximation_ratio"] == 1.0


def test_exact_min_cut_empty_paths():
    res = compute_exact_min_cut([], [], [])
    assert res["exact_min_cut_cost"] == 0.0
    assert res["exact_min_cut_edges"] == []
    assert compute_noisy_or_risk([]) == 0.0


def test_scan_subnet_for_member_hosts_excludes_dc_and_finds_workstation():
    def fake_port(ip: str, port: int, timeout: float = 0.5) -> bool:
        return ip == "192.168.10.20" and port in (445, 5985)

    with patch.object(network_discovery, "check_port", side_effect=fake_port):
        found = network_discovery.scan_subnet_for_member_hosts(
            "192.168.10.0/27", exclude_ips=["192.168.10.10"], timeout=0.05
        )
    assert len(found) == 1
    assert found[0]["ip"] == "192.168.10.20"
    assert found[0]["is_dc"] is False
    assert found[0]["open_ports"] == [445, 5985]


def test_check_smbv1_enabled_detects_smb1_and_safe_smb2():
    smb1_resp = b"\x00\x00\x00\x20\xffSMB\x72\x00\x00\x00\x00" + b"\x00" * 20
    sock_vuln = MagicMock()
    sock_vuln.__enter__.return_value = sock_vuln
    sock_vuln.recv.return_value = smb1_resp
    with patch("socket.create_connection", return_value=sock_vuln):
        out = network_discovery.check_smbv1_enabled("192.168.10.20")
    assert out["reachable"] is True
    assert out["smbv1_enabled"] is True

    smb2_resp = b"\x00\x00\x00\x20\xfeSMB" + b"\x00" * 24
    sock_safe = MagicMock()
    sock_safe.__enter__.return_value = sock_safe
    sock_safe.recv.return_value = smb2_resp
    with patch("socket.create_connection", return_value=sock_safe):
        out_safe = network_discovery.check_smbv1_enabled("192.168.10.10")
    assert out_safe["reachable"] is True
    assert out_safe["smbv1_enabled"] is False


def test_ldaps_detects_weak_tls_protocol():
    cfg = scanner.TargetConfig(dc_ip="192.168.10.10", domain="diplom.local", search_base="dc=diplom,dc=local")
    res = scanner.ScanResult(scan_mode="unauthenticated")

    fake_ssock = MagicMock()
    fake_ssock.__enter__.return_value = fake_ssock
    fake_ssock.cipher.return_value = ("AES128-SHA", "TLSv1", 128)
    fake_ssock.version.return_value = "TLSv1"
    fake_ssock.getpeercert.return_value = None
    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = fake_ssock
    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock

    with patch("socket.create_connection", return_value=fake_sock), patch("ssl.create_default_context", return_value=fake_ctx):
        advanced_audits._audit_ldaps_availability_passive(cfg, "192.168.10.10", res, scanner.Finding)

    assert res.vulnerable == 1
    assert "Weak LDAPS" in (res.findings[0].vulnerability or "")
    assert res.findings[0].severity == "high"


def test_check_smbv1_enabled_treats_tcp_reset_as_disabled():
    sock_rst = MagicMock()
    sock_rst.__enter__.return_value = sock_rst
    sock_rst.recv.side_effect = ConnectionResetError("Connection reset by peer")
    with patch("socket.create_connection", return_value=sock_rst):
        out = network_discovery.check_smbv1_enabled("192.168.10.10")
    assert out["reachable"] is True
    assert out["smbv1_enabled"] is False
    assert out["nt_status"] == "connection-reset"


def test_exposure_edge_scores_as_medium_not_critical():
    from graph.risk_engine import score_attack_path

    scored = score_attack_path(["EXPOSED_WINRM_HTTP"], source_name="[Unauthenticated Network]", hops=1)
    assert scored["severity"] == "medium"
    assert scored["weighted_risk"] == 3.8
    assert scored["cvss_severity"] == "medium"
    assert scored["cvss_score"] < 7.0


def test_tomcat_passive_audit_detects_legacy_branch_eol_and_manager():
    def fake_fetch(url: str, timeout: float = 2.0):
        if url == "http://192.168.10.20:8080/":
            return 200, {"server": ""}, "<title>Apache Tomcat/9.0.124</title>"
        if url.endswith("/manager/html"):
            return 403, {}, "Forbidden"
        if url == "http://192.168.10.21:8080/":
            return 200, {}, "<title>Apache Tomcat/8.5.50</title>"
        if url.endswith("/host-manager/html"):
            return 401, {"www-authenticate": 'Basic realm="Tomcat"'}, "Unauthorized"
        return 404, {}, ""

    res = scanner.ScanResult(scan_mode="unauthenticated")
    with patch.object(advanced_audits, "_fetch_http_passive", side_effect=fake_fetch):
        advanced_audits._audit_tomcat_passive(["192.168.10.20", "192.168.10.21"], res, scanner.Finding)

    by_key = {(f.username, f.status, f.severity): f.vulnerability or f.display_name for f in res.findings}
    assert ("Tomcat@192.168.10.20", "vulnerable", "medium") in by_key
    assert ("TomcatManager@192.168.10.20", "safe", "none") in by_key
    assert ("Tomcat@192.168.10.21", "vulnerable", "high") in by_key
    assert ("TomcatManager@192.168.10.21", "vulnerable", "high") in by_key


def test_blast_radius_caps_exposure_only_vectors_below_critical():
    from graph.risk_engine import compute_blast_radius

    nodes = [
        {"id": "unauth_net", "label": "[Unauthenticated Network]", "high_value": False},
        {"id": "dc", "label": "WIN-VG40QU2H943.diplom.local", "high_value": True},
        {"id": "win10", "label": "192.168.10.20", "high_value": False},
        {"id": "dom", "label": "diplom.local", "high_value": True},
    ]
    edges = [
        {"from_id": "unauth_net", "to_id": "dc", "relation": "EXPOSED_WINRM_HTTP"},
        {"from_id": "unauth_net", "to_id": "win10", "relation": "SMB_SIGNING_DISABLED"},
        {"from_id": "unauth_net", "to_id": "win10", "relation": "OUTDATED_TOMCAT"},
        {"from_id": "unauth_net", "to_id": "win10", "relation": "EXPOSED_TOMCAT_MANAGER"},
    ]
    rows = compute_blast_radius(nodes, edges, max_hops=6, limit=10)
    assert len(rows) == 1
    assert rows[0]["name"] == "[Unauthenticated Network]"
    assert rows[0]["impact_score"] == 6.6
    assert rows[0]["impact_score"] < 7.0
