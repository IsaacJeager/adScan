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
    assert plan["initial_paths"] == 2
    assert plan["remaining_paths"] == 0
    assert plan["full_mitigation_achieved"] is True
    assert plan["initial_compromise_prob"] == 0.91
    assert plan["projected_compromise_prob"] == 0.0
    assert plan["steps"][0]["relation"] == "SMBV1_ENABLED"
    assert plan["steps"][0]["projected_compromise_prob"] < plan["initial_compromise_prob"]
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


def test_scan_subnet_for_member_hosts_resolves_ptr_via_dc_and_smb_fallback():
    def fake_port(ip: str, port: int, timeout: float = 0.5) -> bool:
        return ip in ("192.168.10.20", "192.168.10.21") and port in (445, 8080)

    def fake_ptr(ip: str, dns_server=None, timeout: float = 1.5) -> str:
        assert dns_server == "192.168.10.10"
        return "test.diplom.local" if ip == "192.168.10.20" else ""

    def fake_smb(ip: str, timeout: float = 1.5):
        if ip == "192.168.10.21":
            return {"hostname": "ws02.diplom.local", "domain": "diplom.local"}
        return None

    with (
        patch.object(network_discovery, "check_port", side_effect=fake_port),
        patch.object(network_discovery, "resolve_hostname_via_dns_ptr", side_effect=fake_ptr),
        patch.object(network_discovery, "query_dc_info_via_smb", side_effect=fake_smb),
    ):
        found = network_discovery.scan_subnet_for_member_hosts(
            "192.168.10.0/27",
            exclude_ips=["192.168.10.10"],
            timeout=0.05,
            dns_server="192.168.10.10",
        )

    by_ip = {h["ip"]: h for h in found}
    assert by_ip["192.168.10.20"]["hostname"] == "test.diplom.local"
    assert by_ip["192.168.10.20"]["domain"] == "diplom.local"
    assert by_ip["192.168.10.20"]["search_base"] == "dc=diplom,dc=local"
    assert by_ip["192.168.10.21"]["hostname"] == "ws02.diplom.local"
    assert by_ip["192.168.10.21"]["domain"] == "diplom.local"


def test_compliance_separates_blackbox_and_authenticated_modes():
    from graph.compliance_engine import evaluate_compliance

    bb_findings = [
        {"status": "vulnerable", "vulnerability": "SMB Signing Not Required", "description": "SMB Signing disabled"},
        {"status": "vulnerable", "vulnerability": "Unencrypted WinRM HTTP Exposed (T1021.006)", "description": "WinRM 5985"},
        {"status": "vulnerable", "vulnerability": "Exposed Apache Tomcat Manager Interface", "description": "Tomcat /manager/html"},
        {"status": "vulnerable", "vulnerability": "Legacy Apache Tomcat Branch 9.0.124", "description": "Tomcat 9.0.124"},
    ]
    bb_res = evaluate_compliance(bb_findings, tier_zero_paths=1, scan_mode="unauthenticated")
    assert bb_res["scan_mode"] == "unauthenticated"
    assert bb_res["compliance_pct"] < 80.0
    assert len(bb_res["not_applicable_controls"]) == 8
    ctrl_status = {c["id"]: c["status"] for c in bb_res["controls"]}
    assert ctrl_status["BB-SMB-SIGN"] == "PARTIAL"
    assert ctrl_status["BB-MGMT-EXP"] == "PARTIAL"
    assert ctrl_status["BB-WEB-EXP"] == "FAIL"
    assert ctrl_status["BB-SMBV1"] == "PASS"

    auth_res = evaluate_compliance([], tier_zero_paths=0, scan_mode="authenticated")
    assert auth_res["scan_mode"] == "authenticated"
    assert auth_res["compliance_pct"] == 100.0
    assert auth_res["not_applicable_controls"] == []


def test_graph_routes_web_findings_snapshots_filter_and_blackbox_inventory(tmp_path):
    import json
    import graph_routes
    import database

    (tmp_path / "service_advisories.json").write_text("{}", encoding="utf-8")
    (tmp_path / "latest_web_findings.json").write_text(
        json.dumps({"source": "sample.jsonl", "count": 1, "findings": [{"template_id": "t1", "severity": "medium"}]}),
        encoding="utf-8",
    )
    (tmp_path / "latest_inventory.json").write_text(
        json.dumps({"generated_at": "2026-12-27T02:00:00Z", "domain": "diplom.local", "hosts": [{"hostname": "WIN-OLD.diplom.local", "role": "Workstation", "os": "Windows 10", "laps": False, "is_eol": False}]}),
        encoding="utf-8",
    )
    (tmp_path / "scan_20261228_100000_abcd.json").write_text("{}", encoding="utf-8")

    fake_latest = {
        "scan_mode": "unauthenticated",
        "target_dc": "192.168.10.10",
        "target_domain": "diplom.local",
        "finished_at": "2026-12-28T07:00:00Z",
        "discovered_hosts": [
            {"ip": "192.168.10.10", "hostname": "WIN-VG40QU2H943.diplom.local", "is_dc": True, "open_ports": [80, 389, 445], "services": ["HTTP", "LDAP", "SMB"]},
            {"ip": "192.168.10.20", "hostname": "test.diplom.local", "is_dc": False, "open_ports": [445, 8080], "services": ["SMB", "HTTP-Alt (Tomcat)"]},
        ],
    }

    with (
        patch.object(graph_routes, "DATA_DIR", tmp_path),
        patch.object(database, "get_latest_scan", return_value=fake_latest),
    ):
        snaps = graph_routes.list_snapshots()
        assert snaps["snapshots"] == ["scan_20261228_100000_abcd.json"]

        wf = graph_routes.get_latest_web_findings()
        assert wf["available"] is True
        assert wf["count"] == 1

        inv = graph_routes.api_get_inventory()
        assert inv["scan_mode"] == "unauthenticated"
        assert [h["hostname"] for h in inv["hosts"]] == ["WIN-VG40QU2H943.diplom.local", "test.diplom.local"]
        assert inv["hosts"][1]["laps"] is None
        assert inv["hosts"][1]["is_eol"] is None
        assert inv["stale_auth_inventory"]["available"] is True
        assert inv["stale_auth_inventory"]["total_hosts"] == 1

        cleared = graph_routes.clear_latest_web_findings()
        assert cleared["removed"] is True
        assert graph_routes.get_latest_web_findings()["available"] is False


def test_default_blackbox_no_saved_credentials_and_clean_startup():
    import asyncio
    import config
    import database
    import main

    assert config.SCAN_MODE == "unauthenticated"
    assert config.USERNAME == ""
    assert config.PASSWORD == ""

    saved_resp = asyncio.run(
        main.save_app_config(
            main.TargetConfigRequest(
                target_scope="192.168.10.0/24",
                scan_mode="unauthenticated",
                username="should_not_persist",
                password="secret_should_not_persist",
            )
        )
    )
    assert saved_resp["config"]["scan_mode"] == "unauthenticated"
    assert saved_resp["config"]["username"] == ""
    assert saved_resp["config"]["has_password"] is False
    assert config.CURRENT_TARGET.username == ""
    assert config.CURRENT_TARGET.password == ""

    cfg_resp = asyncio.run(main.get_app_config())
    assert cfg_resp["scan_mode"] == "unauthenticated"
    assert cfg_resp["username"] == ""
    assert cfg_resp["has_password"] is False

    old_result = main.STATE.result
    old_status = main.STATE.status
    try:
        main.STATE.result = None
        main.STATE.status = "idle"
        fake_db_scan = {"id": "old123", "status": "done", "findings": [{"username": "SMB@192.168.10.20"}], "discovered_hosts": []}
        with patch.object(database, "get_latest_scan", return_value=fake_db_scan):
            clean = asyncio.run(main.get_results(include_saved=False))
            assert clean["findings"] == []
            assert clean["has_saved_scan"] is True
            assert clean["from_current_session"] is False

            loaded = asyncio.run(main.get_results(include_saved=True))
            assert len(loaded["findings"]) == 1
            assert loaded["from_current_session"] is False
    finally:
        main.STATE.result = old_result
        main.STATE.status = old_status


def test_parallel_edges_metrics_paths_chokepoints_match_remediation_plan():
    import graph_routes

    fake_topo = {
        "nodes_count": 3,
        "edges_count": 2,
        "nodes": [
            {"id": "unauth_net", "label": "[Unauthenticated Network]", "high_value": False},
            {"id": "dc:192.168.10.10", "label": "WIN-VG40QU2H943.diplom.local", "high_value": True},
            {"id": "domain:diplom.local", "label": "diplom.local", "high_value": True},
        ],
        "edges": [
            {"from_id": "unauth_net", "to_id": "dc:192.168.10.10", "relation": "SERVICE_VERSION_DISCLOSURE", "weight": 1.0},
            {"from_id": "unauth_net", "to_id": "dc:192.168.10.10", "relation": "EXPOSED_WINRM_HTTP", "weight": 1.5},
        ],
    }

    with patch.object(graph_routes, "get_graph_topology", return_value=fake_topo):
        paths = graph_routes.get_attack_paths(max_hops=6, limit=25)
        metrics = graph_routes.get_graph_metrics(max_hops=6)
        choke = graph_routes.get_chokepoints(max_hops=6, limit=10)
        plan = graph_routes.get_optimal_remediation_plan(max_hops=6, max_steps=10)

    assert paths["count"] == 2
    assert paths["paths"][0]["edges"] == ["EXPOSED_WINRM_HTTP"]
    assert paths["paths"][1]["edges"] == ["SERVICE_VERSION_DISCLOSURE"]
    assert metrics["attack_paths_to_tier_zero"] == plan["initial_paths"] == 2
    assert metrics["security_score"] == plan["initial_security_score"]
    assert choke["count"] == 2


def test_scan_logs_listing_and_retrieval(tmp_path):
    import asyncio
    import main
    from fastapi import HTTPException

    (tmp_path / "scan_20261228_110000_abcd1234.log").write_text("line1\nline2\n", encoding="utf-8")
    (tmp_path / "scan_20261228_110000_abcd1234.json").write_text('{"status":"ok"}', encoding="utf-8")

    with patch.object(main, "SCAN_LOGS_DIR", tmp_path):
        listing = asyncio.run(main.list_scan_logs(limit=10))
        assert listing["count"] == 2
        names = {f["name"] for f in listing["files"]}
        assert "scan_20261228_110000_abcd1234.log" in names

        resp = asyncio.run(main.get_scan_log_file("scan_20261228_110000_abcd1234.log"))
        assert "line1" in resp.body.decode("utf-8")

        try:
            asyncio.run(main.get_scan_log_file("../secret.txt"))
            assert False, "Path traversal must be rejected"
        except HTTPException as exc:
            assert exc.status_code == 404


def test_per_scan_history_detail_and_delete(tmp_path):
    import asyncio
    import database
    import main
    import scanner

    db_file = tmp_path / "test_scans.db"
    with patch.object(database, "DB_PATH", db_file):
        database.init_db()
        res1 = scanner.ScanResult(
            status="ok",
            target_dc="192.168.10.10",
            target_domain="diplom.local",
            target_scope="192.168.10.10",
            scan_mode="unauthenticated",
            discovered_hosts=[{"ip": "192.168.10.10", "hostname": "DC01.diplom.local", "is_dc": True, "open_ports": [80, 389]}],
            graph_file="scan_20261228_120000_11111111.json",
        )
        res1.add_finding(
            scanner.Finding(
                username="WinRM@192.168.10.10",
                display_name="WinRM",
                status="vulnerable",
                vulnerability="Unencrypted WinRM HTTP Exposed",
                severity="medium",
                description="WinRM open",
                category="network",
            )
        )
        database.save_scan(
            "11111111aaaaaaaa",
            "2026-12-28T12:00:00+00:00",
            "2026-12-28T12:00:05+00:00",
            res1,
            log_file="scan_20261228_120000_11111111.log",
        )

        listing = asyncio.run(main.list_scans(limit=10))
        assert listing["count"] == 1
        assert listing["scans"][0]["id"] == "11111111aaaaaaaa"
        assert listing["scans"][0]["graph_file"] == "scan_20261228_120000_11111111.json"
        assert listing["scans"][0]["log_file"] == "scan_20261228_120000_11111111.log"
        assert listing["scans"][0]["hosts_count"] == 1

        detail = asyncio.run(main.get_scan_detail("11111111aaaaaaaa"))
        assert detail["target_scope"] == "192.168.10.10"
        assert len(detail["findings"]) == 1

        rem = asyncio.run(main.remove_scan("11111111aaaaaaaa"))
        assert rem["deleted"] == "11111111aaaaaaaa"
        assert asyncio.run(main.list_scans(limit=10))["count"] == 0


def test_real_offline_service_advisories_db_matches_vulnerable_and_skips_patched():
    import service_fingerprint as sf

    advisories = sf.load_advisories()
    assert len(advisories) >= 10
    assert all(not a.get("example") for a in advisories)

    # Уязвимая версия Tomcat 9.0.95 -> должна найти CVE-2025-24813 и CVE-2024-50379
    vuln_tomcat = {a["cve_id"] for a in sf.match_advisories("apache", "tomcat", "9.0.95", advisories)}
    assert "CVE-2025-24813" in vuln_tomcat
    assert "CVE-2024-50379" in vuln_tomcat

    # Пропатченная версия на стенде Tomcat 9.0.124 -> ложных срабатываний нет
    assert sf.match_advisories("apache", "tomcat", "9.0.124", advisories) == []

    # OpenSSH 9.2p1 -> CVE-2024-6387 (regreSSHion) и CVE-2023-38408
    vuln_ssh = {a["cve_id"] for a in sf.match_advisories("openbsd", "openssh", "9.2p1", advisories)}
    assert "CVE-2024-6387" in vuln_ssh

    # Apache httpd 2.4.49 -> CVE-2021-41773
    vuln_httpd = {a["cve_id"] for a in sf.match_advisories("apache", "http_server", "2.4.49", advisories)}
    assert "CVE-2021-41773" in vuln_httpd


def test_web_tls_and_security_headers_passive_audit():
    import service_fingerprint as sf

    res = scanner.ScanResult(scan_mode="unauthenticated")
    hosts = [{"ip": "192.168.10.20", "open_ports": [443, 8080]}]

    fake_ssock = MagicMock()
    fake_ssock.__enter__.return_value = fake_ssock
    fake_ssock.version.return_value = "TLSv1.1"
    fake_ssock.getpeercert.return_value = None
    fake_ctx = MagicMock()
    fake_ctx.wrap_socket.return_value = fake_ssock
    fake_sock = MagicMock()
    fake_sock.__enter__.return_value = fake_sock

    def fake_http(url: str, timeout: float = 2.0):
        return 200, {"server": "TestServer"}, "<html>ok</html>"

    with (
        patch("socket.create_connection", return_value=fake_sock),
        patch("ssl.create_default_context", return_value=fake_ctx),
        patch.object(sf, "_fetch_http_headers_and_snippet", side_effect=fake_http),
    ):
        advanced_audits._audit_web_tls_and_headers_passive(hosts, res, scanner.Finding)

    by_user = {f.username: (f.status, f.severity, f.vulnerability) for f in res.findings}
    assert by_user["HTTPS@192.168.10.20:443"][0] == "vulnerable"
    assert by_user["HTTPS@192.168.10.20:443"][1] == "high"
    assert by_user["HTTPHeaders@192.168.10.20:8080"][0] == "vulnerable"
    assert by_user["HTTPHeaders@192.168.10.20:8080"][1] == "low"


def test_diff_scans_by_id_compares_findings_and_graphs(tmp_path):
    import database
    import graph_routes

    db_file = tmp_path / "diff_test.db"
    g_before = tmp_path / "scan_20261228_100000_aaaaaaaa.json"
    g_after = tmp_path / "scan_20261228_101000_bbbbbbbb.json"
    g_before.write_text(
        '{"schema_version":"2.0","domain":"diplom.local","nodes":[{"id":"unauth_net","label":"[Unauthenticated Network]","isTierZero":false},{"id":"dc:1","label":"DC01","isTierZero":true}],"edges":[{"from":"unauth_net","to":"dc:1","relation":"EXPOSED_WINRM_HTTP"}]}',
        encoding="utf-8",
    )
    g_after.write_text(
        '{"schema_version":"2.0","domain":"diplom.local","nodes":[{"id":"unauth_net","label":"[Unauthenticated Network]","isTierZero":false},{"id":"dc:1","label":"DC01","isTierZero":true}],"edges":[]}',
        encoding="utf-8",
    )

    with patch.object(database, "DB_PATH", db_file), patch.object(graph_routes, "DATA_DIR", tmp_path):
        database.init_db()
        r1 = scanner.ScanResult(status="ok", target_scope="192.168.10.10", scan_mode="unauthenticated", graph_file=g_before.name)
        r1.add_finding(scanner.Finding("WinRM@192.168.10.10", "WinRM", "vulnerable", "Unencrypted WinRM HTTP Exposed", "medium", "desc", category="network"))
        r2 = scanner.ScanResult(status="ok", target_scope="192.168.10.10", scan_mode="unauthenticated", graph_file=g_after.name)
        r2.add_finding(scanner.Finding("RootDSE@192.168.10.10", "RootDSE", "safe", None, "info", "ok", category="network"))
        database.save_scan("aaaaaaaa11111111", "2026-12-28T10:00:00Z", "2026-12-28T10:01:00Z", r1)
        database.save_scan("bbbbbbbb22222222", "2026-12-28T10:10:00Z", "2026-12-28T10:11:00Z", r2)

        diff = graph_routes.diff_scans_by_id("aaaaaaaa11111111", "bbbbbbbb22222222")
        assert diff["vulnerable_before"] == 1
        assert diff["vulnerable_after"] == 0
        assert diff["findings_remediated_count"] == 1
        assert diff["graph_diff_available"] is True
        assert diff["security_score_delta"] > 0
        assert diff["paths_before"] == 1
        assert diff["paths_after"] == 0


def test_live_discovery_graph_and_per_scan_attack_graph(tmp_path):
    import asyncio
    import database
    import graph_routes
    import main

    main.STATE.reset_live_graph("192.168.10.0/24")
    main.STATE.record_live_event(
        "host",
        {
            "ip": "192.168.10.10",
            "hostname": "WIN-VG40QU2H943.diplom.local",
            "domain": "diplom.local",
            "is_dc": True,
            "open_ports": [80, 389, 5985],
            "services": ["HTTP", "LDAP", "WinRM-HTTP"],
        },
    )
    main.STATE.record_live_event(
        "finding",
        {
            "username": "Service@192.168.10.10:80",
            "display_name": "Microsoft iis 10.0 (192.168.10.10:80)",
            "status": "vulnerable",
            "vulnerability": "Service Version Disclosure (iis 10.0)",
            "severity": "low",
            "category": "network",
        },
    )

    live = asyncio.run(main.get_live_discovery_graph())
    assert live["stats"]["hosts"] == 1
    assert live["stats"]["ports"] == 3
    assert live["stats"]["vulnerable"] == 1
    node_ids = {n["id"] for n in live["nodes"]}
    assert "scope" in node_ids
    assert "host:192.168.10.10" in node_ids
    assert "port:192.168.10.10:80" in node_ids
    assert "domain:diplom.local" in node_ids

    db_file = tmp_path / "scan_graph.db"
    gf = tmp_path / "scan_20261228_120000_cccccccc.json"
    gf.write_text(
        '{"schema_version":"2.0","domain":"diplom.local","nodes":[{"id":"unauth_net","label":"[Unauthenticated Network]","isTierZero":false},{"id":"dc:192.168.10.10","label":"DC01","isTierZero":true}],"edges":[{"from":"unauth_net","to":"dc:192.168.10.10","relation":"EXPOSED_WINRM_HTTP"}]}',
        encoding="utf-8",
    )
    with patch.object(database, "DB_PATH", db_file), patch.object(graph_routes, "DATA_DIR", tmp_path):
        database.init_db()
        res = scanner.ScanResult(status="ok", target_scope="192.168.10.10", scan_mode="unauthenticated", graph_file=gf.name)
        database.save_scan("cccccccc11111111", "2026-12-28T12:00:00Z", "2026-12-28T12:00:10Z", res)

        g = asyncio.run(main.get_scan_attack_graph("cccccccc11111111"))
        assert g["available"] is True
        assert g["nodes_count"] == 2
        assert g["edges_count"] == 1
        assert g["edges"][0]["relation"] == "EXPOSED_WINRM_HTTP"
