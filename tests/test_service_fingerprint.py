import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB_DIR = ROOT / "web" / "ad-scanner"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(WEB_DIR) not in sys.path:
    sys.path.insert(0, str(WEB_DIR))

import service_fingerprint as sf
from graph.risk_engine import compute_blast_radius, score_attack_path


def test_detect_http_and_banner_services():
    tomcat = sf.detect_http_service({"server": ""}, "<title>Apache Tomcat/9.0.124</title>")
    assert tomcat is not None
    assert (tomcat["vendor"], tomcat["product"], tomcat["version"]) == ("apache", "tomcat", "9.0.124")
    assert tomcat["cpe"] == "cpe:2.3:a:apache:tomcat:9.0.124:*:*:*:*:*:*:*"

    weblogic = sf.detect_http_service({"x-powered-by": "Servlet/3.1 JSP/2.3", "server": "WebLogic Server 12.2.1.4.0"}, "")
    assert weblogic is not None
    assert (weblogic["vendor"], weblogic["product"], weblogic["version"]) == ("oracle", "weblogic_server", "12.2.1.4.0")

    httpd = sf.detect_http_service({"server": "Apache/2.4.58 (Ubuntu)"}, "")
    assert httpd is not None and httpd["product"] == "http_server" and httpd["version"] == "2.4.58"

    nginx = sf.detect_http_service({"server": "nginx/1.24.0"}, "")
    assert nginx is not None and nginx["product"] == "nginx" and nginx["version"] == "1.24.0"

    iis = sf.detect_http_service({"server": "Microsoft-IIS/10.0"}, "")
    assert iis is not None and iis["product"] == "iis" and iis["version"] == "10.0"

    ssh = sf.detect_banner_service("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10")
    assert ssh is not None and ssh["product"] == "openssh" and ssh["version"] == "8.9p1"


def test_match_advisories_numeric_version_compare_and_example_skip(tmp_path):
    adv_file = tmp_path / "adv.json"
    adv_file.write_text(
        json.dumps(
            {
                "advisories": [
                    {
                        "example": True,
                        "vendor": "apache",
                        "product": "tomcat",
                        "cve_id": "EXAMPLE-001",
                        "affected_below": "9.9.9",
                    },
                    {
                        "vendor": "apache",
                        "product": "tomcat",
                        "cve_id": "TEST-CVE-002",
                        "severity": "high",
                        "affected_min": "9.0.0",
                        "affected_below": "9.0.10",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    loaded = sf.load_advisories(adv_file)
    assert len(loaded) == 1 and loaded[0]["cve_id"] == "TEST-CVE-002"
    assert len(sf.match_advisories("apache", "tomcat", "9.0.9", loaded)) == 1
    assert sf.match_advisories("apache", "tomcat", "9.0.10", loaded) == []


def test_parse_external_jsonl_findings_and_risk_cap():
    sample = "\n".join(
        [
            json.dumps(
                {
                    "template-id": "sample-service-check",
                    "host": "http://192.168.10.20:8080",
                    "matched-at": "http://192.168.10.20:8080/",
                    "info": {
                        "name": "Sample Service Check",
                        "severity": "high",
                        "classification": {"cve-id": ["TEST-CVE-100"]},
                    },
                }
            ),
            "{not valid json",
        ]
    )
    parsed = sf.parse_external_jsonl_findings(sample, source_name="external-import")
    assert parsed["count"] == 1
    assert parsed["skipped_lines"] == 1
    assert parsed["findings"][0]["host_ip"] == "192.168.10.20"
    assert parsed["findings"][0]["verification_status"] == "external-import (unverified)"
    assert parsed["graph_edges"][0]["relation"] == "POTENTIAL_SERVICE_CVE"

    scored = score_attack_path(["POTENTIAL_SERVICE_CVE"], source_name="[Unauthenticated Network]", hops=1)
    assert scored["severity"] == "medium"
    assert scored["weighted_risk"] == 4.4

    nodes = [
        {"id": "unauth_net", "label": "[Unauthenticated Network]", "high_value": False},
        {"id": "host:192.168.10.20", "label": "192.168.10.20", "high_value": False},
    ]
    br = compute_blast_radius(nodes, parsed["graph_edges"], max_hops=6, limit=5)
    assert br[0]["impact_score"] < 7.0
