from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List

CONTROLS: List[Dict[str, Any]] = [
    {
        "id": "AUTH-PREAUTH",
        "title": "Kerberos Pre-Authentication (AS-REP)",
        "cis": "CIS AD 1.1 / 2.3",
        "nist": "IA-5, AC-7",
        "pattern": r"as-rep|preauth",
        "weight": 20,
    },
    {
        "id": "AUTH-SPN",
        "title": "Kerberoastable Service Accounts",
        "cis": "CIS AD 1.2",
        "nist": "IA-5(1)",
        "pattern": r"kerberoast",
        "weight": 15,
    },
    {
        "id": "POL-LOCKOUT",
        "title": "Account Lockout Threshold",
        "cis": "CIS 1.2.1–1.2.2",
        "nist": "AC-7",
        "pattern": r"lockout",
        "weight": 15,
    },
    {
        "id": "POL-PWDLEN",
        "title": "Minimum Password Length & Complexity",
        "cis": "CIS 1.1.4–1.1.5",
        "nist": "IA-5(1)",
        "pattern": r"password length|complexity",
        "weight": 10,
    },
    {
        "id": "ACCT-EXPIRY",
        "title": "Password Expiration on Privileged/Service Accounts",
        "cis": "CIS 1.1.3",
        "nist": "IA-5(1)",
        "pattern": r"password never expires",
        "weight": 10,
    },
    {
        "id": "DOM-MAQ",
        "title": "MachineAccountQuota = 0",
        "cis": "CIS AD 2.2",
        "nist": "CM-7, AC-6",
        "pattern": r"machineaccountquota",
        "weight": 10,
    },
    {
        "id": "NET-LDAP",
        "title": "LDAP Signing / Channel Binding",
        "cis": "CIS 2.3.11",
        "nist": "SC-8, SC-23",
        "pattern": r"ldap signing|plaintext ldap",
        "weight": 10,
    },
    {
        "id": "HYG-CRYPTO",
        "title": "Strong Kerberos Encryption (AES)",
        "cis": "CIS 2.3.10",
        "nist": "SC-13",
        "pattern": r"weak kerberos encryption",
        "weight": 10,
    },
]


BLACKBOX_CONTROLS: List[Dict[str, Any]] = [
    {
        "id": "BB-ANON-LDAP",
        "title": "Anonymous LDAP Search Disabled",
        "cis": "CIS AD 2.3 / LDAP",
        "nist": "AC-3, CM-7",
        "pattern": r"anonymous ldap",
        "weight": 20,
    },
    {
        "id": "BB-SMB-SIGN",
        "title": "SMB Signing Required (NTLM Relay Protection)",
        "cis": "CIS 2.3.9.2",
        "nist": "SC-8, SC-23",
        "pattern": r"smb signing",
        "weight": 20,
    },
    {
        "id": "BB-SMBV1",
        "title": "Deprecated SMBv1 Disabled",
        "cis": "CIS MS Baseline",
        "nist": "CM-7, SI-2",
        "pattern": r"smbv1",
        "weight": 15,
    },
    {
        "id": "BB-LDAPS",
        "title": "LDAPS Available with Strong TLS (1.2/1.3)",
        "cis": "CIS 2.3.11",
        "nist": "SC-8, SC-13",
        "pattern": r"ldaps|weak ldaps",
        "weight": 15,
    },
    {
        "id": "BB-DNS-AXFR",
        "title": "Unauthorized DNS Zone Transfer (AXFR) Blocked",
        "cis": "CIS DNS Security",
        "nist": "SC-7, CM-7",
        "pattern": r"axfr|zone transfer",
        "weight": 10,
    },
    {
        "id": "BB-MGMT-EXP",
        "title": "Remote Management Surface Restricted (WinRM / RDP)",
        "cis": "CIS 9.1 / PAW",
        "nist": "SC-7, AC-17",
        "pattern": r"winrm|rdp exposed",
        "weight": 10,
    },
    {
        "id": "BB-WEB-EXP",
        "title": "Web Services & Admin Panels Hardened (Tomcat / ADCS / Version)",
        "cis": "CIS App / Web",
        "nist": "CM-7, SI-2",
        "pattern": r"esc8|tomcat|potential cve|service version disclosure",
        "weight": 10,
    },
]

NON_SNAPSHOT_FILES = {"latest_inventory.json", "service_advisories.json", "latest_web_findings.json"}


def evaluate_compliance(
    findings: List[Dict[str, Any]],
    tier_zero_paths: int = 0,
    scan_mode: str = "authenticated",
) -> Dict[str, Any]:
    mode = "unauthenticated" if str(scan_mode or "").lower() == "unauthenticated" else "authenticated"
    active_controls = BLACKBOX_CONTROLS if mode == "unauthenticated" else CONTROLS

    vuln_texts = [
        f"{f.get('vulnerability', '')} {f.get('description', '')}".lower()
        for f in findings
        if f.get("status") == "vulnerable"
    ]

    matrix: List[Dict[str, Any]] = []
    total_weight = sum(c["weight"] for c in active_controls)
    earned_weight = 0.0

    for ctrl in active_controls:
        matched = [t for t in vuln_texts if re.search(ctrl["pattern"], t)]
        hits = len(matched)
        if hits == 0:
            status = "PASS"
            ratio = 1.0
        elif hits == 1:
            status = "PARTIAL"
            ratio = 0.4
        else:
            status = "FAIL"
            ratio = 0.0

        earned_weight += ctrl["weight"] * ratio
        matrix.append(
            {
                "id": ctrl["id"],
                "control": ctrl["title"],
                "cis": ctrl["cis"],
                "nist": ctrl["nist"],
                "status": status,
                "hits": hits,
            }
        )

    score_pct = round((earned_weight / total_weight) * 100.0, 1) if total_weight else 100.0
    if tier_zero_paths > 0:
        score_pct = max(0.0, round(score_pct - min(25.0, tier_zero_paths * 5.0), 1))

    passed = sum(1 for r in matrix if r["status"] == "PASS")
    partial = sum(1 for r in matrix if r["status"] == "PARTIAL")
    failed = sum(1 for r in matrix if r["status"] == "FAIL")

    not_applicable: List[Dict[str, Any]] = []
    note = ""
    if mode == "unauthenticated":
        note = (
            "Оценка выполнена только по пассивным сетевым проверкам (Blackbox). "
            "Внутренние политики AD (AS-REP, Kerberoasting, Lockout, MAQ, парольные политики) "
            "не оцениваются без учётных данных."
        )
        not_applicable = [
            {
                "id": c["id"],
                "control": c["title"],
                "cis": c["cis"],
                "nist": c["nist"],
                "status": "N/A (Auth)",
                "hits": 0,
            }
            for c in CONTROLS
        ]

    return {
        "scan_mode": mode,
        "note": note,
        "compliance_pct": score_pct,
        "summary": {
            "pass": passed,
            "partial": partial,
            "fail": failed,
            "not_applicable": len(not_applicable),
            "total": len(matrix),
        },
        "controls": matrix,
        "not_applicable_controls": not_applicable,
    }


def build_score_history(data_dir: Path, limit: int = 12) -> List[Dict[str, Any]]:
    if not data_dir.exists():
        return []
    files = sorted(
        (
            f for f in data_dir.glob("*.json")
            if f.name not in NON_SNAPSHOT_FILES and not f.name.startswith("bh_import_")
        ),
        key=lambda f: f.stat().st_mtime,
    )[-limit:]

    history: List[Dict[str, Any]] = []
    for f in files:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except Exception:
            continue
        nodes = doc.get("nodes") or []
        edges = doc.get("edges") or []
        if not nodes:
            continue
        risk_edges = sum(1 for e in edges if e.get("relation") not in ("MEMBER_OF", "TRUSTS"))
        score = max(0, min(100, int(round(100 - risk_edges * 3.5))))
        history.append(
            {
                "snapshot": f.name,
                "generated_at": str(doc.get("generated_at") or "")[:16],
                "security_score": score,
                "nodes": len(nodes),
                "risk_edges": risk_edges,
            }
        )
    return history
