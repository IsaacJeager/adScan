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


def evaluate_compliance(findings: List[Dict[str, Any]], tier_zero_paths: int = 0) -> Dict[str, Any]:
    vuln_texts = [
        f"{f.get('vulnerability', '')} {f.get('description', '')}".lower()
        for f in findings
        if f.get("status") == "vulnerable"
    ]

    matrix: List[Dict[str, Any]] = []
    total_weight = sum(c["weight"] for c in CONTROLS)
    earned_weight = 0.0

    for ctrl in CONTROLS:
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

    return {
        "compliance_pct": score_pct,
        "summary": {"pass": passed, "partial": partial, "fail": failed, "total": len(matrix)},
        "controls": matrix,
    }


def build_score_history(data_dir: Path, limit: int = 12) -> List[Dict[str, Any]]:
    if not data_dir.exists():
        return []
    files = sorted(
        (f for f in data_dir.glob("*.json") if f.name != "latest_inventory.json" and not f.name.startswith("bh_import_")),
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
