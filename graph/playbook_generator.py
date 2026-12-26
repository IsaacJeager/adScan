from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Set

MITRE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _ps_quote(value: str) -> str:
    return "'" + str(value or "").replace("'", "''") + "'"


def _extract_mitre(text: str) -> str:
    found = sorted(set(MITRE_RE.findall(text or "")))
    if found:
        return ", ".join(found)
    low = (text or "").lower()
    if "as-rep" in low:
        return "T1558.004"
    if "kerberoast" in low:
        return "T1558.003"
    if "lockout" in low or "password length" in low:
        return "T1110"
    if "password never expires" in low:
        return "T1078.002"
    return "AD-Hardening"


def _build_command_for_finding(f: Dict[str, Any]) -> Dict[str, Any]:
    user = str(f.get("username") or "").strip()
    vuln = str(f.get("vulnerability") or "")
    desc = str(f.get("description") or "")
    rem = str(f.get("remediation") or "")
    sev = str(f.get("severity") or "medium").upper()
    mitre = _extract_mitre(f"{vuln} {desc}")
    v_low = vuln.lower()

    cmd = ""
    automated = True

    if "as-rep" in v_low and user:
        cmd = f"Set-ADAccountControl -Identity {_ps_quote(user)} -DoesNotRequirePreAuth $false"
    elif "password never expires" in v_low and user:
        cmd = f"Set-ADUser -Identity {_ps_quote(user)} -PasswordNeverExpires $false"
    elif "machineaccountquota" in v_low:
        cmd = "Set-ADDomain -Identity (Get-ADDomain) -Replace @{'ms-DS-MachineAccountQuota'='0'}"
    elif "weak kerberos encryption" in v_low and user:
        cmd = f"Set-ADUser -Identity {_ps_quote(user)} -KerberosEncryptionType AES128,AES256"
    elif "orphaned admincount" in v_low and user:
        cmd = f"Set-ADUser -Identity {_ps_quote(user)} -Clear adminCount"
    elif "stale active user" in v_low and user:
        cmd = f"Disable-ADAccount -Identity {_ps_quote(user)}"
    elif "lockout" in v_low:
        cmd = (
            "Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DNSRoot "
            "-LockoutThreshold 5 -LockoutDuration (New-TimeSpan -Minutes 30) "
            "-LockoutObservationWindow (New-TimeSpan -Minutes 30)"
        )
    elif "password length" in v_low:
        cmd = (
            "Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DNSRoot "
            "-MinPasswordLength 14 -ComplexityEnabled $true"
        )
    elif "rbcd" in v_low or "allowedtoact" in v_low:
        target = str(f.get("display_name") or user).split("->")[-1].strip()
        cmd = f"Set-ADComputer -Identity {_ps_quote(target)} -PrincipalsAllowedToDelegateToAccount $null"
    elif "sensitive group" in v_low and user:
        automated = False
        cmd = f"Get-ADGroupMember -Identity {_ps_quote(user)} | Select-Object SamAccountName, ObjectClass"
    else:
        automated = False
        cmd = f"# Ручное действие: {rem or 'Проверить конфигурацию в ADUC / GPO'}"

    return {
        "severity": sev,
        "mitre": mitre,
        "target": user or str(f.get("display_name") or "Domain"),
        "title": vuln or "Security Finding",
        "remediation": rem,
        "command": cmd,
        "automated": automated,
    }


def _build_command_for_edge(edge: Dict[str, Any], nodes_by_id: Dict[str, Dict[str, Any]]) -> Dict[str, Any] | None:
    rel = str(edge.get("relation") or "")
    if rel in ("MEMBER_OF", "TRUSTS", ""):
        return None
    src = nodes_by_id.get(edge.get("from_id"), {}).get("label", edge.get("from_id", ""))
    dst = nodes_by_id.get(edge.get("to_id"), {}).get("label", edge.get("to_id", ""))

    if rel == "CAN_ASREP_ROAST":
        return {
            "severity": "CRITICAL",
            "mitre": "T1558.004",
            "target": dst,
            "title": f"Graph Vector: {src} -[{rel}]-> {dst}",
            "remediation": "Включить обязательную предварительную аутентификацию Kerberos.",
            "command": f"Set-ADAccountControl -Identity {_ps_quote(dst)} -DoesNotRequirePreAuth $false",
            "automated": True,
        }
    if rel == "ALLOWED_TO_ACT":
        return {
            "severity": "HIGH",
            "mitre": "T1558",
            "target": dst,
            "title": f"Graph Vector: {src} -[{rel}]-> {dst}",
            "remediation": "Очистить атрибут RBCD на целевом компьютере.",
            "command": f"Set-ADComputer -Identity {_ps_quote(dst)} -PrincipalsAllowedToDelegateToAccount $null",
            "automated": True,
        }
    if rel == "UNCONSTRAINED_DELEGATION":
        return {
            "severity": "CRITICAL",
            "mitre": "T1558",
            "target": src,
            "title": f"Graph Vector: {src} -[{rel}]-> {dst}",
            "remediation": "Отключить неограниченное делегирование (TrustedForDelegation).",
            "command": f"Set-ADAccountControl -Identity {_ps_quote(src)} -TrustedForDelegation $false",
            "automated": True,
        }
    return {
        "severity": "HIGH",
        "mitre": "T1222.001",
        "target": f"{src} -> {dst}",
        "title": f"Graph ACL/Vector: {src} -[{rel}]-> {dst}",
        "remediation": f"Проверить и отозвать право {rel} для '{src}' на объекте '{dst}' через ADUC или dsacls.",
        "command": f"# Ревизия ACL: dsacls (Get-ADObject -Filter \"Name -eq {_ps_quote(dst)}\").DistinguishedName",
        "automated": False,
    }


def generate_remediation_playbook(
    domain: str,
    findings: List[Dict[str, Any]],
    topo_nodes: List[Dict[str, Any]],
    topo_edges: List[Dict[str, Any]],
) -> str:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    nodes_by_id = {n["id"]: n for n in topo_nodes}

    items: List[Dict[str, Any]] = []
    seen_commands: Set[str] = set()

    for f in findings:
        if f.get("status") != "vulnerable":
            continue
        item = _build_command_for_finding(f)
        dedup_key = f"{item['command']}|{item['target']}"
        if dedup_key not in seen_commands:
            seen_commands.add(dedup_key)
            items.append(item)

    for e in topo_edges:
        item = _build_command_for_edge(e, nodes_by_id)
        if not item:
            continue
        dedup_key = f"{item['command']}|{item['target']}"
        if dedup_key not in seen_commands:
            seen_commands.add(dedup_key)
            items.append(item)

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    items.sort(key=lambda x: (sev_order.get(x["severity"], 9), not x["automated"], x["target"]))

    auto_items = [i for i in items if i["automated"]]
    manual_items = [i for i in items if not i["automated"]]

    lines: List[str] = [
        "<#",
        ".SYNOPSIS",
        f"    adScan Automated Remediation Playbook for domain '{domain}'",
        ".DESCRIPTION",
        "    Сгенерировано автоматически инструментом adScan по результатам аудита и анализа графа атак.",
        "    По умолчанию скрипт запускается в безопасном режиме Dry-Run (-WhatIf).",
        "    Для реального применения изменений запустите с ключом -Execute.",
        ".EXAMPLE",
        "    .\\adscan_remediation_playbook.ps1          # Безопасная проверка (WhatIf)",
        "    .\\adscan_remediation_playbook.ps1 -Execute # Применить исправления в AD",
        f".NOTES",
        f"    Generated : {now_str}",
        f"    Domain    : {domain}",
        f"    Auto fixes: {len(auto_items)} | Manual checks: {len(manual_items)}",
        "#>",
        "",
        "[CmdletBinding()]",
        "param(",
        "    [switch]$Execute",
        ")",
        "",
        "$ErrorActionPreference = 'Continue'",
        "if (-not $Execute) {",
        "    $WhatIfPreference = $true",
        "    Write-Host '[adScan] Режим DRY-RUN (-WhatIf): изменения НЕ применяются. Добавьте -Execute для применения.' -ForegroundColor Yellow",
        "} else {",
        "    $WhatIfPreference = $false",
        "    Write-Host '[adScan] Режим EXECUTE: применяются исправления Active Directory...' -ForegroundColor Red",
        "}",
        "",
        "if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {",
        "    Write-Error 'Модуль PowerShell ActiveDirectory (RSAT) не установлен. Запустите скрипт на контроллере домена.'",
        "    exit 1",
        "}",
        "Import-Module ActiveDirectory",
        "",
        "Write-Host '============================================================' -ForegroundColor Cyan",
        f"Write-Host ' adScan Remediation Playbook — {domain}' -ForegroundColor Cyan",
        "Write-Host '============================================================' -ForegroundColor Cyan",
        "",
    ]

    if not auto_items and not manual_items:
        lines.append("Write-Host '[OK] Критичных находок для исправления не обнаружено.' -ForegroundColor Green")
        return "\n".join(lines) + "\n"

    if auto_items:
        lines.append("# ============================================================")
        lines.append(f"# БЛОК 1. Автоматизируемые исправления ({len(auto_items)})")
        lines.append("# ============================================================")
        lines.append("")
        for idx, it in enumerate(auto_items, 1):
            lines.append(f"# [{idx}] [{it['severity']}] {it['title']} ({it['mitre']}) — Цель: {it['target']}")
            lines.append(f"Write-Host '[{idx}/{len(auto_items)}] [{it['severity']}] {it['target']}: {it['mitre']}' -ForegroundColor Cyan")
            lines.append("try {")
            lines.append(f"    {it['command']}")
            lines.append("} catch {")
            lines.append("    Write-Warning \"Ошибка на шаге " + str(idx) + ": $_\"")
            lines.append("}")
            lines.append("")

    if manual_items:
        lines.append("# ============================================================")
        lines.append(f"# БЛОК 2. Проверки и ручное ужесточение GPO / ADUC ({len(manual_items)})")
        lines.append("# ============================================================")
        lines.append("")
        for idx, it in enumerate(manual_items, 1):
            lines.append(f"# [M{idx}] [{it['severity']}] {it['title']} ({it['mitre']}) — Цель: {it['target']}")
            if it["remediation"]:
                lines.append(f"# Рекомендация: {it['remediation']}")
            lines.append(it["command"])
            lines.append("")

    lines.append("Write-Host '[adScan] Выполнение плейбука завершено. Повторите сканирование для проверки Remediation Diff.' -ForegroundColor Green")
    return "\n".join(lines) + "\n"
