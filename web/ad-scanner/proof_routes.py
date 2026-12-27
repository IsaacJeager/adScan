from __future__ import annotations

import json
import re
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Query
from pydantic import BaseModel

router = APIRouter(prefix="/api/proof", tags=["proof"])

PROOF_DIR = Path(__file__).resolve().parents[2] / "artifacts" / "lab_proof"
SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "lab_proof_runner.py"

HASH_LINE_RE = re.compile(r"^\s*([^:\s\\]+(?:\\[^:\s]+)?):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32})")
TGT_RE = re.compile(r"\$krb5asrep\$(?:23|18|17)\$([^@]+)@[^:]+:([^\s]+)", re.IGNORECASE)
TGS_RE = re.compile(r"\$krb5tgs\$(?:23|18|17)\$([^*]+)\*[^*]+\*[^:]+:([^\s]+)", re.IGNORECASE)

_JOB_LOCK = threading.Lock()
_JOB_STATE: dict[str, Any] = {
    "state": "idle",
    "target": None,
    "started_at": None,
    "finished_at": None,
    "error": None,
}


class ProofRunRequest(BaseModel):
    dc_ip: str = "192.168.10.10"
    domain: str = "diplom.local"
    user: str = "svc_sql"
    password: str = ""
    hashes: str = ""
    include_secretsdump: bool = True
    timeout: int = 120


def _mask_hash(val: str) -> str:
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}…{val[-4:]}"


def _load_summary() -> dict[str, Any] | None:
    summary_path = PROOF_DIR / "proof_summary.json"
    if not summary_path.exists():
        return None
    try:
        data = json.loads(summary_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _parse_artifacts() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not PROOF_DIR.exists():
        return records

    seen: set[tuple[str, str, str]] = set()
    ntlm_re = re.compile(
        r"^(?P<account>[^:\r\n]+):(?P<rid>\d+):(?P<lm>[0-9a-fA-F]{32}):(?P<nt>[0-9a-fA-F]{32}):::?$",
        re.M,
    )
    asrep_re = re.compile(r"\$krb5asrep\$[^\s:]+:(?P<account>[^@\s]+)@[^:\s]+:[^\s]+")

    for path in sorted(PROOF_DIR.glob("*.txt"), reverse=True):
        text = path.read_text(encoding="utf-8", errors="ignore")
        kind = path.name.split("_", 1)[0]

        for m in HASH_LINE_RE.finditer(text):
            groups = m.groupdict() if m.groupdict() else {}
            account = (groups.get("account") or groups.get("user") or (m.groups()[0] if m.groups() else "")).strip()
            nt_hash = (groups.get("nt") or groups.get("hash") or (m.groups()[-1] if len(m.groups()) >= 2 else "")).strip()
            hash_type = "NTLM" if kind == "secretsdump" else "AS-REP (krb5asrep)"
            if not account or not nt_hash:
                continue
            key = (account.lower(), hash_type, nt_hash.lower())
            if key in seen:
                continue
            seen.add(key)
            records.append({
                "account": account,
                "hash_type": hash_type,
                "source": kind,
                "nt_hash": nt_hash,
            })

        if kind == "secretsdump":
            for m in ntlm_re.finditer(text):
                account = m.group("account").strip()
                nt_hash = m.group("nt").strip().lower()
                key = (account.lower(), "NTLM", nt_hash)
                if key in seen:
                    continue
                seen.add(key)
                records.append({
                    "account": account,
                    "hash_type": "NTLM",
                    "source": kind,
                    "nt_hash": nt_hash,
                })
        else:
            for m in asrep_re.finditer(text):
                account = m.group("account").strip()
                full_ticket = m.group(0).strip()
                key = (account.lower(), "AS-REP (krb5asrep)", full_ticket)
                if key in seen:
                    continue
                seen.add(key)
                records.append({
                    "account": account,
                    "hash_type": "AS-REP (krb5asrep)",
                    "source": kind,
                    "nt_hash": full_ticket,
                })

    return records
def _get_job_snapshot() -> dict[str, Any]:
    with _JOB_LOCK:
        return dict(_JOB_STATE)


def _run_proof_job(req: ProofRunRequest) -> None:
    started_at = datetime.now(timezone.utc).isoformat()
    with _JOB_LOCK:
        _JOB_STATE.update(
            {
                "state": "running",
                "target": f"{req.domain}\\{req.user}",
                "started_at": started_at,
                "finished_at": None,
                "error": None,
            }
        )

    if not SCRIPT_PATH.exists():
        with _JOB_LOCK:
            _JOB_STATE.update(
                {
                    "state": "failed",
                    "finished_at": datetime.now(timezone.utc).isoformat(),
                    "error": f"Runner script not found: {SCRIPT_PATH}",
                }
            )
        return

    cmd = [
        "python3",
        str(SCRIPT_PATH),
        "--dc-ip",
        req.dc_ip,
        "--domain",
        req.domain,
        "--user",
        req.user,
        "--timeout",
        str(max(10, int(req.timeout))),
        "--out-dir",
        str(PROOF_DIR),
    ]
    if req.password:
        cmd += ["--password", req.password]
    if req.hashes:
        cmd += ["--hashes", req.hashes]
    if req.include_secretsdump:
        cmd.append("--include-secretsdump")

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(30, int(req.timeout) + 60),
        )
        summary = _load_summary()
        checks = summary.get("checks", []) if isinstance(summary, dict) else []
        failed_checks = [
            f"{c.get('tool')}: {c.get('category')}/{c.get('code')}"
            for c in checks
            if isinstance(c, dict) and c.get("status") != "ok"
        ]
        if proc.returncode != 0 and not summary:
            state = "failed"
            err = (proc.stderr or proc.stdout or f"Exit code {proc.returncode}").strip()[:300]
        elif failed_checks:
            state = "completed_with_errors"
            err = "; ".join(failed_checks)[:300]
        else:
            state = "completed"
            err = None
    except subprocess.TimeoutExpired:
        state = "failed"
        err = "Background runner timed out"
    except OSError as exc:
        state = "failed"
        err = f"OSError: {exc}"

    with _JOB_LOCK:
        _JOB_STATE.update(
            {
                "state": state,
                "finished_at": datetime.now(timezone.utc).isoformat(),
                "error": err,
            }
        )


def _load_adcs_assessment() -> dict[str, Any] | None:
    adcs_path = PROOF_DIR / "adcs_assessment.json"
    if not adcs_path.exists():
        return None
    try:
        data = json.loads(adcs_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


@router.get("/adcs")
def get_adcs_assessment() -> dict[str, Any]:
    """Возвращает результаты read-only аудита шаблонов сертификатов AD CS."""
    return {
        "proof_dir": str(PROOF_DIR),
        "assessment": _load_adcs_assessment(),
    }


@router.get("/status")
def get_proof_status() -> dict[str, Any]:
    """Возвращает состояние фоновой задачи и классифицированный proof_summary.json."""
    return {
        "proof_dir": str(PROOF_DIR),
        "job": _get_job_snapshot(),
        "summary": _load_summary(),
        "adcs_assessment": _load_adcs_assessment(),
    }


EMPTY_NTLM_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"
PRIVILEGED_SHORT_NAMES = {"administrator", "krbtgt"}


def _short_account_name(account: str) -> str:
    return account.split("\\")[-1].strip()


def _analyze_password_reuse(
    items: list[dict[str, Any]], reveal: bool = False
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    by_hash: dict[str, list[str]] = {}
    for item in items:
        if item.get("hash_type") != "NTLM":
            continue
        nt = str(item.get("nt_hash") or "").strip().lower()
        if len(nt) != 32 or nt == EMPTY_NTLM_HASH:
            continue
        acc = str(item.get("account") or "").strip()
        if acc and acc not in by_hash.setdefault(nt, []):
            by_hash[nt].append(acc)

    clusters: list[dict[str, Any]] = []
    hash_meta: dict[str, dict[str, Any]] = {}
    for nt, accounts in by_hash.items():
        if len(accounts) < 2:
            continue
        short_names = [_short_account_name(a) for a in accounts]
        has_tz = any(s.lower() in PRIVILEGED_SHORT_NAMES for s in short_names)
        severity = "CRITICAL" if has_tz else "HIGH"
        clusters.append(
            {
                "nt_hash": nt if reveal else _mask_hash(nt),
                "count": len(accounts),
                "accounts": accounts,
                "short_accounts": short_names,
                "has_tier_zero": has_tz,
                "severity": severity,
            }
        )
        hash_meta[nt] = {
            "reused": True,
            "reuse_count": len(accounts),
            "reuse_critical": has_tz,
        }

    clusters.sort(key=lambda c: (-int(c["has_tier_zero"]), -c["count"]))
    return clusters, hash_meta


@router.get("/hashes")
def list_proof_hashes(
    reveal: bool = Query(default=False, description="Показывать хэш целиком в Lab Mode"),
) -> dict[str, Any]:
    items = _parse_artifacts()
    reuse_clusters, hash_meta = _analyze_password_reuse(items, reveal=reveal)
    out = []
    for item in items:
        row = dict(item)
        raw_nt = str(row.get("nt_hash") or "").strip().lower()
        meta = hash_meta.get(raw_nt, {"reused": False, "reuse_count": 1, "reuse_critical": False})
        row.update(meta)
        if not reveal:
            row["nt_hash"] = row.get("nt_masked") or _mask_hash(str(row.get("nt_hash", "")))
        out.append(row)
    return {
        "proof_dir": str(PROOF_DIR),
        "reveal": reveal,
        "count": len(out),
        "hashes": out,
        "reuse_clusters": reuse_clusters,
        "job": _get_job_snapshot(),
        "summary": _load_summary(),
    }


@router.post("/run")
def run_proof_verification(req: ProofRunRequest, background_tasks: BackgroundTasks) -> dict[str, Any]:
    """Запускает верификацию и сбор артефактов стенда в фоне из интерфейса."""
    with _JOB_LOCK:
        already_running = _JOB_STATE.get("state") == "running"
    if already_running:
        return {
            "status": "already_running",
            "proof_dir": str(PROOF_DIR),
            "target": _JOB_STATE.get("target"),
            "job": _get_job_snapshot(),
        }

    background_tasks.add_task(_run_proof_job, req)
    return {
        "status": "started",
        "proof_dir": str(PROOF_DIR),
        "target": f"{req.domain}\\{req.user}",
        "job": _get_job_snapshot(),
    }
