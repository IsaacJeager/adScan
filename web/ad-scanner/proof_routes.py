from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Query

router = APIRouter(prefix="/api/proof", tags=["proof"])

PROOF_DIR = Path(__file__).resolve().parents[2] / "artifacts" / "lab_proof"
HASH_LINE_RE = re.compile(r"^\s*([^:\s\\]+(?:\\[^:\s]+)?):(\d+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32})")
TGT_RE = re.compile(r"\$krb5asrep\$23\$([^@]+)@[^:]+:([^\s]+)", re.IGNORECASE)
TGS_RE = re.compile(r"\$krb5tgs\$23\$([^*]+)\*[^*]+\*[^:]+:([^\s]+)", re.IGNORECASE)


def _mask_hash(val: str) -> str:
    if len(val) <= 8:
        return "*" * len(val)
    return f"{val[:4]}…{val[-4:]}"


def _parse_artifacts() -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not PROOF_DIR.exists():
        return records

    for path in sorted(PROOF_DIR.glob("*.txt")):
        text = path.read_text(encoding="utf-8", errors="ignore")
        kind = path.name.split("_", 1)[0]
        for m in HASH_LINE_RE.finditer(text):
            user, rid, lm, nt = m.groups()
            records.append(
                {
                    "account": user,
                    "rid": rid,
                    "source": kind,
                    "file": path.name,
                    "nt_hash": nt.lower(),
                    "nt_masked": _mask_hash(nt.lower()),
                    "hash_type": "NTLM",
                }
            )
        for m in TGT_RE.finditer(text):
            user, digest = m.groups()
            records.append(
                {
                    "account": user,
                    "rid": None,
                    "source": kind,
                    "file": path.name,
                    "nt_hash": digest,
                    "nt_masked": _mask_hash(digest),
                    "hash_type": "AS-REP (krb5asrep)",
                }
            )
        for m in TGS_RE.finditer(text):
            user, digest = m.groups()
            records.append(
                {
                    "account": user,
                    "rid": None,
                    "source": kind,
                    "file": path.name,
                    "nt_hash": digest,
                    "nt_masked": _mask_hash(digest),
                    "hash_type": "Kerberoast (krb5tgs)",
                }
            )
    return records


@router.get("/hashes")
def list_proof_hashes(reveal: bool = Query(default=False, description="Показывать хэш целиком в Lab Mode")) -> dict[str, Any]:
    items = _parse_artifacts()
    out = []
    for item in items:
        row = dict(item)
        if not reveal:
            row["nt_hash"] = row["nt_masked"]
        out.append(row)
    return {
        "proof_dir": str(PROOF_DIR),
        "reveal": reveal,
        "count": len(out),
        "hashes": out,
    }


from fastapi import BackgroundTasks
from pydantic import BaseModel
import subprocess


class ProofRunRequest(BaseModel):
    dc_ip: str = "192.168.10.10"
    domain: str = "diplom.local"
    user: str = "svc_sql"
    password: str = ""
    hashes: str = ""
    include_secretsdump: bool = True


def _run_proof_job(req: ProofRunRequest) -> None:
    script = Path(__file__).resolve().parents[2] / "scripts" / "lab_proof_runner.py"
    if not script.exists():
        return
    cmd = [
        "python3",
        str(script),
        "--dc-ip", req.dc_ip,
        "--domain", req.domain,
        "--user", req.user,
        "--out-dir", str(PROOF_DIR),
    ]
    if req.password:
        cmd += ["--password", req.password]
    if req.hashes:
        cmd += ["--hashes", req.hashes]
    if req.include_secretsdump:
        cmd.append("--include-secretsdump")
    subprocess.run(cmd, capture_output=True, text=True, timeout=180)


@router.post("/run")
def run_proof_verification(req: ProofRunRequest, background_tasks: BackgroundTasks) -> dict[str, Any]:
    """Запускает верификацию и сбор артефактов стенда в фоне из интерфейса."""
    background_tasks.add_task(_run_proof_job, req)
    return {"status": "started", "proof_dir": str(PROOF_DIR), "target": f"{req.domain}\\{req.user}"}
