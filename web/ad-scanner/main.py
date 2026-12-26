import asyncio
import copy
import csv
import io
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

import config
import database
import network_discovery
from scanner import ScanResult
import scanner
import scanner_mock

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
log = logging.getLogger("ad-scanner-api")

from graph_routes import router as graph_router
from proof_routes import router as proof_router



class ScanState:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.scan_id: Optional[str] = None
        self.status: str = "idle"  # idle | running | done | error
        self.started_at: Optional[str] = None
        self.finished_at: Optional[str] = None
        self.result: Optional[ScanResult] = None
        self.error: Optional[str] = None
        self.progress: str = ""
        self.target_summary: str = ""
        self.scan_mode: str = "authenticated"
        self.target_scope: str = ""


STATE = ScanState()


class TargetConfigRequest(BaseModel):
    dc_ip: Optional[str] = None
    target_scope: Optional[str] = None
    domain: Optional[str] = None
    search_base: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None
    ldap_port: Optional[int] = 389
    use_ssl: Optional[bool] = False
    use_mock: Optional[bool] = False
    scan_mode: Optional[str] = "authenticated"  # "authenticated" | "unauthenticated"
    audit_accounts: Optional[bool] = True
    audit_delegation: Optional[bool] = True
    audit_passwords: Optional[bool] = True
    audit_smb: Optional[bool] = True


class DiscoverRequest(BaseModel):
    target_scope: str
    use_mock: Optional[bool] = False


class ScanStartResponse(BaseModel):
    scan_id: str
    status: str
    message: str
    target_summary: str
    scan_mode: str


class StatusResponse(BaseModel):
    scan_id: Optional[str]
    status: str
    progress: str
    started_at: Optional[str]
    finished_at: Optional[str]
    error: Optional[str]
    target_summary: Optional[str] = ""
    scan_mode: Optional[str] = "authenticated"
    target_scope: Optional[str] = ""


async def _run_scan_job(scan_id: str, target_cfg: config.TargetConfig):
    """Асинхронный воркер, выполняющий вызов сканера с заданной целью."""
    active_scope = target_cfg.target_scope or target_cfg.dc_ip
    mode_label = "Аутентифицированный аудит" if target_cfg.scan_mode == "authenticated" else "Blackbox (Без учётных данных)"
    
    async with STATE.lock:
        if STATE.scan_id != scan_id:
            return
        STATE.status = "running"
        if target_cfg.use_mock:
            summary = f"Демо-режим: {active_scope} ({mode_label})"
        else:
            summary = f"{active_scope} ({mode_label})"
        STATE.progress = f"Аудит Active Directory в {active_scope}..."
        STATE.started_at = datetime.now(timezone.utc).isoformat()
        STATE.target_summary = summary
        STATE.scan_mode = target_cfg.scan_mode
        STATE.target_scope = active_scope

    loop = asyncio.get_running_loop()
    try:
        worker_func = scanner_mock.run_scanner if target_cfg.use_mock else scanner.run_scanner
        result: ScanResult = await loop.run_in_executor(None, worker_func, target_cfg)
    except Exception as e:
        log.exception("Непредвиденная ошибка в процессе сканирования")
        async with STATE.lock:
            if STATE.scan_id == scan_id:
                STATE.status = "error"
                STATE.error = str(e)
                STATE.finished_at = datetime.now(timezone.utc).isoformat()
                STATE.progress = ""
        return

    # Автосохранение графа в data/ и загрузка в Neo4j
    if getattr(result, "graph_payload", None) and result.status != "error":
        try:
            from graph.ad_graph_builder import save_graph_snapshot
            from graph_routes import DATA_DIR, IngestRequest, ingest_graph

            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            filename = f"scan_{ts}_{scan_id[:8]}.json"
            await loop.run_in_executor(
                None, save_graph_snapshot, result.graph_payload, DATA_DIR, filename
            )
            result.graph_file = filename
            ingest_res = await loop.run_in_executor(
                None, ingest_graph, IngestRequest(filename=filename, clear_existing=True)
            )
            log.info(
                "Граф %s загружен в Neo4j (%d узлов, %d рёбер)",
                filename,
                ingest_res.get("nodes_loaded", 0),
                ingest_res.get("edges_loaded", 0),
            )
        except Exception as graph_sync_err:
            log.warning("Ошибка автозагрузки графа в Neo4j: %s", graph_sync_err)

    finished_iso = datetime.now(timezone.utc).isoformat()
    async with STATE.lock:
        if STATE.scan_id != scan_id:
            return
        STATE.result = result
        STATE.status = "error" if result.status == "error" else "done"
        STATE.error = result.error
        STATE.finished_at = finished_iso
        STATE.progress = ""

        # Сохранение результатов сканирования в SQLite
        try:
            database.save_scan(scan_id, STATE.started_at, finished_iso, result)
        except Exception as db_err:
            log.error("Ошибка сохранения результатов в базу данных: %s", db_err)


app = FastAPI(
    title="AD Attack Path Scanner API",
    description="REST API для автоматизированного выявления векторов атак в Active Directory",
    version="2.0.0",
)
app.include_router(graph_router)
app.include_router(proof_router)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
async def startup_event():
    database.init_db()
    latest = database.get_latest_scan()
    if latest:
        log.info("Загружен сохранённый результат предыдущего сканирования (ID: %s)", latest["id"])
        STATE.scan_id = latest["id"]
        STATE.status = latest["status"]
        STATE.started_at = latest["started_at"]
        STATE.finished_at = latest["finished_at"]
        STATE.error = latest["error"]
        STATE.scan_mode = latest.get("scan_mode", "authenticated")
        STATE.target_scope = latest.get("target_scope", "")
        STATE.target_summary = f"{latest.get('target_scope') or latest.get('target_dc', '')} ({latest.get('target_domain', '')})"


@app.post("/api/discover")
async def discover_target(req: DiscoverRequest):
    """
    Эндпоинт автоматической разведки (Auto-Discovery).
    Принимает Target Scope (доменное имя diplom.local или IP 192.168.10.10).
    Автоматически определяет:
    - IP контроллера домена (через DNS SRV или прямое указание IP)
    - Доменное имя FQDN
    - Search Base (defaultNamingContext через RootDSE / SMB2 NTLMSSP)
    - Открытые порты служб Active Directory
    """
    if not req.target_scope or not req.target_scope.strip():
        raise HTTPException(status_code=400, detail="Укажите целевую область (Target Scope): домен или IP.")

    loop = asyncio.get_running_loop()
    is_mock = req.use_mock or config.CURRENT_TARGET.use_mock

    res = await loop.run_in_executor(
        None,
        network_discovery.auto_discover_target,
        req.target_scope,
        is_mock,
    )

    if res.get("status") == "error":
        raise HTTPException(status_code=400, detail=res.get("error", "Ошибка при выполнении разведки"))

    # Обновляем активную конфигурацию найденными параметрами
    config.update_target_config(
        target_scope=req.target_scope,
        dc_ip=res.get("dc_ip"),
        domain=res.get("domain"),
        search_base=res.get("search_base"),
        use_mock=is_mock,
    )

    return res


@app.get("/api/config")
async def get_app_config():
    """Получение текущих настроек цели (без раскрытия открытого пароля)."""
    cfg = config.CURRENT_TARGET
    return {
        "dc_ip": cfg.dc_ip,
        "target_scope": cfg.target_scope,
        "domain": cfg.domain,
        "search_base": cfg.search_base,
        "username": cfg.username,
        "ldap_port": cfg.ldap_port,
        "use_ssl": cfg.use_ssl,
        "use_mock": cfg.use_mock,
        "scan_mode": cfg.scan_mode,
        "audit_accounts": cfg.audit_accounts,
        "audit_delegation": cfg.audit_delegation,
        "audit_passwords": cfg.audit_passwords,
        "audit_smb": cfg.audit_smb,
        "has_password": bool(cfg.password),
    }


@app.post("/api/config")
async def save_app_config(req: TargetConfigRequest):
    """Сохранение настроек цели без немедленного запуска сканирования."""
    search_base = req.search_base
    if not search_base and req.domain:
        search_base = config.auto_search_base(req.domain)

    pwd = req.password if (req.password and req.password.strip()) else config.CURRENT_TARGET.password

    cfg = config.update_target_config(
        dc_ip=req.dc_ip,
        target_scope=req.target_scope,
        domain=req.domain,
        search_base=search_base,
        username=req.username,
        password=pwd,
        ldap_port=req.ldap_port,
        use_ssl=req.use_ssl,
        use_mock=req.use_mock,
        scan_mode=req.scan_mode,
        audit_accounts=req.audit_accounts,
        audit_delegation=req.audit_delegation,
        audit_passwords=req.audit_passwords,
        audit_smb=req.audit_smb,
    )
    return {
        "status": "ok",
        "message": "Параметры сканирования сохранены",
        "config": {
            "dc_ip": cfg.dc_ip,
            "target_scope": cfg.target_scope,
            "domain": cfg.domain,
            "search_base": cfg.search_base,
            "username": cfg.username,
            "ldap_port": cfg.ldap_port,
            "use_ssl": cfg.use_ssl,
            "use_mock": cfg.use_mock,
            "scan_mode": cfg.scan_mode,
            "audit_accounts": cfg.audit_accounts,
            "audit_delegation": cfg.audit_delegation,
            "audit_passwords": cfg.audit_passwords,
            "audit_smb": cfg.audit_smb,
            "has_password": bool(cfg.password),
        }
    }


@app.post("/api/scan", response_model=ScanStartResponse)
async def start_scan(
    background: BackgroundTasks,
    target_req: Optional[TargetConfigRequest] = None,
):
    """
    Запуск нового сканирования.
    Если передано тело target_req, обновляет параметры цели и запускает аудит.
    """
    async with STATE.lock:
        if STATE.status == "running":
            raise HTTPException(status_code=409, detail="Сканирование уже выполняется.")

        if target_req:
            search_base = target_req.search_base
            if not search_base and target_req.domain:
                search_base = config.auto_search_base(target_req.domain)

            pwd = target_req.password if (target_req.password and target_req.password.strip()) else config.CURRENT_TARGET.password

            config.update_target_config(
                dc_ip=target_req.dc_ip,
                target_scope=target_req.target_scope,
                domain=target_req.domain,
                search_base=search_base,
                username=target_req.username,
                password=pwd,
                ldap_port=target_req.ldap_port,
                use_ssl=target_req.use_ssl,
                use_mock=target_req.use_mock,
                scan_mode=target_req.scan_mode,
                audit_accounts=target_req.audit_accounts,
                audit_delegation=target_req.audit_delegation,
                audit_passwords=target_req.audit_passwords,
                audit_smb=target_req.audit_smb,
            )

        task_cfg = copy.copy(config.CURRENT_TARGET)

        scan_id = uuid.uuid4().hex
        STATE.scan_id = scan_id
        STATE.status = "running"
        STATE.progress = "Инициализация параметров..."
        STATE.result = None
        STATE.error = None
        STATE.scan_mode = task_cfg.scan_mode
        STATE.target_scope = task_cfg.target_scope or task_cfg.dc_ip

    background.add_task(_run_scan_job, scan_id, task_cfg)
    summary = f"Mock Demo ({task_cfg.target_scope})" if task_cfg.use_mock else f"{task_cfg.target_scope or task_cfg.dc_ip} ({task_cfg.scan_mode})"
    return ScanStartResponse(
        scan_id=scan_id,
        status="running",
        message="Сканирование успешно инициировано",
        target_summary=summary,
        scan_mode=task_cfg.scan_mode,
    )


@app.get("/api/status", response_model=StatusResponse)
async def get_status():
    """Проверка текущего статуса сканирования."""
    return StatusResponse(
        scan_id=STATE.scan_id,
        status=STATE.status,
        progress=STATE.progress,
        started_at=STATE.started_at,
        finished_at=STATE.finished_at,
        error=STATE.error,
        target_summary=STATE.target_summary,
        scan_mode=STATE.scan_mode,
        target_scope=STATE.target_scope,
    )


@app.get("/api/results")
async def get_results():
    """Получение результатов последнего сканирования."""
    if STATE.result is not None:
        return STATE.result.as_dict()

    latest_from_db = database.get_latest_scan()
    if latest_from_db:
        return latest_from_db

    return {
        "status": STATE.status,
        "findings": [],
        "discovered_hosts": [],
        "total": 0,
        "vulnerable": 0,
        "safe": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "scan_mode": STATE.scan_mode,
        "target_scope": STATE.target_scope,
        "error": STATE.error,
    }


@app.get("/api/history")
async def get_history():
    """Получение списка последних сканирований."""
    return database.get_scan_history(limit=10)


@app.get("/api/export/csv")
async def export_csv():
    """Экспорт результатов последнего скана в формате CSV."""
    results = await get_results()
    findings = results.get("findings", [])

    output = io.StringIO()
    writer = csv.writer(output, quoting=csv.QUOTE_MINIMAL)
    writer.writerow([
        "Scope",
        "ScanMode",
        "Category",
        "Target/Username",
        "DisplayName",
        "Status",
        "AttackPath_Vulnerability",
        "Severity",
        "RiskDescription",
        "Remediation",
    ])

    scope = results.get("target_scope", "")
    mode = results.get("scan_mode", "")

    for f in findings:
        writer.writerow([
            scope,
            mode,
            f.get("category", "account"),
            f.get("username", ""),
            f.get("display_name", ""),
            f.get("status", ""),
            f.get("vulnerability", "") or "None",
            f.get("severity", ""),
            f.get("description", ""),
            f.get("remediation", ""),
        ])

    csv_data = output.getvalue()
    filename = f"ad_scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"

    return Response(
        content=csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@app.get("/api/export/json")
async def export_json():
    """Экспорт полных результатов аудита в формате JSON."""
    results = await get_results()
    json_data = json.dumps(results, ensure_ascii=False, indent=2)
    filename = f"ad_scan_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    return Response(
        content=json_data,
        media_type="application/json",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "current_target": {
            "dc_ip": config.CURRENT_TARGET.dc_ip,
            "target_scope": config.CURRENT_TARGET.target_scope,
            "domain": config.CURRENT_TARGET.domain,
            "scan_mode": config.CURRENT_TARGET.scan_mode,
            "use_mock": config.CURRENT_TARGET.use_mock,
        }
    }


# Подключение статичных файлов и главной страницы
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
async def index():
    return FileResponse("static/index.html")
