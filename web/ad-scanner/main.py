import asyncio
import copy
import csv
import io
import json
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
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

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SCAN_LOGS_DIR = PROJECT_ROOT / "logs" / "scans"
STATIC_DIR = Path(__file__).resolve().parent / "static"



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
        self.progress_pct: int = 0
        self.target_summary: str = ""
        self.scan_mode: str = "unauthenticated"
        self.target_scope: str = ""
        self.log_file: Optional[str] = None
        self.report_file: Optional[str] = None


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
    scan_mode: Optional[str] = "unauthenticated"  # "unauthenticated" | "authenticated"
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
    progress_pct: int = 0
    started_at: Optional[str]
    finished_at: Optional[str]
    error: Optional[str]
    target_summary: Optional[str] = ""
    scan_mode: Optional[str] = "unauthenticated"
    target_scope: Optional[str] = ""
    log_file: Optional[str] = None
    report_file: Optional[str] = None


async def _run_scan_job(scan_id: str, target_cfg: config.TargetConfig):
    """Асинхронный воркер, выполняющий вызов сканера с заданной целью и записью отдельного лога запуска."""
    active_scope = target_cfg.target_scope or target_cfg.dc_ip
    mode_label = "Аутентифицированный аудит" if target_cfg.scan_mode == "authenticated" else "Blackbox (Без учётных данных)"
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    base_name = f"scan_{ts}_{scan_id[:8]}"
    log_filename = f"{base_name}.log"
    report_filename = f"{base_name}.json"
    SCAN_LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_path = SCAN_LOGS_DIR / log_filename
    report_path = SCAN_LOGS_DIR / report_filename

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    root_logger = logging.getLogger()
    root_logger.addHandler(file_handler)

    try:
        async with STATE.lock:
            if STATE.scan_id != scan_id:
                return
            STATE.status = "running"
            if target_cfg.use_mock:
                summary = f"Демо-режим: {active_scope} ({mode_label})"
            else:
                summary = f"{active_scope} ({mode_label})"
            STATE.progress = f"Этап 1/5: Инициализация аудита {active_scope}..."
            STATE.progress_pct = 5
            STATE.started_at = datetime.now(timezone.utc).isoformat()
            STATE.target_summary = summary
            STATE.scan_mode = target_cfg.scan_mode
            STATE.target_scope = active_scope
            STATE.log_file = log_filename
            STATE.report_file = report_filename

        log.info(
            "=== Старт сканирования %s | scope=%s | mode=%s | dc_ip=%s | domain=%s ===",
            scan_id,
            active_scope,
            target_cfg.scan_mode,
            target_cfg.dc_ip,
            target_cfg.domain,
        )

        def _progress_cb(pct: int, msg: str):
            if STATE.scan_id == scan_id:
                STATE.progress_pct = max(0, min(100, int(pct)))
                STATE.progress = msg

        loop = asyncio.get_running_loop()
        try:
            if target_cfg.use_mock:
                result: ScanResult = await loop.run_in_executor(None, scanner_mock.run_scanner, target_cfg)
            else:
                result: ScanResult = await loop.run_in_executor(
                    None, lambda: scanner.run_scanner(target_cfg, progress_cb=_progress_cb)
                )
        except Exception as e:
            log.exception("Непредвиденная ошибка в процессе сканирования")
            finished_err = datetime.now(timezone.utc).isoformat()
            async with STATE.lock:
                if STATE.scan_id == scan_id:
                    STATE.status = "error"
                    STATE.error = str(e)
                    STATE.finished_at = finished_err
                    STATE.progress = ""
            try:
                report_path.write_text(
                    json.dumps(
                        {
                            "scan_id": scan_id,
                            "started_at": STATE.started_at,
                            "finished_at": finished_err,
                            "status": "error",
                            "error": str(e),
                            "target_scope": active_scope,
                            "scan_mode": target_cfg.scan_mode,
                            "log_file": log_filename,
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    encoding="utf-8",
                )
            except Exception:
                pass
            return

        # Автосохранение графа в data/ и загрузка в Neo4j
        if getattr(result, "graph_payload", None) and result.status != "error":
            try:
                from graph.ad_graph_builder import save_graph_snapshot
                from graph_routes import DATA_DIR, IngestRequest, ingest_graph

                filename = f"{base_name}.json"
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
        log.info(
            "=== Завершение сканирования %s | status=%s | total=%d | vulnerable=%d | safe=%d | graph=%s ===",
            scan_id,
            result.status,
            result.total,
            result.vulnerable,
            result.safe,
            result.graph_file or "-",
        )

        try:
            report_payload = {
                "scan_id": scan_id,
                "started_at": STATE.started_at,
                "finished_at": finished_iso,
                "log_file": log_filename,
                **result.as_dict(),
            }
            report_path.write_text(json.dumps(report_payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as rep_err:
            log.warning("Не удалось сохранить файл отчёта %s: %s", report_path, rep_err)

        async with STATE.lock:
            if STATE.scan_id != scan_id:
                return
            STATE.result = result
            STATE.status = "error" if result.status == "error" else "done"
            STATE.error = result.error
            STATE.finished_at = finished_iso
            STATE.progress = ""
            STATE.progress_pct = 100 if result.status != "error" else 0

            # Сохранение результатов сканирования в SQLite
            try:
                database.save_scan(scan_id, STATE.started_at, finished_iso, result, log_file=log_filename)
            except Exception as db_err:
                log.error("Ошибка сохранения результатов в базу данных: %s", db_err)
    finally:
        root_logger.removeHandler(file_handler)
        try:
            file_handler.flush()
            file_handler.close()
        except Exception:
            pass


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
    STATE.scan_id = None
    STATE.status = "idle"
    STATE.started_at = None
    STATE.finished_at = None
    STATE.result = None
    STATE.error = None
    STATE.progress = ""
    STATE.progress_pct = 0
    STATE.target_summary = ""
    STATE.scan_mode = config.CURRENT_TARGET.scan_mode or "unauthenticated"
    STATE.target_scope = config.CURRENT_TARGET.target_scope or config.CURRENT_TARGET.dc_ip or ""
    STATE.log_file = None
    STATE.report_file = None
    log.info("Сервер готов к работе (чистый старт, режим по умолчанию: %s)", STATE.scan_mode)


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
    """Получение текущих настроек цели (логин и пароль не сохраняются между запусками)."""
    cfg = config.CURRENT_TARGET
    return {
        "dc_ip": cfg.dc_ip,
        "target_scope": cfg.target_scope,
        "domain": cfg.domain,
        "search_base": cfg.search_base,
        "username": "",
        "ldap_port": cfg.ldap_port,
        "use_ssl": cfg.use_ssl,
        "use_mock": cfg.use_mock,
        "scan_mode": cfg.scan_mode or "unauthenticated",
        "audit_accounts": cfg.audit_accounts,
        "audit_delegation": cfg.audit_delegation,
        "audit_passwords": cfg.audit_passwords,
        "audit_smb": cfg.audit_smb,
        "has_password": False,
    }


@app.post("/api/config")
async def save_app_config(req: TargetConfigRequest):
    """Сохранение настроек цели без немедленного запуска сканирования (логин и пароль не сохраняются)."""
    search_base = req.search_base
    if not search_base and req.domain:
        search_base = config.auto_search_base(req.domain)

    cfg = config.update_target_config(
        dc_ip=req.dc_ip,
        target_scope=req.target_scope,
        domain=req.domain,
        search_base=search_base,
        username="",
        password="",
        ldap_port=req.ldap_port,
        use_ssl=req.use_ssl,
        use_mock=req.use_mock,
        scan_mode=req.scan_mode or "unauthenticated",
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
            "username": "",
            "ldap_port": cfg.ldap_port,
            "use_ssl": cfg.use_ssl,
            "use_mock": cfg.use_mock,
            "scan_mode": cfg.scan_mode,
            "audit_accounts": cfg.audit_accounts,
            "audit_delegation": cfg.audit_delegation,
            "audit_passwords": cfg.audit_passwords,
            "audit_smb": cfg.audit_smb,
            "has_password": False,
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

        req_username = ""
        req_password = ""
        if target_req:
            search_base = target_req.search_base
            if not search_base and target_req.domain:
                search_base = config.auto_search_base(target_req.domain)

            req_username = (target_req.username or "").strip()
            req_password = target_req.password or ""

            config.update_target_config(
                dc_ip=target_req.dc_ip,
                target_scope=target_req.target_scope,
                domain=target_req.domain,
                search_base=search_base,
                username="",
                password="",
                ldap_port=target_req.ldap_port,
                use_ssl=target_req.use_ssl,
                use_mock=target_req.use_mock,
                scan_mode=target_req.scan_mode or "unauthenticated",
                audit_accounts=target_req.audit_accounts,
                audit_delegation=target_req.audit_delegation,
                audit_passwords=target_req.audit_passwords,
                audit_smb=target_req.audit_smb,
            )

        task_cfg = copy.copy(config.CURRENT_TARGET)
        if task_cfg.scan_mode == "authenticated":
            task_cfg.username = req_username
            task_cfg.password = req_password
        else:
            task_cfg.username = ""
            task_cfg.password = ""

        scan_id = uuid.uuid4().hex
        STATE.scan_id = scan_id
        STATE.status = "running"
        STATE.progress = "Инициализация параметров..."
        STATE.progress_pct = 5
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
        progress_pct=STATE.progress_pct,
        started_at=STATE.started_at,
        finished_at=STATE.finished_at,
        error=STATE.error,
        target_summary=STATE.target_summary,
        scan_mode=STATE.scan_mode,
        target_scope=STATE.target_scope,
        log_file=STATE.log_file,
        report_file=STATE.report_file,
    )


@app.get("/api/results")
async def get_results(include_saved: bool = False):
    """
    Получение результатов текущего сканирования.
    По умолчанию (include_saved=False) не возвращает прошлый скан из БД на чистом старте;
    при include_saved=True загружает последний сохранённый скан из SQLite.
    """
    if STATE.result is not None:
        return {
            **STATE.result.as_dict(),
            "has_saved_scan": True,
            "from_current_session": True,
            "log_file": STATE.log_file,
            "report_file": STATE.report_file,
        }

    latest_from_db = database.get_latest_scan()
    if include_saved and latest_from_db:
        return {**latest_from_db, "has_saved_scan": True, "from_current_session": False}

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
        "has_saved_scan": bool(latest_from_db),
        "from_current_session": False,
    }


@app.get("/api/history")
async def get_history(limit: int = 30):
    """Получение списка последних сканирований."""
    return database.get_scan_history(limit=limit)


@app.get("/api/scans")
async def list_scans(limit: int = 50):
    """Список всех сканов в стиле OpenVAS (каждый запуск отдельно)."""
    scans = database.get_scan_history(limit=limit)
    # Если для старых сканов graph_file пуст в БД, пробуем найти файл по префиксу ID в data/
    from graph_routes import DATA_DIR

    graph_by_id8: Dict[str, str] = {}
    if DATA_DIR.exists():
        for p in DATA_DIR.glob("scan_*.json"):
            parts = p.stem.split("_")
            if len(parts) >= 4:
                graph_by_id8[parts[-1]] = p.name

    log_by_id8: Dict[str, str] = {}
    if SCAN_LOGS_DIR.exists():
        for p in SCAN_LOGS_DIR.glob("scan_*.log"):
            parts = p.stem.split("_")
            if len(parts) >= 4:
                log_by_id8[parts[-1]] = p.name

    for sc in scans:
        id8 = str(sc.get("id") or "")[:8]
        if not sc.get("graph_file") and id8 in graph_by_id8:
            sc["graph_file"] = graph_by_id8[id8]
        if not sc.get("log_file") and id8 in log_by_id8:
            sc["log_file"] = log_by_id8[id8]
    return {"count": len(scans), "scans": scans}


@app.get("/api/scans/{scan_id}")
async def get_scan_detail(scan_id: str):
    """Возвращает полный отчёт конкретного сканирования по его ID."""
    sc = database.get_scan_by_id(scan_id)
    if not sc:
        raise HTTPException(status_code=404, detail=f"Сканирование не найдено: {scan_id}")
    from graph_routes import DATA_DIR

    id8 = str(sc.get("id") or "")[:8]
    if not sc.get("graph_file") and DATA_DIR.exists():
        matches = list(DATA_DIR.glob(f"scan_*_{id8}.json"))
        if matches:
            sc["graph_file"] = matches[0].name
    if not sc.get("log_file") and SCAN_LOGS_DIR.exists():
        matches = list(SCAN_LOGS_DIR.glob(f"scan_*_{id8}.log"))
        if matches:
            sc["log_file"] = matches[0].name
    return sc


@app.delete("/api/scans")
async def clear_all_scans():
    """Очищает всю историю сканирований в SQLite."""
    with database.get_connection() as conn:
        conn.execute("DELETE FROM findings")
        cur = conn.execute("DELETE FROM scans")
        conn.commit()
        removed = cur.rowcount
    STATE.scan_id = None
    STATE.result = None
    STATE.status = "idle"
    return {"status": "ok", "deleted_count": removed}


@app.delete("/api/scans/{scan_id}")
async def remove_scan(scan_id: str):
    """Удаляет конкретный скан из истории SQLite."""
    deleted = database.delete_scan(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Сканирование не найдено: {scan_id}")
    if STATE.scan_id == scan_id:
        STATE.scan_id = None
        STATE.result = None
        STATE.status = "idle"
    return {"status": "ok", "deleted": scan_id}


@app.get("/api/logs")
async def list_scan_logs(limit: int = 30):
    """Возвращает список сохранённых логов и отчётов запусков из logs/scans/."""
    SCAN_LOGS_DIR.mkdir(parents=True, exist_ok=True)
    files = sorted(
        (p for p in SCAN_LOGS_DIR.iterdir() if p.is_file() and p.suffix in {".log", ".json"}),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )[:limit]
    return {
        "directory": str(SCAN_LOGS_DIR),
        "count": len(files),
        "files": [
            {
                "name": p.name,
                "kind": "log" if p.suffix == ".log" else "report_json",
                "size_bytes": p.stat().st_size,
                "modified_at": datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).isoformat(),
                "url": f"/api/logs/{p.name}",
            }
            for p in files
        ],
    }


@app.get("/api/logs/{filename}")
async def get_scan_log_file(filename: str):
    """Возвращает содержимое конкретного файла лога или JSON-отчёта из logs/scans/."""
    target = (SCAN_LOGS_DIR / filename).resolve()
    if not target.is_relative_to(SCAN_LOGS_DIR.resolve()) or not target.is_file():
        raise HTTPException(status_code=404, detail=f"Файл лога не найден: {filename}")
    media_type = "application/json; charset=utf-8" if target.suffix == ".json" else "text/plain; charset=utf-8"
    return Response(content=target.read_text(encoding="utf-8", errors="replace"), media_type=media_type)


@app.get("/api/export/csv")
async def export_csv(scan_id: Optional[str] = None):
    """Экспорт результатов выбранного (или последнего) скана в формате CSV."""
    results = database.get_scan_by_id(scan_id) if scan_id else await get_results(include_saved=True)
    if not results:
        raise HTTPException(status_code=404, detail="Результаты сканирования не найдены")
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
async def export_json(scan_id: Optional[str] = None):
    """Экспорт полных результатов выбранного (или последнего) аудита в формате JSON."""
    results = database.get_scan_by_id(scan_id) if scan_id else await get_results(include_saved=True)
    if not results:
        raise HTTPException(status_code=404, detail="Результаты сканирования не найдены")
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
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
async def index():
    return FileResponse(
        str(STATIC_DIR / "index.html"),
        headers={"Cache-Control": "no-store, no-cache, must-revalidate"},
    )
