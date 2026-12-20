#!/usr/bin/env bash
# =============================================================================
#  AD Attack Path Scanner — автоматический установщик
#  Создаёт структуру проекта, пишет все файлы, готовит venv и запускает сервер.
#
#  Использование:
#    chmod +x setup.sh
#    ./setup.sh              # создать + установить + запустить
#    ./setup.sh --no-run     # только создать + установить
#    ./setup.sh --mock       # использовать мок-сканер (без реального DC)
# =============================================================================
set -euo pipefail

# ---------- Параметры ----------
PROJECT_DIR="${PROJECT_DIR:-$(pwd)/ad-scanner}"
PYTHON_BIN="${PYTHON_BIN:-python3}"
RUN_SERVER=1
USE_MOCK=0

for arg in "$@"; do
  case "$arg" in
    --no-run) RUN_SERVER=0 ;;
    --mock)   USE_MOCK=1 ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "Неизвестный аргумент: $arg"; exit 1 ;;
  esac
done

# ---------- Утилиты ----------
log()  { printf "\033[1;34m[*]\033[0m %s\n" "$*"; }
ok()   { printf "\033[1;32m[+]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[!]\033[0m %s\n" "$*"; }
die()  { printf "\033[1;31m[-]\033[0m %s\n" "$*" >&2; exit 1; }

command -v "$PYTHON_BIN" >/dev/null || die "Не найден $PYTHON_BIN"
command -v curl >/dev/null || warn "curl не найден — проверка запуска будет пропущена"

log "Целевая папка проекта: $PROJECT_DIR"
mkdir -p "$PROJECT_DIR"/static
cd "$PROJECT_DIR"

# ---------- Файлы ----------
log "Пишу файлы проекта..."

# ---------- requirements.txt ----------
cat > requirements.txt <<'EOF'
fastapi==0.115.0
uvicorn[standard]==0.30.6
ldap3==2.9.1
pydantic==2.9.2
python-dotenv==1.0.1
EOF
ok "requirements.txt"

# ---------- .env ----------
if [[ ! -f .env ]]; then
cat > .env <<'EOF'
# --- Подключение к контроллеру домена ---
DC_IP=192.168.10.10
DOMAIN=diplom.local
SEARCH_BASE=dc=diplom,dc=local

# --- Сервисная учётная запись (только чтение!) ---
LDAP_USER=svc_sql@diplom.local
LDAP_PASSWORD=P@ssword123!
EOF
chmod 600 .env
ok ".env (создан, chmod 600)"
else
warn ".env уже существует — не перезаписываю"
fi

# ---------- .gitignore ----------
cat > .gitignore <<'EOF'
venv/
__pycache__/
*.pyc
.env
*.log
.DS_Store
EOF
ok ".gitignore"

# ---------- config.py ----------
cat > config.py <<'EOF'
"""Конфигурация приложения. Все значения — из переменных окружения."""
import os
from dotenv import load_dotenv

load_dotenv()

DC_IP       = os.getenv("DC_IP", "192.168.10.10")
DOMAIN      = os.getenv("DOMAIN", "diplom.local")
SEARCH_BASE = os.getenv("SEARCH_BASE", "dc=diplom,dc=local")
USERNAME    = os.getenv("LDAP_USER", "svc_sql@diplom.local")
PASSWORD    = os.getenv("LDAP_PASSWORD", "")

# Битовые флаги userAccountControl
FLAG_ACCOUNT_DISABLED = 0x0002
FLAG_PWD_NOT_REQD     = 0x0020
FLAG_PWD_NEVER_EXP    = 0x10000
FLAG_DONT_REQ_PREAUTH = 0x400000   # AS-REP Roasting

if not PASSWORD:
    import warnings
    warnings.warn("LDAP_PASSWORD не задан в .env — сканирование упадёт на bind")
EOF
ok "config.py"

# ---------- scanner.py ----------
cat > scanner.py <<'EOF'
"""Сервис сканирования Active Directory. Возвращает структурированный результат."""
import logging
from dataclasses import dataclass, field, asdict
from typing import Optional

from ldap3 import Server, Connection, ALL
from ldap3.core.exceptions import LDAPException

from config import (
    DC_IP, SEARCH_BASE, USERNAME, PASSWORD,
    FLAG_DONT_REQ_PREAUTH, FLAG_ACCOUNT_DISABLED,
)

log = logging.getLogger("scanner")


@dataclass
class Finding:
    username: str
    display_name: str
    status: str            # "vulnerable" | "safe"
    vulnerability: Optional[str]
    severity: str          # critical | high | medium | info | none
    description: str
    remediation: str = ""


@dataclass
class ScanResult:
    status: str = "ok"
    error: Optional[str] = None
    total: int = 0
    vulnerable: int = 0
    safe: int = 0
    findings: list = field(default_factory=list)

    def as_dict(self):
        return {
            "status": self.status,
            "error": self.error,
            "total": self.total,
            "vulnerable": self.vulnerable,
            "safe": self.safe,
            "findings": [asdict(f) for f in self.findings],
        }


def run_scanner() -> ScanResult:
    result = ScanResult()
    log.info("Connecting to LDAP %s", DC_IP)

    try:
        server = Server(DC_IP, get_info=ALL)
        conn = Connection(server, user=USERNAME, password=PASSWORD, auto_bind=True)
    except LDAPException as e:
        log.error("LDAP bind failed: %s", e)
        result.status = "error"
        result.error = f"LDAP bind failed: {e}"
        return result

    try:
        conn.search(
            search_base=SEARCH_BASE,
            search_filter="(&(objectCategory=person)(objectClass=user))",
            attributes=["sAMAccountName", "displayName", "userAccountControl",
                        "distinguishedName"],
        )

        for entry in conn.entries:
            username = str(entry.sAMAccountName) if entry.sAMAccountName else "?"
            display  = str(entry.displayName) if entry.displayName else username
            uac_raw  = entry.userAccountControl.value
            uac      = int(uac_raw) if uac_raw is not None else 0

            if uac & FLAG_ACCOUNT_DISABLED:
                result.findings.append(Finding(
                    username, display, "safe", None, "info",
                    "Учётная запись отключена (Account Disabled).",
                ))
                result.safe += 1
                continue

            if uac & FLAG_DONT_REQ_PREAUTH:
                result.findings.append(Finding(
                    username, display, "vulnerable", "AS-REP Roasting", "critical",
                    ("Учётная запись не требует Kerberos pre-authentication "
                     "(флаг DONT_REQ_PREAUTH). Атакующий может получить AS-REP, "
                     "зашифрованный ключом от пароля, и провести offline-брутфорс "
                     "(hashcat -m 18200)."),
                    ("Снять флаг 'Do not require Kerberos preauthentication' "
                     "в ADUC и убедиться, что пароль сложный."),
                ))
                result.vulnerable += 1
            else:
                result.findings.append(Finding(
                    username, display, "safe", None, "none",
                    "Pre-authentication требуется. AS-REP Roasting невозможен.",
                ))
                result.safe += 1

        result.total = len(result.findings)
        log.info("Scan finished: total=%d vuln=%d safe=%d",
                 result.total, result.vulnerable, result.safe)

    except LDAPException as e:
        log.exception("LDAP query error")
        result.status = "error"
        result.error = f"LDAP query error: {e}"
    finally:
        try:
            conn.unbind()
        except Exception:
            pass

    return result
EOF
ok "scanner.py"

# ---------- scanner_mock.py ----------
cat > scanner_mock.py <<'EOF'
"""Мок-сканер для демонстрации UI без контроллера домена."""
import time, random
from scanner import Finding, ScanResult

SAMPLE = [
    ("svc_sql",   "SQL Service",          True),
    ("svc_backup","Backup Service",       True),
    ("jdoe",      "John Doe",             False),
    ("amorozov",  "Alexey Morozov",       False),
    ("it-admin",  "IT Administrator",     False),
    ("helpdesk",  "Helpdesk Account",     True),
    ("e.smirnova","Elena Smirnova",       False),
    ("svc_web",   "Web Service",          False),
]

def run_scanner() -> ScanResult:
    time.sleep(2)
    res = ScanResult()
    for uname, disp, vuln in SAMPLE:
        if vuln:
            res.findings.append(Finding(
                uname, disp, "vulnerable", "AS-REP Roasting", "critical",
                ("Учётная запись не требует Kerberos pre-authentication. "
                 "Возможен offline-брутфорс через hashcat -m 18200."),
                "Снять флаг DONT_REQ_PREAUTH в ADUC.",
            ))
            res.vulnerable += 1
        else:
            res.findings.append(Finding(
                uname, disp, "safe", None, "none",
                "Pre-authentication требуется. AS-REP Roasting невозможен.",
            ))
            res.safe += 1
    res.total = len(res.findings)
    return res
EOF
ok "scanner_mock.py"

# ---------- main.py ----------
cat > main.py <<'EOF'
import asyncio
import logging
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from scanner import ScanResult

log = logging.getLogger("app")

# --- выбор сканера: реальный или мок (по env) ---
import os
if os.getenv("USE_MOCK") == "1":
    from scanner_mock import run_scanner
    log.info("Используется МОК-сканер (USE_MOCK=1)")
else:
    from scanner import run_scanner


class ScanState:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.scan_id: str | None = None
        self.status: str = "idle"
        self.started_at: str | None = None
        self.finished_at: str | None = None
        self.result: ScanResult | None = None
        self.error: str | None = None
        self.progress: str = ""


STATE = ScanState()


async def _run_scan_job(scan_id: str):
    async with STATE.lock:
        if STATE.scan_id != scan_id:
            return
        STATE.status = "running"
        STATE.progress = "Подключение к LDAP..."
        STATE.started_at = datetime.now(timezone.utc).isoformat()

    loop = asyncio.get_running_loop()
    try:
        result = await loop.run_in_executor(None, run_scanner)
    except Exception as e:
        log.exception("Unhandled scanner error")
        async with STATE.lock:
            if STATE.scan_id == scan_id:
                STATE.status = "error"
                STATE.error = str(e)
        return

    async with STATE.lock:
        if STATE.scan_id != scan_id:
            return
        STATE.result = result
        STATE.status = "error" if result.status == "error" else "done"
        STATE.error = result.error
        STATE.finished_at = datetime.now(timezone.utc).isoformat()
        STATE.progress = ""


class ScanStartResponse(BaseModel):
    scan_id: str
    status: str


class StatusResponse(BaseModel):
    scan_id: str | None
    status: str
    progress: str
    started_at: str | None
    finished_at: str | None
    error: str | None


logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")

app = FastAPI(title="AD Attack Path Scanner", version="1.0.0")


@app.post("/api/scan", response_model=ScanStartResponse)
async def start_scan(background: BackgroundTasks):
    async with STATE.lock:
        if STATE.status == "running":
            raise HTTPException(409, "Сканирование уже выполняется")
        scan_id = uuid.uuid4().hex
        STATE.scan_id = scan_id
        STATE.status = "running"
        STATE.result = None
        STATE.error = None
    background.add_task(_run_scan_job, scan_id)
    return ScanStartResponse(scan_id=scan_id, status="running")


@app.get("/api/status", response_model=StatusResponse)
async def get_status():
    return StatusResponse(
        scan_id=STATE.scan_id, status=STATE.status, progress=STATE.progress,
        started_at=STATE.started_at, finished_at=STATE.finished_at, error=STATE.error,
    )


@app.get("/api/results")
async def get_results():
    if STATE.result is None:
        return {"status": STATE.status, "findings": [], "total": 0,
                "vulnerable": 0, "safe": 0, "error": STATE.error}
    return STATE.result.as_dict()


@app.get("/health")
async def health():
    return {"ok": True}


app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/")
async def index():
    return FileResponse("static/index.html")
EOF
ok "main.py"

# ---------- static/index.html ----------
cat > static/index.html <<'HTML'
<!doctype html>
<html lang="ru" class="h-full bg-slate-100">
<head>
  <meta charset="utf-8" />
  <title>AD Attack Path Scanner</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="h-full text-slate-800">
<div class="max-w-6xl mx-auto p-6">
  <header class="flex items-center justify-between mb-6">
    <div>
      <h1 class="text-2xl font-bold">Active Directory Attack Path Scanner</h1>
      <p class="text-sm text-slate-500">Автоматизированное выявление путей атак (AS-REP Roasting и др.)</p>
    </div>
    <button id="scanBtn"
      class="bg-indigo-600 hover:bg-indigo-700 disabled:bg-slate-400 text-white font-semibold
             px-5 py-2.5 rounded-lg shadow transition flex items-center gap-2">
      <span id="btnSpinner" class="hidden animate-spin h-4 w-4 border-2 border-white border-t-transparent rounded-full"></span>
      <span id="btnText">Запустить сканирование</span>
    </button>
  </header>

  <div id="statusBar" class="mb-4 text-sm text-slate-600"></div>

  <section class="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
    <div class="bg-white rounded-xl shadow p-5">
      <div class="text-sm text-slate-500">Проверено аккаунтов</div>
      <div id="statTotal" class="text-3xl font-bold mt-1">—</div>
    </div>
    <div class="bg-white rounded-xl shadow p-5 border-l-4 border-red-500">
      <div class="text-sm text-slate-500">Критических уязвимостей</div>
      <div id="statVuln" class="text-3xl font-bold mt-1 text-red-600">—</div>
    </div>
    <div class="bg-white rounded-xl shadow p-5 border-l-4 border-emerald-500">
      <div class="text-sm text-slate-500">Безопасно</div>
      <div id="statSafe" class="text-3xl font-bold mt-1 text-emerald-600">—</div>
    </div>
  </section>

  <section class="bg-white rounded-xl shadow overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-100 text-slate-600">
        <tr>
          <th class="text-left px-4 py-3">Пользователь</th>
          <th class="text-left px-4 py-3">Статус</th>
          <th class="text-left px-4 py-3">Тип уязвимости</th>
          <th class="text-left px-4 py-3">Описание риска</th>
        </tr>
      </thead>
      <tbody id="resultsBody">
        <tr><td colspan="4" class="text-center py-8 text-slate-400">Нет данных. Запустите сканирование.</td></tr>
      </tbody>
    </table>
  </section>
</div>

<script>
const API = {
  scan:    () => fetch('/api/scan',   { method: 'POST' }),
  status:  () => fetch('/api/status').then(r => r.json()),
  results: () => fetch('/api/results').then(r => r.json()),
};
const $ = id => document.getElementById(id);
let pollTimer = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c =>
    ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function setLoading(on) {
  $('scanBtn').disabled = on;
  $('btnSpinner').classList.toggle('hidden', !on);
  $('btnText').textContent = on ? 'Сканирование...' : 'Запустить сканирование';
}
function renderStats(d) {
  $('statTotal').textContent = d.total ?? '—';
  $('statVuln').textContent  = d.vulnerable ?? '—';
  $('statSafe').textContent  = d.safe ?? '—';
}
function renderTable(findings) {
  const tbody = $('resultsBody');
  if (!findings || findings.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" class="text-center py-8 text-slate-400">Уязвимостей не найдено.</td></tr>`;
    return;
  }
  const sorted = [...findings].sort((a,b) =>
    (a.status==='vulnerable'?-1:1) - (b.status==='vulnerable'?-1:1));
  tbody.innerHTML = sorted.map(f => {
    const isVuln = f.status === 'vulnerable';
    const badge = isVuln
      ? `<span class="inline-block px-2.5 py-1 rounded-full text-xs font-semibold bg-red-100 text-red-700">Уязвимо</span>`
      : `<span class="inline-block px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-100 text-emerald-700">Безопасно</span>`;
    const vuln = f.vulnerability
      ? `<span class="font-mono text-red-700">${esc(f.vulnerability)}</span>`
      : '<span class="text-slate-400">—</span>';
    return `<tr class="border-t hover:bg-slate-50 align-top">
      <td class="px-4 py-3">
        <div class="font-medium">${esc(f.username)}</div>
        <div class="text-xs text-slate-400">${esc(f.display_name)}</div>
      </td>
      <td class="px-4 py-3">${badge}</td>
      <td class="px-4 py-3">${vuln}</td>
      <td class="px-4 py-3 max-w-2xl">
        <div class="text-slate-700">${esc(f.description)}</div>
        ${f.remediation ? `<div class="mt-1 text-xs text-slate-500"><b>Рекомендация:</b> ${esc(f.remediation)}</div>` : ''}
      </td>
    </tr>`;
  }).join('');
}
async function loadResults() {
  const d = await API.results();
  renderStats(d); renderTable(d.findings);
}
async function startScan() {
  setLoading(true);
  $('statusBar').textContent = 'Сканирование запущено...';
  $('resultsBody').innerHTML = `<tr><td colspan="4" class="text-center py-8 text-slate-400">Идёт сканирование...</td></tr>`;
  try {
    const r = await API.scan();
    if (!r.ok) throw new Error(`HTTP ${r.status}: ${await r.text()}`);
    pollTimer = setInterval(pollStatus, 1200);
  } catch (e) {
    setLoading(false);
    $('statusBar').textContent = 'Ошибка запуска: ' + e.message;
  }
}
async function pollStatus() {
  try {
    const s = await API.status();
    $('statusBar').textContent = `Статус: ${s.status}` + (s.error ? ` | ${s.error}` : '');
    if (['done','error','idle'].includes(s.status)) {
      clearInterval(pollTimer); pollTimer = null;
      setLoading(false);
      if (s.status === 'done') {
        await loadResults();
        $('statusBar').textContent = `Сканирование завершено (${s.finished_at ?? ''})`;
      } else if (s.status === 'error') {
        $('statusBar').textContent = 'Ошибка сканирования: ' + (s.error || 'unknown');
      }
    }
  } catch (e) {
    clearInterval(pollTimer); pollTimer = null;
    setLoading(false);
    $('statusBar').textContent = 'Ошибка опроса статуса: ' + e.message;
  }
}
$('scanBtn').addEventListener('click', startScan);
loadResults().catch(() => {});
</script>
</body>
</html>
HTML
ok "static/index.html"

# ---------- README.md ----------
cat > README.md <<'EOF'
# AD Attack Path Scanner

Автоматизированная система выявления путей атак в Active Directory.
Дипломный проект. Стек: FastAPI + ldap3 + Vanilla JS + Tailwind (CDN).

## Запуск

    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    uvicorn main:app --host 0.0.0.0 --port 8000

Открыть: http://localhost:8000  (Swagger: /docs)

## Режим без домена (мок)

    USE_MOCK=1 uvicorn main:app --reload

## Конфигурация
Все параметры подключения — в `.env`. Пароль сервисной учётки
не храните в git; для продакшена используйте секрет-менеджер.

## Эндпоинты
- `POST /api/scan`    — запустить сканирование (async)
- `GET  /api/status`  — статус текущего скана
- `GET  /api/results` — результаты последнего скана
- `GET  /health`      — healthcheck
- `GET  /docs`        — Swagger UI
EOF
ok "README.md"

# ---------- venv + зависимости ----------
log "Создаю виртуальное окружение..."
"$PYTHON_BIN" -m venv venv
# shellcheck disable=SC1091
source venv/bin/activate
log "Устанавливаю зависимости (это может занять минуту)..."
pip install --upgrade pip >/dev/null
pip install -q -r requirements.txt
ok "Зависимости установлены"

# ---------- Smoke-тест импорта ----------
log "Проверяю импорт приложения..."
python - <<'PY'
import main  # noqa
print("[+] main.py успешно импортирован")
PY
ok "Импорт OK"

# ---------- Запуск ----------
if [[ "$RUN_SERVER" -eq 0 ]]; then
  ok "Готово. Запуск сервера пропущен (--no-run)."
  echo "    cd $PROJECT_DIR && source venv/bin/activate && uvicorn main:app --reload"
  exit 0
fi

if [[ "$USE_MOCK" -eq 1 ]]; then
  export USE_MOCK=1
  warn "Запуск в МОК-режиме (без реального DC)"
fi

PORT="${PORT:-8000}"
log "Запускаю сервер на http://0.0.0.0:$PORT ..."
echo "    UI:      http://localhost:$PORT"
echo "    Swagger: http://localhost:$PORT/docs"
echo "    Ctrl+C — остановить"
echo

# Небольшая проверка доступности после старта (best-effort)
( sleep 3
  if command -v curl >/dev/null; then
    curl -fs "http://127.0.0.1:$PORT/health" >/dev/null \
      && echo -e "\033[1;32m[+]\033[0m /health отвечает — сервер поднят" \
      || echo -e "\033[1;33m[!]\033[0m /health пока не отвечает — проверьте логи"
  fi
) &

exec uvicorn main:app --host 0.0.0.0 --port "$PORT"
