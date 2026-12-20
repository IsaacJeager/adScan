"""Модуль работы с локальной базой данных SQLite для сохранения истории сканирований."""
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

DB_PATH = Path(__file__).parent / "scans.db"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Инициализация и миграция схемы базы данных."""
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                started_at TEXT,
                finished_at TEXT,
                status TEXT NOT NULL,
                target_dc TEXT DEFAULT '',
                target_domain TEXT DEFAULT '',
                target_scope TEXT DEFAULT '',
                scan_mode TEXT DEFAULT 'authenticated',
                discovered_hosts TEXT DEFAULT '[]',
                total INTEGER DEFAULT 0,
                vulnerable INTEGER DEFAULT 0,
                safe INTEGER DEFAULT 0,
                critical_count INTEGER DEFAULT 0,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                error TEXT
            )
        """)

        # Миграция колонок таблицы scans
        existing_cols = [r[1] for r in conn.execute("PRAGMA table_info(scans)").fetchall()]
        if "target_dc" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN target_dc TEXT DEFAULT ''")
        if "target_domain" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN target_domain TEXT DEFAULT ''")
        if "target_scope" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN target_scope TEXT DEFAULT ''")
        if "scan_mode" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN scan_mode TEXT DEFAULT 'authenticated'")
        if "discovered_hosts" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN discovered_hosts TEXT DEFAULT '[]'")
        if "medium_count" not in existing_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN medium_count INTEGER DEFAULT 0")

        conn.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                category TEXT DEFAULT 'account',
                username TEXT NOT NULL,
                display_name TEXT,
                status TEXT NOT NULL,
                vulnerability TEXT,
                severity TEXT NOT NULL,
                description TEXT,
                remediation TEXT,
                FOREIGN KEY(scan_id) REFERENCES scans(id) ON DELETE CASCADE
            )
        """)

        # Миграция колонок таблицы findings
        findings_cols = [r[1] for r in conn.execute("PRAGMA table_info(findings)").fetchall()]
        if "category" not in findings_cols:
            conn.execute("ALTER TABLE findings ADD COLUMN category TEXT DEFAULT 'account'")

        conn.commit()


def save_scan(scan_id: str, started_at: str, finished_at: str, scan_result) -> None:
    """Сохранение результатов сканирования в SQLite."""
    init_db()
    with get_connection() as conn:
        discovered_hosts_json = json.dumps(getattr(scan_result, "discovered_hosts", []))
        conn.execute("""
            INSERT OR REPLACE INTO scans (
                id, started_at, finished_at, status, target_dc, target_domain,
                target_scope, scan_mode, discovered_hosts,
                total, vulnerable, safe, critical_count, high_count, medium_count, error
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            started_at,
            finished_at,
            scan_result.status,
            getattr(scan_result, "target_dc", ""),
            getattr(scan_result, "target_domain", ""),
            getattr(scan_result, "target_scope", ""),
            getattr(scan_result, "scan_mode", "authenticated"),
            discovered_hosts_json,
            scan_result.total,
            scan_result.vulnerable,
            scan_result.safe,
            getattr(scan_result, "critical_count", 0),
            getattr(scan_result, "high_count", 0),
            getattr(scan_result, "medium_count", 0),
            scan_result.error,
        ))

        # Удаляем старые находки для этого scan_id, если были
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))

        findings_data = [
            (
                scan_id,
                getattr(f, "category", "account") or "account",
                f.username,
                f.display_name,
                f.status,
                f.vulnerability,
                f.severity,
                f.description,
                f.remediation,
            )
            for f in scan_result.findings
        ]

        if findings_data:
            conn.executemany("""
                INSERT INTO findings (
                    scan_id, category, username, display_name, status,
                    vulnerability, severity, description, remediation
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, findings_data)

        conn.commit()


def get_latest_scan() -> Optional[Dict[str, Any]]:
    """Получение результатов последнего успешного сканирования."""
    init_db()
    with get_connection() as conn:
        scan_row = conn.execute("""
            SELECT * FROM scans ORDER BY datetime(started_at) DESC LIMIT 1
        """).fetchone()

        if not scan_row:
            return None

        scan_dict = dict(scan_row)
        try:
            scan_dict["discovered_hosts"] = json.loads(scan_dict.get("discovered_hosts") or "[]")
        except Exception:
            scan_dict["discovered_hosts"] = []

        findings_rows = conn.execute("""
            SELECT category, username, display_name, status, vulnerability, severity, description, remediation
            FROM findings WHERE scan_id = ?
        """, (scan_dict["id"],)).fetchall()

        scan_dict["findings"] = [dict(r) for r in findings_rows]
        return scan_dict


def get_scan_history(limit: int = 10) -> List[Dict[str, Any]]:
    """Получение списка последних сканирований без подробностей находок."""
    init_db()
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT id, started_at, finished_at, status, target_dc, target_domain,
                   target_scope, scan_mode,
                   total, vulnerable, safe, critical_count, high_count, medium_count, error
            FROM scans ORDER BY datetime(started_at) DESC LIMIT ?
        """, (limit,)).fetchall()
        return [dict(r) for r in rows]
