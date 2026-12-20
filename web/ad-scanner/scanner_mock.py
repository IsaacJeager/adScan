"""
Модуль-заглушка для оффлайн-режима.
Не содержит хардкодных учетных записей.
"""
import time
from typing import Optional
from config import TargetConfig, CURRENT_TARGET
from scanner import ScanResult


def run_scanner(target: Optional[TargetConfig] = None) -> ScanResult:
    """Возвращает пустой результат без фиктивных пользователей."""
    time.sleep(0.5)
    cfg = target or CURRENT_TARGET
    scope = cfg.target_scope or cfg.dc_ip or ""
    mode = cfg.scan_mode or "authenticated"

    res = ScanResult(
        target_dc=cfg.dc_ip or "",
        target_domain=cfg.domain or "",
        target_scope=scope,
        scan_mode=mode,
    )
    return res
