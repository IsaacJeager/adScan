"""Конфигурация приложения и динамические настройки целевого контроллера Active Directory."""
import os
from dataclasses import dataclass
from typing import Optional
from dotenv import load_dotenv

load_dotenv()

# --- Параметры из .env (без жестко зашитых учетных данных) ---
DC_IP         = os.getenv("DC_IP", "")
TARGET_SCOPE  = os.getenv("TARGET_SCOPE", DC_IP)
DOMAIN        = os.getenv("DOMAIN", "")
SEARCH_BASE   = os.getenv("SEARCH_BASE", "")
USERNAME      = os.getenv("LDAP_USER", "")
PASSWORD      = os.getenv("LDAP_PASSWORD", "")
USE_MOCK      = os.getenv("USE_MOCK", "0") == "1"
SCAN_MODE     = os.getenv("SCAN_MODE", "authenticated")  # "authenticated" | "unauthenticated"

LDAP_PORT     = int(os.getenv("LDAP_PORT", "389"))
USE_SSL       = os.getenv("USE_SSL", "0") == "1"

# --- Битовые флаги атрибута userAccountControl (UAC) в Active Directory ---
FLAG_ACCOUNT_DISABLED               = 0x0002     # Учётная запись отключена
FLAG_PWD_NOT_REQD                   = 0x0020     # Пароль не требуется
FLAG_DONT_EXPIRE_PASSWORD           = 0x10000    # Бессрочный пароль
FLAG_DONT_REQ_PREAUTH               = 0x400000   # AS-REP Roasting (нет Kerberos Pre-Auth)
FLAG_TRUSTED_FOR_DELEGATION         = 0x80000    # Unconstrained Delegation
FLAG_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x1000000  # Constrained Delegation / Protocol Transition


@dataclass
class TargetConfig:
    dc_ip: str = DC_IP
    target_scope: str = TARGET_SCOPE
    domain: str = DOMAIN
    search_base: str = SEARCH_BASE
    username: str = USERNAME
    password: str = PASSWORD
    ldap_port: int = LDAP_PORT
    use_ssl: bool = USE_SSL
    use_mock: bool = USE_MOCK
    scan_mode: str = SCAN_MODE                    # "authenticated" | "unauthenticated"
    audit_accounts: bool = True
    audit_delegation: bool = True
    audit_passwords: bool = True
    audit_smb: bool = True

    def get_formatted_ntlm_user(self) -> str:
        """
        Приводит имя пользователя к обязательному для NTLM в ldap3 формату DOMAIN\\username.
        ldap3 требует ровно один символ '\\' в имени пользователя при NTLM-аутентификации.
        Поддерживает:
        - user@domain.local (UPN) -> domain.local\\user
        - DOMAIN\\user -> DOMAIN\\user
        - user -> domain.local\\user
        """
        if not self.username:
            return ""
        user = self.username.strip()
        if "\\" in user:
            parts = user.split("\\")
            if len(parts) == 2 and parts[0] and parts[1]:
                return user
            elif len(parts) == 2 and not parts[0]:
                dom = self.domain or self._guess_domain()
                return f"{dom}\\{parts[1]}" if dom else parts[1]
        if "@" in user:
            parts = user.split("@")
            if len(parts) == 2 and parts[0] and parts[1]:
                return f"{parts[1]}\\{parts[0]}"
        dom = self.domain or self._guess_domain()
        if dom:
            return f"{dom}\\{user}"
        return user

    def _guess_domain(self) -> str:
        """Извлекает имя домена из search_base если domain не задан."""
        if not self.search_base:
            return ""
        parts = []
        for piece in self.search_base.split(","):
            piece = piece.strip()
            if piece.lower().startswith("dc="):
                parts.append(piece[3:])
        return ".".join(parts).lower()


# Текущая активная конфигурация цели в рантайме
CURRENT_TARGET = TargetConfig()


def update_target_config(
    dc_ip: Optional[str] = None,
    target_scope: Optional[str] = None,
    domain: Optional[str] = None,
    search_base: Optional[str] = None,
    username: Optional[str] = None,
    password: Optional[str] = None,
    ldap_port: Optional[int] = None,
    use_ssl: Optional[bool] = None,
    use_mock: Optional[bool] = None,
    scan_mode: Optional[str] = None,
    audit_accounts: Optional[bool] = None,
    audit_delegation: Optional[bool] = None,
    audit_passwords: Optional[bool] = None,
    audit_smb: Optional[bool] = None,
) -> TargetConfig:
    """Обновляет активную конфигурацию сканирования."""
    global CURRENT_TARGET
    if dc_ip is not None:
        CURRENT_TARGET.dc_ip = dc_ip.strip()
    if target_scope is not None:
        CURRENT_TARGET.target_scope = target_scope.strip()
    elif dc_ip is not None and not CURRENT_TARGET.target_scope:
        CURRENT_TARGET.target_scope = dc_ip.strip()

    if domain is not None:
        CURRENT_TARGET.domain = domain.strip()
    if search_base is not None:
        CURRENT_TARGET.search_base = search_base.strip()
    if username is not None:
        CURRENT_TARGET.username = username.strip()
    if password is not None:
        CURRENT_TARGET.password = password
    if ldap_port is not None:
        CURRENT_TARGET.ldap_port = ldap_port
    if use_ssl is not None:
        CURRENT_TARGET.use_ssl = use_ssl
    if use_mock is not None:
        CURRENT_TARGET.use_mock = use_mock
    if scan_mode is not None:
        CURRENT_TARGET.scan_mode = scan_mode.strip().lower()
    if audit_accounts is not None:
        CURRENT_TARGET.audit_accounts = audit_accounts
    if audit_delegation is not None:
        CURRENT_TARGET.audit_delegation = audit_delegation
    if audit_passwords is not None:
        CURRENT_TARGET.audit_passwords = audit_passwords
    if audit_smb is not None:
        CURRENT_TARGET.audit_smb = audit_smb

    return CURRENT_TARGET


def auto_search_base(domain_name: str) -> str:
    """Генерирует базовый DN из доменного имени (например diplom.local -> dc=diplom,dc=local)."""
    parts = [p.strip() for p in domain_name.split(".") if p.strip()]
    return ",".join(f"dc={p}" for p in parts)
