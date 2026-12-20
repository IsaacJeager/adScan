# Active Directory Attack Path Scanner 2.0 (Web Edition)

Автоматизированная система выявления и оценки векторов атак в инфраструктуре Active Directory.  
Разработано в рамках дипломной работы по направлению «Информационная безопасность».

---

## 🏗 Архитектура системы

- **Backend:** Python 3.10+ / FastAPI (асинхронный REST API, фоновые задачи `BackgroundTasks`).
- **Модуль Auto-Discovery (`/api/discover`):** 
  - Автоматическое обнаружение контроллеров домена по DNS SRV (`_ldap._tcp.dc._msdcs.<domain>`) с помощью `dnspython`.
  - Сканирование подсетей (CIDR / диапазоны IP) с поиском открытых служб AD (порты 389, 88, 445, 636, 53, 3268).
  - Анонимный опрос **RootDSE** (порт 389) для автоматического извлечения Search Base (`defaultNamingContext`), DNS-имени DC и функционального уровня домена.
- **Dynamic LDAP Engine:** 
  - Полностью динамический опрос каталога через `ldap3` без зашитых статических списков пользователей (`paged_search` по `(&(objectCategory=person)(objectClass=user))`).
  - Математическая побитовая проверка флагов `userAccountControl` (UAC) "на лету":
    * `uac & 0x400000` (4194304) — **AS-REP Roasting** (`DONT_REQ_PREAUTH`)
    * `spns and len(spns) > 0` — **Kerberoasting**
    * `uac & 0x80000` (524288) — **Unconstrained Delegation** (`TRUSTED_FOR_DELEGATION`)
    * `uac & 0x1000000` (16777216) — **Constrained Delegation** (`TRUSTED_TO_AUTH_FOR_DELEGATION`)
    * `uac & 0x0020` (32) — **Password Not Required** (`PASSWD_NOTREQD`)
    * `uac & 0x10000` (65536) — **Password Never Expires** (`DONT_EXPIRE_PASSWORD`)
    * `uac & 0x0002` (2) — **Account Disabled**
    * Проверка флага `adminCount=1` (защита AdminSDHolder / привилегированные аккаунты).
- **SMB Audit Engine:** Низкоуровневый анализ SMB2 Negotiate Protocol на порту 445 для выявления уязвимости к атакам NTLM Relay (проверка бита `SMB2_NEGOTIATE_SIGNING_REQUIRED`).
- **Database:** SQLite (`scans.db`) с автомиграцией структуры и сохранением истории аудитов.
- **Frontend:** Single Page Application (HTML5 + Tailwind CSS + Vanilla JS) с интерактивным режимом Auto-Discovery и блокировкой автообнаруженных полей.
- **Экспорт отчётов:** Выгрузка в CSV (`/api/export/csv`) и структурированном JSON (`/api/export/json`).

---

## 🚀 Новый Workflow работы со сканером

1. **Фаза Разведки (Auto-Discovery):**
   - Пользователь указывает **ТОЛЬКО** целевую область (`Target Scope`): доменное имя (например, `diplom.local`) или подсеть CIDR (например, `192.168.10.0/24`).
   - Нажимает кнопку **«Выполнить разведку»**.
   - Бэкенд через `/api/discover` находит контроллер домена, запрашивает RootDSE и автоматически заполняет поля **DC IP**, **Domain FQDN** и **Search Base**, блокируя их в режим `Read-Only`.
2. **Фаза Аудита (Dynamic Scan):**
   - Пользователь выбирает режим (Аутентифицированный или Blackbox).
   - Вводит учетные данные (при необходимости) и нажимает **«Запустить аудит»**.
   - Сканер производит динамическую оценку объектов домена и формирует структурированный отчёт с MITRE ATT&CK классификацией.

---

## ⚡ Быстрый старт (Kali Linux / Ubuntu)

### 1. Подготовка окружения
```bash
cd ~/diplom/web/ad-scanner
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Запуск веб-приложения

#### Демонстрационный режим (для защиты диплома без внешнего стенда):
```bash
USE_MOCK=1 uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```
или скриптом:
```bash
./run.sh
```

#### Боевой режим (опрос реального домена Active Directory):
```bash
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

- **Веб-интерфейс:** [http://localhost:8000](http://localhost:8000)
- **Интерактивная документация Swagger UI:** [http://localhost:8000/docs](http://localhost:8000/docs)
