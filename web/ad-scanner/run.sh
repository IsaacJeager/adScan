#!/usr/bin/env bash
# Скрипт быстрого запуска веб-сканера Active Directory
cd "$(dirname "$0")"
source venv/bin/activate
echo "Запуск AD Attack Path Scanner..."
echo "Интерфейс доступен по адресу: http://localhost:8000"
echo "Документация Swagger: http://localhost:8000/docs"
exec python3 -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload
