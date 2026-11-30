#!/bin/bash
# Скрипт запуска IP Scanner на Astra Linux
# Автоматически открывает страницу в браузере после старта сервера

cd "$(dirname "$0")"

# Активируем виртуальное окружение
source venv/bin/activate

# Запускаем FastAPI через uvicorn в фоне
python app/main.py &
SERVER_PID=$!

# Ждём, пока сервер станет доступен (максимум 30 секунд)
echo "Ожидание запуска сервера..."
for i in $(seq 1 30); do
    if curl -s http://localhost:8000/ > /dev/null 2>&1; then
        echo "Сервер запущен на http://localhost:8000/"
        break
    fi
    sleep 1
done

# Открываем страницу в браузере по умолчанию
xdg-open http://localhost:8000/ 2>/dev/null || \
    firefox http://localhost:8000/ 2>/dev/null || \
    chromium http://localhost:8000/ 2>/dev/null || \
    echo "Не удалось 자동но открыть браузер. Откройте http://localhost:8000/ вручную."

# Ждём завершения сервера
wait $SERVER_PID