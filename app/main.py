"""Главный модуль FastAPI приложения — IP Scanner."""

import os
import sys

# Добавляем корень проекта в sys.path для корректных импортов
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.scanner import scanner

# Пути к статике и шаблонам
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(BASE_DIR, "static")
TEMPLATES_DIR = os.path.join(BASE_DIR, "app", "templates")

app = FastAPI(title="IP Scanner", version="1.0.0")

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=TEMPLATES_DIR)


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    """Главная страница с веб-интерфейсом сканера."""
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/api/scan")
async def api_scan(network: str):
    """Запуск сканирования сети.

    Query parameter:
        network: Сеть в формате CIDR (например, 192.168.1.0/24)
                 или диапазон (например, 192.168.1.1-192.168.1.50)
    """
    result = scanner.start_scan(network)
    return JSONResponse(content=result)


@app.get("/api/results")
async def api_results(since: int = 0):
    """Получение результатов сканирования.

    Query parameter:
        since: Вернуть только результаты, добавленные после этого количества
               (для инкрементальных обновлений в браузере)
    """
    if since > 0:
        results = scanner.get_results_since(since)
    else:
        results = scanner.get_results()
    return JSONResponse(content={
        "devices": results,
        "count": scanner.get_results_count(),
        "scanning": scanner.is_scanning(),
    })


@app.get("/api/status")
async def api_status():
    """Статус сканирования."""
    return JSONResponse(content={
        "scanning": scanner.is_scanning(),
        "count": len(scanner.get_results()),
    })


@app.post("/api/stop")
async def api_stop():
    """Остановка сканирования."""
    result = scanner.stop_scan()
    return JSONResponse(content=result)


if __name__ == "__main__":
    import uvicorn
    import threading
    import time
    import webbrowser
    import urllib.request
    import sys

    def wait_for_server(host: str, port: int, timeout: float = 30.0) -> bool:
        """Ждёт, пока сервер станет доступен по HTTP."""
        url = f"http://{host}:{port}/"
        start = time.time()
        while time.time() - start < timeout:
            try:
                urllib.request.urlopen(url, timeout=1)
                return True
            except Exception:
                time.sleep(0.5)
        return False

    def open_browser(url: str) -> None:
        """Открывает URL в браузере по умолчанию (кросс-платформенно)."""
        try:
            webbrowser.open(url)
        except Exception:
            pass

    def run_server() -> None:
        """Запускает uvicorn в отдельном потоке."""
        uvicorn.run(app, host="0.0.0.0", port=8000)

    # Запускаем uvicorn в фоновом потоке
    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()

    # Ждём готовности сервера
    if wait_for_server("127.0.0.1", 8000):
        print("\n" + "=" * 50)
        print(" IP Scanner запущен!")
        print(" Откройте в браузере: http://localhost:8000/")
        print("=" * 50 + "\n")
        open_browser("http://localhost:8000/")
    else:
        print("\nНе удалось запустить сервер. Проверьте порт 8000.\n")

    # Держим основной поток vivos, пока работает сервер
    try:
        while server_thread.is_alive():
            server_thread.join(timeout=1)
    except KeyboardInterrupt:
        print("\n🛑 Остановка сервера...")
        sys.exit(0)