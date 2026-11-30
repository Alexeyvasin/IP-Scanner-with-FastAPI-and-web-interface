/**
 * IP Scanner — фронтенд на JavaScript
 * Взаимодействует с FastAPI бэкендом через REST API
 */

const API_BASE = '/api';

const elements = {
    networkInput: document.getElementById('network'),
    btnScan: document.getElementById('btnScan'),
    btnStop: document.getElementById('btnStop'),
    btnClear: document.getElementById('btnClear'),
    status: document.getElementById('status'),
    count: document.getElementById('count'),
    tableBody: document.getElementById('tableBody'),
};

let scanInterval = null;
let lastCount = 0; // Сколько устройств уже отображено в таблице

/**
 * Обновляет статус в интерфейсе
 */
function updateStatus(text, type = 'ready') {
    elements.status.textContent = text;
    elements.status.className = 'status ' + type;
}

/**
 * Запуск сканирования
 */
async function startScan() {
    const network = elements.networkInput.value.trim();
    if (!network) {
        alert('Введите сеть или диапазон IP-адресов');
        return;
    }

    // Сбрасываем счётчик отображенных устройств
    lastCount = 0;

    try {
        const response = await fetch(`${API_BASE}/scan?network=${encodeURIComponent(network)}`);
        const data = await response.json();

        if (data.status === 'started') {
            setScanUI(true);
            updateStatus(`Сканирование запущено: ${data.message}`, 'scanning');
            startPolling();
        } else if (data.status === 'already_running') {
            updateStatus(data.message, 'scanning');
            setScanUI(true);
            startPolling();
        } else {
            updateStatus(`Ошибка: ${data.message}`, 'error');
        }
    } catch (err) {
        updateStatus(`Ошибка сети: ${err.message}`, 'error');
        console.error(err);
    }
}

/**
 * Остановка сканирования
 */
async function stopScan() {
    try {
        const response = await fetch(`${API_BASE}/stop`, { method: 'POST' });
        const data = await response.json();
        updateStatus(data.message, 'ready');
        setScanUI(false);
        stopPolling();
    } catch (err) {
        console.error(err);
    }
}

/**
 * Очистка результатов
 */
function clearResults() {
    elements.tableBody.innerHTML = '';
    elements.count.textContent = '0';
    lastCount = 0;
    updateStatus('Результаты очищены', 'ready');
}

/**
 * Настройка UI во время сканирования
 */
function setScanUI(scanning) {
    elements.btnScan.disabled = scanning;
    elements.btnStop.disabled = !scanning;
    elements.networkInput.disabled = scanning;
}

/**
 * Опрашивает сервер за новыми результатами (инкрементально)
 */
async function fetchResults() {
    try {
        const response = await fetch(`${API_BASE}/results?since=${lastCount}`);
        const data = await response.json();

        const newDevices = data.devices || [];
        const totalCount = data.count || 0;

        elements.count.textContent = totalCount;

        // Добавляем только новые устройства в таблицу
        if (newDevices.length > 0) {
            appendDevices(newDevices);
            lastCount = totalCount;
        }

        // Если сканирование завершено и мы всё получили
        if (!data.scanning && scanInterval) {
            if (lastCount >= totalCount) {
                stopPolling();
                updateStatus(
                    `Сканирование завершено. Найдено устройств: ${totalCount}`,
                    'ready'
                );
                setScanUI(false);
            }
        }
    } catch (err) {
        console.error('Ошибка получения результатов:', err);
    }
}

/**
 * Добавляет новые устройства в таблицу (без перерисовки существующих)
 */
function appendDevices(devices) {
    const tbody = elements.tableBody;

    // Убираем строку "пусто" если она есть
    const emptyRow = tbody.querySelector('.empty-state');
    if (emptyRow) {
        emptyRow.remove();
    }

    devices.forEach(device => {
        const tr = document.createElement('tr');
        tr.dataset.ip = device.ip;

        const responseTime = device.response_time_ms
            ? `${device.response_time_ms} мс`
            : '—';
        const openPorts = device.open_ports && device.open_ports.length
            ? device.open_ports.join(', ')
            : '—';
        const ip = escapeHtml(device.ip);

        // IP как кликабельные ссылки http/https (открываются в новой вкладке)
        const ipCell = `
            <a href="http://${device.ip}" target="_blank" rel="noopener noreferrer" class="ip-link">
                http://${ip}
            </a>
            <br>
            <a href="https://${device.ip}" target="_blank" rel="noopener noreferrer" class="ip-link ip-link-secure">
                https://${ip}
            </a>
        `;

        tr.innerHTML = `
            <td>${ipCell}</td>
            <td><code>${escapeHtml(device.hostname)}</code></td>
            <td><span class="vendor">${escapeHtml(device.vendor)}</span></td>
            <td><span class="model">${escapeHtml(device.model)}</span></td>
            <td><code>${escapeHtml(device.mac_address)}</code></td>
            <td><span class="device-type">${escapeHtml(device.device_type)}</span></td>
            <td><span class="open-ports">${escapeHtml(openPorts)}</span></td>
            <td><span class="http-title">${escapeHtml(device.http_title)}</span></td>
            <td><span class="http-server">${escapeHtml(device.http_server)}</span></td>
            <td><span class="banner">${escapeHtml(device.banner)}</span></td>
            <td><span class="status-online">● Online</span></td>
            <td><span class="response-time">${responseTime}</span></td>
            <td>${escapeHtml(device.scanned_at)}</td>
        `;
        tbody.appendChild(tr);
    });
}

/**
 * Экранирует HTML для предотвращения XSS
 */
function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

/**
 * Периодический опрос сервера
 */
function startPolling() {
    stopPolling();
    scanInterval = setInterval(fetchResults, 1000);
    fetchResults(); // сразу первый запрос
}

function stopPolling() {
    if (scanInterval) {
        clearInterval(scanInterval);
        scanInterval = null;
    }
}

/**
 * Инициализация обработчиков событий
 */
function init() {
    elements.btnScan.addEventListener('click', startScan);
    elements.btnStop.addEventListener('click', stopScan);
    elements.btnClear.addEventListener('click', clearResults);

    // Enter в поле ввода запускает сканирование
    elements.networkInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') {
            startScan();
        }
    });

    // Начальный статус
    updateStatus('Готов к сканированию', 'ready');
}

document.addEventListener('DOMContentLoaded', init);