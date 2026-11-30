"""Модуль сканирования сети по IP-адресам.

Использует системную команду ping для проверки доступности устройств.
Работает в многопоточном режиме для ускорения сканирования.
"""

import ipaddress
import platform
import re
import socket
import subprocess
import threading
import urllib.request
import urllib.error
from typing import List, Dict, Optional, Set, Tuple
from datetime import datetime


# OUI (первые 3 октета MAC) -> вендор для известных производителей
MAC_VENDORS: Dict[str, str] = {
    "D4:01:C3": "MikroTik",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Espressif",
    "9C:9D:0E": "Espressif",
    "00:14:22": "Ubiquiti",
    "24:EC:99": "Ubiquiti",
    "F8:1A:B2": "Ubiquiti",
    "00:0C:42": "Cisco",
    "00:1B:21": "Cisco",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
}


class NetworkScanner:
    """Класс для сканирования сетевых устройств по IP."""

    # Порты, которые проверяем на открытость (часто используемые сервисы)
    COMMON_PORTS: Set[int] = {21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3389}

    def __init__(self, max_workers: int = 50, timeout: float = 1.0):
        self.max_workers = max_workers
        self.timeout = timeout
        self._results: List[Dict] = []
        self._lock = threading.Lock()
        self._scanning = False
        self._thread: Optional[threading.Thread] = None

    @staticmethod
    def _get_ping_command() -> List[str]:
        """Возвращает команду ping в зависимости от ОС."""
        system = platform.system().lower()
        if system == "windows":
            return ["ping", "-n", "1", "-w", "1000"]
        else:
            # Linux / Astra Linux
            return ["ping", "-c", "1", "-W", "1"]

    @staticmethod
    def _parse_ping_time(output: str) -> Optional[float]:
        """Извлекает время отклика (мс) из вывода ping."""
        import re
        # Ищем patterns типа: time=1.23 ms или time=1234 ms
        match = re.search(r"time[=<]\s*([\d.]+)\s*ms", output, re.IGNORECASE)
        if match:
            try:
                return float(match.group(1))
            except ValueError:
                pass
        return None

    def _get_hostname(self, ip: str) -> Optional[str]:
        """Пытается получить имя хоста несколькими способами."""
        # Способ 1: reverse DNS
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            if hostname and hostname != ip:
                return hostname
        except (socket.herror, socket.gaierror, OSError, Exception):
            pass

        # Способ 2: через /etc/hosts
        try:
            with open("/etc/hosts", "r") as f:
                for line in f:
                    if ip in line and not line.startswith("#"):
                        parts = line.split()
                        for part in parts:
                            if part != ip and "." in part:
                                return part
        except Exception:
            pass

        return None

    def _check_port(self, ip: str, port: int, timeout: float = 0.5) -> bool:
        """Проверяет, открыт ли TCP-порт на хосте."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((ip, port))
                return result == 0
        except (OSError, Exception):
            return False

    def _get_open_ports(self, ip: str) -> List[int]:
        """Возвращает список открытых портов из COMMON_PORTS."""
        open_ports: List[int] = []
        for port in sorted(self.COMMON_PORTS):
            if self._check_port(ip, port):
                open_ports.append(port)
        return open_ports

    def _get_mac_address(self, ip: str) -> Optional[str]:
        """Пытается получить MAC-адрес из ARP-таблицы (Linux)."""
        try:
            result = subprocess.run(
                ["ip", "neigh", "show", ip],
                capture_output=True,
                text=True,
                timeout=2,
            )
            output = result.stdout
            match = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", output)
            if match:
                return match.group(1).upper()
        except (subprocess.TimeoutExpired, OSError, Exception):
            pass

        # Fallback: через arp -n
        try:
            result = subprocess.run(
                ["arp", "-n", ip],
                capture_output=True,
                text=True,
                timeout=2,
            )
            output = result.stdout
            match = re.search(r"([0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2})", output)
            if match:
                return match.group(1).upper()
        except (subprocess.TimeoutExpired, OSError, Exception):
            pass

        return None

    def _grab_banner(self, ip: str, port: int, timeout: float = 2.0) -> Optional[str]:
        """Пытается получить баннер сервиса по открытому порту."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((ip, port))
                sock.settimeout(timeout)

                # Отправляем запрос в зависимости от порта
                probe = b""
                if port in (80, 8080, 8008, 8009, 5000, 8000, 8888):
                    probe = b"GET / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\nConnection: close\r\n\r\n"
                elif port in (443, 8443):
                    probe = b"GET / HTTP/1.1\r\nHost: " + ip.encode() + b"\r\nConnection: close\r\n\r\n"
                elif port == 21:
                    probe = b"\r\n"
                elif port == 22:
                    # SSH обычно сам отправляет баннер при подключении
                    pass
                elif port == 23:
                    probe = b"\r\n"
                elif port == 25:
                    probe = b"EHLO scanner\r\n"
                elif port == 110:
                    probe = b"\r\n"
                elif port == 139 or port == 445:
                    probe = b"\r\n"
                elif port == 3389:
                    probe = b"\r\n"

                if probe:
                    sock.sendall(probe)

                data = sock.recv(4096)
                if data:
                    return data.decode("utf-8", errors="ignore").strip()
        except (socket.timeout, OSError, Exception):
            pass
        return None

    def _get_http_info(self, ip: str, port: int) -> Optional[Dict[str, str]]:
        """Получает HTTP заголовки и title страницы для веб-сервера."""
        try:
            url = f"http://{ip}:{port}"
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) IP-Scanner/1.0",
                    "Accept": "*/*",
                    "Connection": "close",
                },
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                server = resp.headers.get("Server", "")
                content = resp.read(4096).decode("utf-8", errors="ignore")
                title = None
                match = re.search(
                    r"<title[^>]*>(.*?)</title>", content, re.IGNORECASE | re.DOTALL
                )
                if match:
                    title = match.group(1).strip()
                return {"title": title or "—", "server": server or "—"}
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, Exception):
            pass
        return None

    def _identify_vendor_model(
        self, banner: Optional[str], http_info: Optional[Dict], mac: Optional[str]
    ) -> Tuple[str, str]:
        """Определяет вендора и модель устройства по баннеру и HTTP инфо."""
        vendor = "—"
        model = "—"

        # Сначала пробуем MAC OUI
        mac_vendor, mac_model = self._get_vendor_from_mac(mac)
        if mac_vendor != "—":
            vendor = mac_vendor
            model = mac_model

        text_parts = []
        if banner:
            text_parts.append(banner)
        if http_info:
            text_parts.append(http_info.get("title", ""))
            text_parts.append(http_info.get("server", ""))

        combined = " ".join(text_parts).lower()

        if "mikrotik" in combined or "routeros" in combined:
            vendor = "MikroTik"
            model = "RouterOS" if "routeros" in combined else "Router"
            return vendor, model

        if "ubiquiti" in combined or "airos" in combined:
            vendor = "Ubiquiti"
            model = "AirOS"
            return vendor, model

        if "cisco" in combined:
            vendor = "Cisco"
            model = "Network Device"
            return vendor, model

        if "hp" in combined or "hewlett" in combined:
            vendor = "HP"
            model = "Network Device"
            return vendor, model

        if "dell" in combined:
            vendor = "Dell"
            model = "Network Device"
            return vendor, model

        if "synology" in combined:
            vendor = "Synology"
            model = "NAS"
            return vendor, model

        if "qnap" in combined:
            vendor = "QNAP"
            model = "NAS"
            return vendor, model

        if "raspberry" in combined or "rpi" in combined:
            vendor = "Raspberry Pi"
            model = "Single Board Computer"
            return vendor, model

        if "esp" in combined or "arduino" in combined:
            vendor = "Espressif/Arduino"
            model = "IoT Device"
            return vendor, model

        if "epson" in combined:
            vendor = "Epson"
            model = "Printer"
            return vendor, model

        if "canon" in combined:
            vendor = "Canon"
            model = "Printer"
            return vendor, model

        if http_info and http_info.get("server") and http_info.get("server") != "—":
            srv = http_info["server"]
            vendor = srv.split("/")[0] if "/" in srv else srv
            model = "Web Server"

        if banner and len(banner) > 0:
            first_line = banner.split("\n")[0][:60]
            vendor = "Unknown"
            model = first_line

        return vendor, model

    def _get_vendor_from_mac(self, mac: Optional[str]) -> Tuple[str, str]:
        """Определяет вендора по MAC-адресу (OUI)."""
        if not mac or mac == "—":
            return "—", "—"

        oui = ":".join(mac.split(":")[:3]).upper()
        vendor = MAC_VENDORS.get(oui, "—")
        if vendor != "—":
            return vendor, "Network Device"
        return "—", "—"

    @staticmethod
    def _infer_device_type(open_ports: List[int]) -> str:
        """Определяет тип устройства по открытым портам."""
        if not open_ports:
            return "Неизвестно"

        types = []
        if 80 in open_ports or 443 in open_ports:
            types.append("Веб-сервер")
        if 22 in open_ports:
            types.append("SSH")
        if 21 in open_ports:
            types.append("FTP")
        if 25 in open_ports:
            types.append("Mail (SMTP)")
        if 53 in open_ports:
            types.append("DNS")
        if 139 in open_ports or 445 in open_ports:
            types.append("SMB/Windows")
        if 3389 in open_ports:
            types.append("RDP")
        if 23 in open_ports:
            types.append("Telnet")

        if types:
            return ", ".join(types)
        return f"Порты: {', '.join(str(p) for p in open_ports)}"

    def _ping_host(self, ip: str) -> Optional[Dict]:
        """Проверяет один хост через ping и собирает доп. информацию."""
        try:
            cmd = self._get_ping_command() + [ip]
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout + 1,
            )
            if result.returncode == 0:
                response_time = self._parse_ping_time(result.stdout)

                # Собираем дополнительную информацию
                hostname = self._get_hostname(ip)
                open_ports = self._get_open_ports(ip)
                mac = self._get_mac_address(ip)

                # Собираем баннеры для открытых портов
                banners: Dict[int, str] = {}
                http_info: Optional[Dict[str, str]] = None

                for port in open_ports:
                    banner = self._grab_banner(ip, port)
                    if banner:
                        banners[port] = banner
                    # HTTP инфо для веб-портов
                    if port in (80, 443, 8080, 8443, 8008, 8009, 5000):
                        info = self._get_http_info(ip, port)
                        if info:
                            http_info = info
                            break  # берём первый успешный HTTP ответ

                # Определяем вендора и модель
                primary_banner = None
                if http_info:
                    primary_banner = http_info.get("title", "") or http_info.get("server", "")
                elif banners:
                    first_port = sorted(banners.keys())[0]
                    primary_banner = banners[first_port]

                vendor, model = self._identify_vendor_model(primary_banner, http_info, mac)

                # Улучшаем тип устройства с учётом вендора
                device_type = self._infer_device_type(open_ports)
                if vendor != "—" and device_type == "Неизвестно":
                    device_type = f"{vendor} {model}"

                return {
                    "ip": ip,
                    "hostname": hostname or "—",
                    "status": "online",
                    "response_time_ms": response_time,
                    "open_ports": open_ports,
                    "device_type": device_type,
                    "vendor": vendor,
                    "model": model,
                    "mac_address": mac or "—",
                    "banner": primary_banner or "—",
                    "http_title": http_info.get("title", "—") if http_info else "—",
                    "http_server": http_info.get("server", "—") if http_info else "—",
                    "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
        except (subprocess.TimeoutExpired, OSError, Exception):
            pass
        return None

    def _scan_range(self, ips: List[str]) -> None:
        """Внутренний метод: сканирует список IP в пуле потоков."""
        from concurrent.futures import ThreadPoolExecutor, as_completed

        local_results: List[Dict] = []

        try:
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_to_ip = {
                    executor.submit(self._ping_host, ip): ip for ip in ips
                }
                for future in as_completed(future_to_ip):
                    try:
                        res = future.result()
                        if res is not None:
                            local_results.append(res)
                    except Exception:
                        pass

            with self._lock:
                self._results.extend(local_results)
                self._results.sort(key=lambda x: ipaddress.IPv4Address(x["ip"]))
        finally:
            self._scanning = False

    def start_scan(self, network: str) -> Dict:
        """Запускает сканирование сети в отдельном потоке.

        Args:
            network: Сеть в формате CIDR (например, "192.168.1.0/24")
                     или диапазон (например, "192.168.1.1-192.168.1.50")

        Returns:
            Dict с информацией о запуске сканирования.
        """
        if self._scanning:
            return {
                "status": "already_running",
                "message": "Сканирование уже выполняется",
            }

        try:
            # Поддерживаем CIDR и диапазон
            if "/" in network:
                net = ipaddress.ip_network(network, strict=False)
                ips = [str(ip) for ip in net.hosts()]
            elif "-" in network:
                start_str, end_str = network.split("-", 1)
                start_ip = ipaddress.IPv4Address(start_str.strip())
                end_ip = ipaddress.IPv4Address(end_str.strip())
                ips = [
                    str(ipaddress.IPv4Address(int(start_ip) + i))
                    for i in range(int(end_ip) - int(start_ip) + 1)
                ]
            else:
                # Один IP
                ipaddress.IPv4Address(network)
                ips = [network]
        except ValueError as e:
            return {
                "status": "error",
                "message": f"Некорректная сеть: {str(e)}",
            }

        self._results = []
        self._scanning = True

        self._thread = threading.Thread(
            target=self._scan_range, args=(ips,), daemon=True
        )
        self._thread.start()

        return {
            "status": "started",
            "network": network,
            "total_hosts": len(ips),
            "message": f"Сканирование запущено для {network} ({len(ips)} хостов)",
        }

    def get_results(self) -> List[Dict]:
        """Возвращает все текущие результаты сканирования."""
        with self._lock:
            return list(self._results)

    def get_results_since(self, count: int) -> List[Dict]:
        """Возвращает результаты, добавленные после указанного количества."""
        with self._lock:
            if count >= len(self._results):
                return []
            return list(self._results[count:])

    def get_results_count(self) -> int:
        """Возвращает текущее количество результатов."""
        with self._lock:
            return len(self._results)

    def is_scanning(self) -> bool:
        """Возвращает True, если сканирование сейчас выполняется."""
        return self._scanning and (
            self._thread is None or self._thread.is_alive()
        )

    def stop_scan(self) -> Dict:
        """Останавливает сканирование (поток завершится сам)."""
        self._scanning = False
        return {"status": "stopped", "message": "Сканирование остановлено"}


# Глобальный экземпляр сканера
scanner = NetworkScanner()