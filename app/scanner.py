"""Модуль сканирования сети по IP-адресам.

Использует системную команду ping для проверки доступности устройств.
Работает в многопоточном режиме для ускорения сканирования.
"""

import ipaddress
import platform
import socket
import subprocess
import threading
from typing import List, Dict, Optional, Set
from datetime import datetime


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

                return {
                    "ip": ip,
                    "hostname": hostname or "—",
                    "status": "online",
                    "response_time_ms": response_time,
                    "open_ports": open_ports,
                    "device_type": self._infer_device_type(open_ports),
                    "mac_address": mac or "—",
                    "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                }
        except (subprocess.TimeoutExpired, OSError, Exception):
            pass
        return None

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
        """Пытается разрешить имя хоста по IP (reverse DNS)."""
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except (socket.herror, socket.gaierror, OSError, Exception):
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
            import re
            match = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", output)
            if match:
                return match.group(1).upper()
        except (subprocess.TimeoutExpired, OSError, Exception):
            pass
        return None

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
        """Возвращает текущие результаты сканирования."""
        with self._lock:
            return list(self._results)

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