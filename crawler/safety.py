"""
safety.py — защита краулера от обращений во внутреннюю сеть (SSRF) и от лишних схем/портов.

Это второй рубеж. ГЛАВНАЯ защита — сетевая изоляция контейнера/ВМ (см. README.md, run_isolated.sh):
фаервол хоста должен запрещать исходящие соединения в частные диапазоны и на metadata-адреса облака.
Проверки в коде не защищают от DNS rebinding между проверкой и соединением, поэтому на них одних
полагаться нельзя.
"""
import asyncio
import ipaddress
import socket
import time
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443, 8080, 8443}
DNS_TTL = 120  # секунд


def ip_is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global and not a.is_multicast


class Guard:
    def __init__(self, allow_private: bool = False):
        self.allow_private = allow_private  # только для локальных тестов
        self._cache: dict[str, tuple[float, bool, str]] = {}

    async def check(self, url: str) -> tuple[bool, str]:
        try:
            p = urlparse(url)
            port = p.port
        except ValueError:
            return False, "bad-url"
        if p.scheme not in ALLOWED_SCHEMES:
            return False, f"scheme:{p.scheme}"
        host = (p.hostname or "").lower()
        if not host:
            return False, "no-host"
        if port is not None and port not in ALLOWED_PORTS and not self.allow_private:
            return False, f"port:{port}"
        if self.allow_private:
            return True, "ok-private-allowed"

        now = time.time()
        hit = self._cache.get(host)
        if hit and now - hit[0] < DNS_TTL:
            return hit[1], hit[2]
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError:
            res = (False, "dns-fail")
        else:
            ips = {i[4][0] for i in infos}
            bad = [ip for ip in ips if not ip_is_public(ip)]
            res = (False, f"non-public-ip:{bad[0]}") if bad or not ips else (True, "ok")
        self._cache[host] = (now, res[0], res[1])
        return res
