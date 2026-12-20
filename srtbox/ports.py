"""Which program listens on a port of this machine. Hermes' own ports are never opened: its gateway could lift the limits."""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger(__name__)
_KEEP = 3  # seconds
_lock = threading.Lock()
_seen: tuple[float, dict[int, tuple[str, bool]]] = (0.0, {})
_LOCAL = re.compile(r"(?:localhost|127\.0\.0\.1|\[::1\]):(\d{1,5})")


def local_port(site: str) -> int | None:
    """8080 for localhost:8080 and its spellings, None for any other site."""
    m = _LOCAL.fullmatch(site)
    return int(m[1]) if m and 0 < int(m[1]) < 65536 else None


_BROKER = str(Path(__file__).resolve().parent.parent / "broker") + "/"  # this plugin's brokers


def _is_hermes(pid: int, command: str) -> bool:
    return pid == os.getpid() or any(mark in command for mark in ("/.hermes/", "Hermes.app/", "hermes_cli", _BROKER))


def listeners(want: int | None = None) -> dict[int, tuple[str, bool]]:
    """port → (program, is it Hermes). Raises OSError when it cannot be found out: then no port may be opened. *want*: a port
    asked about; when the last look did not see it, look again, since a program may have started since."""
    global _seen
    with _lock:
        if time.monotonic() - _seen[0] < _KEEP and (want is None or want in _seen[1]):
            return _seen[1]
        try:
            rows = subprocess.run(["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fpn"], capture_output=True, text=True, timeout=10).stdout
            owners, pid = {}, 0
            for line in rows.splitlines():
                if line[:1] == "p":
                    pid = int(line[1:])
                elif line[:1] == "n" and line.rsplit(":", 1)[-1].isdigit():
                    owners.setdefault(int(line.rsplit(":", 1)[-1]), set()).add(pid)
            commands, chats_own = {}, set()
            if owners:
                pids = ",".join(str(p) for p in sorted(set().union(*owners.values())))
                for line in subprocess.run(["/bin/ps", "-ww", "-o", "pid=,command=", "-p", pids], capture_output=True, text=True, timeout=10).stdout.splitlines():
                    number, _, command = line.strip().partition(" ")
                    commands[int(number)] = command.strip()
                # A chat's own process carries the mark in its environment; it may still run from ~/.hermes (the chat's folder).
                chats_own = {int(line.strip().partition(" ")[0]) for line in subprocess.run(
                    ["/bin/ps", "-wwE", "-o", "pid=,command=", "-p", pids], capture_output=True, text=True, timeout=10, errors="replace").stdout.splitlines()
                    if " SRTBOX_MARK=" in line}
        except (subprocess.SubprocessError, ValueError) as exc:
            raise OSError(f"could not list the ports in use: {exc}") from exc
        found = {}
        for port, who in owners.items():
            # A process that ended in between has no command; its port may be anyone's, so treat it as Hermes'.
            hermes = any(p not in commands or (p not in chats_own and _is_hermes(p, commands[p])) for p in who)
            name = os.path.basename(next((commands[p] for p in who if p in commands), "").split(" -")[0].split(" /")[0])
            found[port] = (name[:60], hermes)
        _seen = (time.monotonic(), found)
        return found


def usable(ports: list[int]) -> list[int]:
    """Checked for every command: a port given to another program may since have become Hermes' own."""
    if not ports:
        return []
    try:
        busy = listeners()
    except OSError as exc:
        logger.warning("srtbox: no local port is open to this command: %s", exc)
        return []
    return [p for p in ports if not busy.get(p, ("", False))[1]]


def address(host: str) -> Any:
    """The IP address a resolver would read this host as (127.1, 0x7f000001 and [::1] included), an IPv6 address that carries
    an IPv4 one as that (::ffff:a.b.c.d, ::a.b.c.d, 64:ff9b::a.b.c.d, as the broker reads them), or None for a name."""
    host = host.strip().removeprefix("[").removesuffix("]").lower()
    try:
        found = ipaddress.ip_address(host)
    except ValueError:
        if not re.fullmatch(r"[0-9a-fx.]+", host):
            return None
        try:
            found = ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(host)))
        except (OSError, ValueError):
            return None
    if isinstance(found, ipaddress.IPv6Address):
        n = int(found)
        if found.ipv4_mapped or n >> 32 in (0xffff0000, 0x64ff9b << 64) or (n >> 32 == 0 and n > 1):
            return ipaddress.IPv4Address(n & 0xFFFFFFFF)
    return found


# As LOCAL in broker/src/netpolicy.mjs: this computer, link-local, multicast, broadcast, cloud metadata.
_THIS_MACHINE = tuple(ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "100.100.100.200/32", "168.63.129.16/32",
    "192.0.0.192/32", "::/127", "fe80::/10", "ff00::/8"))


_own: tuple[float, set[str]] = (0.0, set())


def own_addresses() -> set[str]:
    """The addresses of this computer's network interfaces, looked up at most every 30 seconds."""
    global _own
    if time.monotonic() - _own[0] < 30:
        return _own[1]
    try:
        text = subprocess.run(["/sbin/ifconfig"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    _own = (time.monotonic(), {str(a) for m in re.finditer(r"\binet6? ([0-9a-f:.%a-z]+)", text) if (a := address(m[1].split("%")[0])) is not None})
    return _own[1]


def this_machine(host: str) -> bool:
    """Does this host point at this computer, or at what only it can reach? The broker refuses such an entry in a list of
    sites, and with it every command of the chat: the same test, before the entry is saved."""
    host = host.strip().removesuffix(".").lower()
    if host == "localhost" or host.endswith(".localhost"):
        return True
    found = address(host)
    return found is not None and (any(found in n for n in _THIS_MACHINE if n.version == found.version) or str(found) in own_addresses())


def loopback(host: str) -> bool:
    """Only this computer can reach an address of 127.0.0.0/8 or ::1."""
    return host in ("[::1]", "localhost") or host.startswith("127.")


def served(owned: Callable[[int], bool]) -> list[tuple[int, int, str, str]]:
    """(pid, port, address, protocol) of every TCP socket that owned processes listen on, and every UDP socket they bound."""
    found = []
    for proto, select in (("tcp", ["-iTCP", "-sTCP:LISTEN"]), ("udp", ["-iUDP"])):
        try:
            rows = subprocess.run(["/usr/sbin/lsof", "-nP", *select, "-Fpn"], capture_output=True, text=True, timeout=10).stdout
        except (OSError, subprocess.SubprocessError):
            continue
        pid = 0
        for line in rows.splitlines():
            if line[:1] == "p" and line[1:].isdigit():
                pid = int(line[1:])
            elif line[:1] == "n" and ":" in line and "->" not in line:  # a UDP socket with a peer is a client
                host, _, port = line[1:].rpartition(":")
                if port.isdigit() and owned(pid):
                    found.append((pid, int(port), host, proto))
    return list(dict.fromkeys(found))


def pids_on(port: int) -> set[int]:
    """The processes listening on this TCP port of this machine."""
    try:
        rows = subprocess.run(["/usr/sbin/lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fp"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    return {int(line[1:]) for line in rows.splitlines() if line[:1] == "p" and line[1:].isdigit()}
