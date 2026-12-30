"""Envio de eventos por syslog (UDP), no formato aproximado do VRP: %%01MÓDULO/severidade/RESUMO(l):texto."""
from __future__ import annotations

import asyncio
import time

# evento -> (módulo, severidade, resumo)
EVENT_MAP = {
    "login": ("AAA", 6, "USER_ONLINE"),
    "logout": ("AAA", 6, "USER_OFFLINE"),
    "login-failed": ("AAA", 4, "USER_ONLINE_FAIL"),
    "radius-server-down": ("RADIUS", 3, "RDS_SERVER_DOWN"),
    "radius-server-up": ("RADIUS", 5, "RDS_SERVER_UP"),
    "acct-timeout": ("RADIUS", 4, "RDS_ACCT_TIMEOUT"),
    "coa-applied": ("RADIUS", 6, "RDS_COA_SUCCESS"),
    "coa-session-not-found": ("RADIUS", 4, "RDS_COA_FAIL"),
    "coa-bad-secret": ("RADIUS", 4, "RDS_COA_BADAUTH"),
    "commit": ("CFG", 5, "CFG_COMMIT"),
    "cli-login": ("SHELL", 5, "LOGIN"),
    "cli-login-failed": ("SHELL", 4, "LOGINFAILED"),
    "accounting-on": ("RADIUS", 5, "RDS_ACCT_ON"),
    "accounting-off": ("RADIUS", 5, "RDS_ACCT_OFF"),
}


class _Proto(asyncio.DatagramProtocol):
    pass


class Syslog:
    def __init__(self, dev, server: str, port: int = 514, facility: int = 23, all_events: bool = False):
        self.dev, self.addr, self.facility, self.all = dev, (server, int(port)), facility, all_events
        self.transport = None

    async def start(self):
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(_Proto, remote_addr=self.addr)
        self.dev.listeners.append(self.on_event)
        return self

    def format(self, ev: dict) -> bytes | None:
        m = EVENT_MAP.get(ev["event"])
        if not m:
            if not self.all:
                return None
            m = ("SIM", 6, ev["event"].upper().replace("-", "_"))
        module, sev, brief = m
        pri = self.facility * 8 + sev
        text = "; ".join(f"{k}={v}" for k, v in ev.items() if k not in ("ts", "event"))
        ts = time.strftime("%b %d %Y %H:%M:%S")
        return f"<{pri}>{ts} {self.dev.running.sysname} %%01{module}/{sev}/{brief}(l):{text}".encode()

    def on_event(self, ev: dict):
        msg = self.format(ev)
        if msg and self.transport:
            self.transport.sendto(msg)
