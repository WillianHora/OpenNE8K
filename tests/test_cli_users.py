"""Usuários SSH/Telnet do equipamento simulado: local-user com níveis e estado, modo estrito (ssh user,
stelnet/telnet server, protocol inbound), display users, free user-interface vty, idle-timeout e limite de VTY.

Rodar:  python -m unittest -v tests.test_cli_users
"""
import asyncio
import copy
import json
import os
import unittest

from huawei_sim.cli import CliSession
from huawei_sim.state import Device
from huawei_sim.subscribers import SubscriberManager
from huawei_sim.transports import check_cli_login, register_session, start_telnet

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
            st = json.load(f)
        self.dev = Device(copy.deepcopy(st))
        self.mgr = SubscriberManager(self.dev)
        self.tel = await start_telnet(self.dev, self.mgr, "127.0.0.1", 0)
        self.port = self.tel.sockets[0].getsockname()[1]
        self.conns = []

    async def asyncTearDown(self):
        for _r, w in self.conns:
            w.close()
        self.tel.close()
        await self.mgr.drain()

    async def until(self, r, *pats, timeout=3):
        buf = b""
        while True:
            chunk = await asyncio.wait_for(r.read(4096), timeout)
            if not chunk:
                return buf.decode(errors="replace") + "[EOF]"
            buf += chunk
            txt = buf.decode(errors="replace")
            if any(txt.rstrip().endswith(p) for p in pats):
                return txt

    async def login(self, user, pw):
        r, w = await asyncio.open_connection("127.0.0.1", self.port)
        self.conns.append((r, w))
        await self.until(r, "Username:")
        w.write(f"{user}\r\n".encode())
        await self.until(r, "Password:")
        w.write(f"{pw}\r\n".encode())
        out = await self.until(r, ">", "Username:")
        return r, w, out

    async def cmd(self, r, w, line, *pats):
        w.write(f"{line}\r\n".encode())
        return await self.until(r, *(pats or (">", "]")))

    async def cli(self, *lines):
        c = CliSession(self.dev, self.mgr, "admin")
        out = ""
        for ln in lines:
            out, _ = await c.handle(ln)
        return out


class LocalUserLoginTests(Base):
    async def test_create_user_and_login_with_its_level(self):
        await self.cli("system-view", "aaa", "local-user consulta password cipher Consulta@1",
                       "local-user consulta service-type telnet ssh", "local-user consulta level 1", "commit")
        r, w, out = await self.login("consulta", "Consulta@1")
        self.assertIn("<BRAS-LAB-01>", out)
        out = await self.cmd(r, w, "system-view")
        self.assertIn("Unrecognized command", out)
        out = await self.cmd(r, w, "display version")
        self.assertIn("VRP", out)
        # bloqueado: recusado, com o motivo no log
        await self.cli("system-view", "aaa", "local-user consulta state block", "commit")
        _r, _w, out = await self.login("consulta", "Consulta@1")
        self.assertIn("Failed to authenticate", out)
        ev = [e for e in self.dev.events if e["event"] == "cli-login-failed"][-1]
        self.assertEqual(ev["reason"], "user is blocked")
        self.assertIn("local-user consulta state block", self.dev.running.render("aaa"))

    async def test_reasons(self):
        await self.cli("system-view", "aaa", "local-user so-ssh password cipher X1",
                       "local-user so-ssh service-type ssh", "commit")
        self.assertEqual(check_cli_login(self.dev, "so-ssh", "X1", "telnet"),
                         (None, "service-type telnet is not configured for the user"))
        self.assertEqual(check_cli_login(self.dev, "so-ssh", "errada", "ssh"), (None, "wrong password"))
        self.assertEqual(check_cli_login(self.dev, "naoexiste", "x", "ssh"), (None, "user does not exist"))
        self.assertEqual(check_cli_login(self.dev, "so-ssh", "X1", "ssh"), (0, None))
        self.assertEqual(check_cli_login(self.dev, "admin", "Huawei@123", "ssh"), (3, None))

    async def test_strict_mode_requires_ne8000_sequence(self):
        self.dev.settings["strict_login"] = True
        await self.cli("system-view", "aaa", "local-user tec password cipher Tec@2026",
                       "local-user tec service-type ssh telnet", "local-user tec level 3", "commit")
        self.assertEqual(check_cli_login(self.dev, "tec", "Tec@2026", "ssh"), (None, "ssh user is not configured"))
        await self.cli("system-view", "ssh user tec", "ssh user tec authentication-type password",
                       "ssh user tec service-type stelnet", "commit")
        self.assertEqual(check_cli_login(self.dev, "tec", "Tec@2026", "ssh"), (3, None))
        await self.cli("system-view", "user-interface vty 0 4", "protocol inbound ssh", "commit")
        self.assertEqual(check_cli_login(self.dev, "tec", "Tec@2026", "telnet")[1],
                         "user-interface vty allows only ssh")
        await self.cli("system-view", "user-interface vty 0 4", "protocol inbound all", "quit",
                       "undo telnet server enable", "commit")
        self.assertEqual(check_cli_login(self.dev, "tec", "Tec@2026", "telnet")[1], "telnet server disabled")
        # admin do config.json continua entrando (não tranca o laboratório)
        self.assertEqual(check_cli_login(self.dev, "admin", "Huawei@123", "ssh"), (3, None))
        out = await self.cli("display current-configuration configuration user-interface")
        for ln in ("stelnet server enable", "ssh user tec service-type stelnet", "user-interface vty 0 4",
                   " protocol inbound all"):
            self.assertIn(ln, out)
        self.assertNotIn("telnet server enable\n", out.replace("stelnet server enable", ""))
        out = await self.cli("display ssh user-information tec")
        self.assertIn("Service-type         : stelnet", out)


class VtyTests(Base):
    async def test_display_users_and_free_vty(self):
        r1, w1, _ = await self.login("admin", "Huawei@123")
        r2, w2, _ = await self.login("admin", "Huawei@123")
        out = await self.cmd(r1, w1, "display users")
        self.assertEqual(out.count("Username : admin"), 2)
        self.assertRegex(out, r"\+ 129\s+VTY 0")
        self.assertRegex(out, r"  130\s+VTY 1")
        w1.write(b"free user-interface vty 1\r\n")
        await self.until(r1, "[Y/N]:")
        out = await self.cmd(r1, w1, "y")
        self.assertIn("VTY 1 has been freed", out)
        out = await self.until(r2, "[EOF]")
        self.assertTrue(out.endswith("[EOF]"))
        await asyncio.sleep(0.05)
        self.assertEqual(len(self.dev.cli_sessions), 1)
        out = await self.cmd(r1, w1, "free user-interface vty 0")
        self.assertIn("current user", out)

    async def test_idle_timeout(self):
        self.dev.running.vty["idle_timeout"] = 0.01      # 0,6 s
        r, w, _ = await self.login("admin", "Huawei@123")
        out = await self.until(r, "[EOF]")
        self.assertIn("idle time expired", out)
        await self.cli("system-view", "user-interface vty 0 4", "idle-timeout 15 0", "commit")
        self.assertEqual(self.dev.running.vty["idle_timeout"], 15)

    async def test_vty_limit(self):
        class Dummy:
            login_user, peer, level, last_input = "x", "-", 0, 0
        for _ in range(21):
            register_session(self.dev, Dummy(), "SSH", lambda: None)
        _r, _w, out = await self.login("admin", "Huawei@123")
        self.assertIn("upper limit", out)


if __name__ == "__main__":
    unittest.main()
