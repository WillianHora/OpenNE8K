"""Testes do pacote 0.3: grupo RADIUS (peso, algoritmo, timeout, retransmit, source), radius-server
authorization (secret do CoA por cliente), commit trial/abort trial, ACL, interim por esquema, default-domain
da interface, test-aaa radius-group, online-total, fila de accounting e eco do atributo Class.

Rodar:  python -m unittest -v tests.test_radius_acl
"""
import asyncio
import copy
import json
import os
import random
import struct
import tempfile
import unittest

from huawei_sim import radius as R
from huawei_sim.__main__ import Instance
from huawei_sim.cli import CliSession
from huawei_sim.cli import cmd_basic
from huawei_sim.state import Device, LocalUser
from huawei_sim.subscribers import SubscriberManager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET = "Huawei@123"


class FakeRadius(asyncio.DatagramProtocol):
    users = {"cliente@erp": ("s", [(R.CLASS, b"\x01\x02contrato-77")])}

    def __init__(self):
        self.auth = []     # atributos de cada Access-Request
        self.acct = []     # (status, usuário, atributos)

    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        code, ident, ln = struct.unpack("!BBH", data[:4])
        auth = data[4:20]
        attrs = R.decode_attrs(data[20:ln])
        s = SECRET.encode()
        if code == R.ACCESS_REQUEST:
            self.auth.append(attrs)
            user = R.get(attrs, R.USER_NAME)
            u = self.users.get(user)
            ok = u and R.pap_decrypt(R.get(attrs, R.USER_PASSWORD), s, auth) == u[0]
            rcode, ra = (R.ACCESS_ACCEPT, R.encode_attrs(u[1])) if ok else (R.ACCESS_REJECT, b"")
            self.t.sendto(R.build(rcode, ident, R.response_authenticator(rcode, ident, auth, ra, s), ra), addr)
        elif code == R.ACCOUNTING_REQUEST:
            self.acct.append((R.get(attrs, R.ACCT_STATUS_TYPE), R.get(attrs, R.USER_NAME), attrs))
            self.t.sendto(R.build(R.ACCOUNTING_RESPONSE, ident,
                                  R.response_authenticator(R.ACCOUNTING_RESPONSE, ident, auth, b"", s), b""), addr)


def settings():
    with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
        st = json.load(f)
    st["radius_timeout"], st["radius_retries"] = 0.3, 0
    return st


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        loop = asyncio.get_running_loop()
        self.rads = []
        for _ in range(2):
            t, p = await loop.create_datagram_endpoint(FakeRadius, local_addr=("127.0.0.1", 0))
            self.rads.append((t, p, t.get_extra_info("sockname")[1]))
        st = settings()
        g = st["initial_config"]["radius_groups"]["erp"]
        g["auth_servers"] = [["127.0.0.1", self.rads[0][2]]]
        g["acct_servers"] = [["127.0.0.1", self.rads[0][2]]]
        self.st = st
        self.dev = Device(copy.deepcopy(st))
        self.mgr = SubscriberManager(self.dev)
        self.rad = self.rads[0][1]

    async def asyncTearDown(self):
        await self.mgr.drain()
        for t in list(self.mgr._bg):
            t.cancel()
        if self.dev.trial and self.dev.trial.get("task"):
            self.dev.trial["task"].cancel()
        for t, _p, _port in self.rads:
            t.close()

    def cli(self, level=3):
        return CliSession(self.dev, self.mgr, "admin", "127.0.0.1", level=level)

    async def cmds(self, c, *cmds):
        out = ""
        for cmd in cmds:
            out, _ = await c.handle(cmd)
        return out


class RadiusGroupTests(Base):
    async def test_master_backup_uses_highest_weight(self):
        p1, p2 = self.rads[0][2], self.rads[1][2]
        c = self.cli()
        await self.cmds(c, "system-view", "radius-server group erp",
                       f"undo radius-server authentication 127.0.0.1 {p1}",
                       f"radius-server authentication 127.0.0.1 {p1} weight 50",
                       f"radius-server authentication 127.0.0.1 {p2} weight 100",
                       "radius-server algorithm master-backup", "commit")
        self.assertTrue((await self.mgr.login("cliente@erp", "s"))["ok"])
        self.assertEqual((len(self.rads[0][1].auth), len(self.rads[1][1].auth)), (0, 1))
        out = await self.cmds(c, "display radius-server configuration group erp")
        self.assertIn(f"127.0.0.1:{p2} weight 100", out)
        self.assertIn("Algorithm           : master-backup", out)
        self.assertIn(f"radius-server authentication 127.0.0.1 {p2} weight 100",
                      self.dev.running.render("radius-server"))

    async def test_loading_share_spreads_by_weight(self):
        p1, p2 = self.rads[0][2], self.rads[1][2]
        g = self.dev.running.radius_groups["erp"]
        g.auth_servers = [["127.0.0.1", p1, 50], ["127.0.0.1", p2, 50]]
        g.algorithm = "loading-share"
        random.seed(3)
        for _ in range(20):
            res = await self.mgr.login("cliente@erp", "s")
            await self.mgr.logout(self.dev.sessions[res["session"]["user_id"]])
        a, b = len(self.rads[0][1].auth), len(self.rads[1][1].auth)
        self.assertEqual(a + b, 20)
        self.assertGreater(a, 3)
        self.assertGreater(b, 3)

    async def test_timeout_retransmit_and_source(self):
        c = self.cli()
        out = await self.cmds(c, "system-view", "radius-server group erp", "radius-server timeout 7",
                             "radius-server retransmit 4", "radius-server source interface LoopBack0", "commit")
        g = self.dev.running.radius_groups["erp"]
        kw = self.mgr._rkw(g)
        self.assertEqual((kw["timeout"], kw["retries"], kw["source_ip"]), (7, 4, "10.255.255.1"))
        out = await self.cmds(c, "radius-server timeout 99")
        self.assertIn("Wrong parameter", out)
        # o IP 10.255.255.1 não existe nesta máquina: o pacote sai sem fixar a origem, mas o NAS-IP é o da loopback
        g.timeout, g.retransmit = 0.3, 0
        self.assertTrue((await self.mgr.login("cliente@erp", "s"))["ok"])
        self.assertEqual(R.get(self.rad.auth[-1], R.NAS_IP_ADDRESS), "10.255.255.1")
        rendered = self.dev.running.render("radius-server")
        for ln in ("radius-server timeout 0.3", "radius-server source interface LoopBack0"):
            self.assertIn(ln, rendered)
        out = await self.cmds(c, "radius-server source interface GigabitEthernet0/0/2")
        self.assertIn("has no IP address", out)

    async def test_authorization_command_and_render(self):
        c = self.cli()
        await self.cmds(c, "system-view",
                       "radius-server authorization 192.168.36.132 destination-port 3799 shared-key-cipher Segredo "
                       "server-group erp",
                       "radius-server authorization 192.168.36.10 server-group erp shared-key-cipher Outro", "commit")
        auths = self.dev.running.radius_authorizations
        self.assertEqual(auths["192.168.36.132"], {"key": "Segredo", "group": "erp", "vpn": "", "port": 3799})
        self.assertEqual(auths["192.168.36.10"]["key"], "Outro")
        out = await self.cmds(c, "display radius-server authorization")
        self.assertIn("192.168.36.132", out)
        self.assertIn("radius-server authorization 192.168.36.10 destination-port 3799 shared-key-cipher %^%#",
                      self.dev.running.render())
        out = await self.cmds(c, "radius-server authorization 10.0.0.1 shared-key-cipher X server-group naoexiste")
        self.assertIn("does not exist", out)
        out = await self.cmds(c, "radius-server authorization 10.0.0.1 shared-key cipher X")   # sintaxe do VRP5
        self.assertIn("Unrecognized command", out)
        await self.cmds(c, "undo radius-server authorization 192.168.36.10", "commit")
        self.assertNotIn("192.168.36.10", self.dev.running.radius_authorizations)


class CoaAuthorizationTests(unittest.IsolatedAsyncioTestCase):
    async def send(self, port, secret, attrs):
        code = R.COA_REQUEST
        ident = R.next_ident()
        ab = R.encode_attrs(attrs)
        pkt = R.build(code, ident, R.request_authenticator(code, ident, ab, secret.encode()), ab)
        resp = await R.send(("127.0.0.1", port), pkt, timeout=0.4, retries=0)
        return None if resp is None else resp[0]

    async def test_coa_secret_comes_from_authorization(self):
        with tempfile.TemporaryDirectory() as d:
            inst = Instance(settings(), os.path.join(d, "s.json"))
            await inst.mgr.login("teste@isp1", "Huawei@123")
            loop = asyncio.get_running_loop()
            t, _ = await loop.create_datagram_endpoint(
                lambda: R.DynAuthServer(inst.coa_secret, inst.mgr.dyn_auth, inst.dev.log, inst.dev.coa_stats),
                local_addr=("127.0.0.1", 0))
            port = t.get_extra_info("sockname")[1]
            inst.coa_base_port = port
            try:
                attrs = [(R.USER_NAME, "teste@isp1"), (R.FILTER_ID, "X")]
                # sem 'radius-server authorization' para 127.0.0.1: descartado, como no NE8000
                self.assertIsNone(await self.send(port, SECRET, attrs))
                self.assertEqual(inst.dev.coa_stats.get("unknown_client"), 1)
                inst.dev.running.radius_authorizations["127.0.0.1"] = {"key": "Segredo2026", "group": ""}
                self.assertIsNone(await self.send(port, SECRET, attrs))           # secret errado
                self.assertEqual(await self.send(port, "Segredo2026", attrs), R.COA_ACK)
            finally:
                t.close()
                await inst.mgr.drain()


class TrialAndCliTests(Base):
    async def test_commit_trial_abort_confirm_and_timeout(self):
        c = self.cli()
        out = await self.cmds(c, "system-view", "sysname TRIAL-1", "commit trial 120")
        self.assertIn("rolled back automatically in 120 seconds", out)
        self.assertEqual(self.dev.running.sysname, "TRIAL-1")
        self.assertIn("Remaining time", await self.cmds(c, "display configuration trial status"))
        out = await self.cmds(c, "abort trial")
        self.assertIn("rolled back", out)
        self.assertEqual(self.dev.running.sysname, "BRAS-LAB-01")
        # confirmar com commit
        await self.cmds(c, "sysname TRIAL-2", "commit trial")
        out = await self.cmds(c, "commit")
        self.assertIn("confirmed", out)
        self.assertIsNone(self.dev.trial)
        self.assertEqual(self.dev.running.sysname, "TRIAL-2")
        # expirar sem confirmação
        await self.cmds(c, "sysname TRIAL-3", "commit trial 60")
        self.dev.trial["task"].cancel()
        await cmd_basic._trial_timer(self.dev, 0)
        self.assertEqual(self.dev.running.sysname, "TRIAL-2")
        self.assertTrue(any(e["event"] == "commit-trial-rollback" for e in self.dev.events))
        out = await self.cmds(c, "commit trial 10")
        self.assertIn("Wrong parameter", out)
        out = await self.cmds(c, "abort trial")
        self.assertIn("No trial commit", out)

    async def test_acl(self):
        c = self.cli()
        out = await self.cmds(c, "system-view", "acl number 3000")
        self.assertTrue(c.prompt().endswith("-acl4-advance-3000]"), c.prompt())
        await self.cmds(c, "description BLOQUEIO-SSH", "rule permit tcp destination-port eq 22",
                       "rule 20 deny ip source 10.0.0.0 0.0.0.255 destination any", "rule permit icmp")
        out = await self.cmds(c, "rule 30 permit tcp destination-port eq abc")
        self.assertIn("Wrong parameter", out)
        self.assertIn("^", out)
        out = await self.cmds(c, "rule 30 permit")
        self.assertIn("Incomplete", out)
        out = await self.cmds(c, "rule 30 permit udp icmp-type echo")
        self.assertIn("Wrong parameter", out)
        await self.cmds(c, "commit")
        rules = self.dev.running.acls["3000"]["rules"]
        self.assertEqual(rules, {"5": "permit tcp destination-port eq 22",
                                 "20": "deny ip source 10.0.0.0 0.0.0.255 destination any",
                                 "25": "permit icmp"})
        out = await self.cmds(c, "display acl 3000")
        self.assertIn("Advanced ACL 3000, 3 rules", out)
        self.assertIn(" rule 20 deny ip source 10.0.0.0 0.0.0.255 destination any (0 times matched)", out)
        # ACL básica só aceita origem
        await self.cmds(c, "quit", "acl 2000")
        out = await self.cmds(c, "rule 5 permit destination 1.1.1.1 0")
        self.assertIn("Wrong parameter", out)
        await self.cmds(c, "rule 5 permit source 192.168.0.0 0.0.255.255", "quit")
        # remoção como uma automação faz
        await self.cmds(c, "acl number 3000", "undo rule 20", "quit", "undo acl number 2000", "commit")
        self.assertNotIn("20", self.dev.running.acls["3000"]["rules"])
        self.assertNotIn("2000", self.dev.running.acls)
        self.assertIn("acl number 3000\n description BLOQUEIO-SSH\n rule 5 permit tcp destination-port eq 22",
                      self.dev.running.render())
        out = await self.cmds(c, "acl 5000")
        self.assertIn("Wrong parameter", out)

    async def test_interim_per_scheme_and_default_domain(self):
        c = self.cli()
        await self.cmds(c, "system-view", "aaa", "accounting-scheme acct-radius", "accounting interim interval 5",
                       "commit")
        self.assertIn("accounting interim interval 5\n", self.dev.running.render("aaa"))
        res = await self.mgr.login("cliente@erp", "s")
        self.assertEqual(res["session"]["interim_interval"], 300)          # sem 'second' o valor é em minutos
        await self.cmds(c, "accounting interim interval 1200 second traffic hash", "accounting send-update", "commit")
        aaa = self.dev.running.render("aaa")
        self.assertIn("  accounting interim interval 1200 second traffic hash\n  accounting send-update", aaa)
        first = self.dev.find_sessions(username="cliente@erp")[0]
        await self.mgr.logout(first)
        res = await self.mgr.login("cliente@erp", "s")
        self.assertEqual(res["session"]["interim_interval"], 1200, res)
        out = await self.cmds(c, "accounting interim-interval 5")                         # sintaxe do VRP5
        self.assertIn("Unrecognized command", out)
        # login sem @ usa o default-domain da interface de acesso, não o default_domain do config.json
        self.dev.settings["default_domain"] = "nao-existe"
        self.dev.running.local_users["semdominio"] = LocalUser("semdominio", "x", ["ppp"])
        res = await self.mgr.login("semdominio", "x", interface="GigabitEthernet0/0/2.100")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["session"]["domain"], "isp1")

    async def test_test_aaa_radius_group_and_online_total(self):
        c = self.cli()
        out = await self.cmds(c, "test-aaa cliente@erp s radius-group erp")
        self.assertIn("Account test succeed", out)
        await self.mgr.login("teste@isp1", "Huawei@123")
        out = await self.cmds(c, "display access-user online-total")
        self.assertRegex(out, r"Total users\s+: 1")
        self.assertIn("online-total", c.help("display access-user "))


class AccountingCacheTests(Base):
    async def test_queue_while_radius_down_and_resend_in_order(self):
        self.dev.faults["radius_down"] = True
        res = await self.mgr.login("cliente@erp", "s")
        self.assertFalse(res["ok"])                   # sem RADIUS de autenticação não há login...
        self.dev.faults["radius_down"] = False
        res = await self.mgr.login("cliente@erp", "s")
        self.assertTrue(res["ok"])
        await self.mgr.drain()
        self.assertEqual([st for st, _u, _a in self.rad.acct], [R.ACCT_START])
        # ...mas o accounting pode cair depois: Interim e Stop durante a queda
        self.dev.faults["radius_down"] = True
        s = self.dev.sessions[res["session"]["user_id"]]
        self.mgr._acct(s, R.ACCT_INTERIM)             # interim não vai para a fila
        await self.mgr.logout(s, cause="lost-carrier")
        await self.mgr.drain()
        self.assertEqual(self.mgr.cache_size("erp"), 1)
        out, _ = await self.cli().handle("display radius-server packet group erp")
        self.assertRegex(out, r"Accounting cache \(queued\)\s+: 1")
        # chega um Start novo com o RADIUS de volta: vai para a fila atrás do Stop pendente
        self.dev.faults["radius_down"] = False
        await asyncio.sleep(1.1)
        await self.mgr.login("cliente@erp", "s")
        await self.mgr.drain()
        await self.mgr.flush_acct_cache()
        self.assertEqual(self.mgr.cache_size(), 0)
        statuses = [st for st, _u, _a in self.rad.acct]
        self.assertEqual(statuses, [R.ACCT_START, R.ACCT_STOP, R.ACCT_START])
        stop = self.rad.acct[1][2]
        self.assertGreaterEqual(R.get(stop, R.ACCT_DELAY_TIME), 1)
        self.assertLess(R.get(stop, R.EVENT_TIMESTAMP), R.get(self.rad.acct[2][2], R.EVENT_TIMESTAMP) + 1)

    async def test_class_is_echoed(self):
        await self.mgr.login("cliente@erp", "s")
        await self.mgr.drain()
        start = self.rad.acct[0][2]
        self.assertEqual(R.get(start, R.CLASS), b"\x01\x02contrato-77")

    async def test_cache_limit(self):
        self.mgr.cache_cfg["max"] = 2
        self.dev.faults["radius_down"] = True
        g = self.dev.running.radius_groups["erp"]
        for i in range(3):
            self.mgr._enqueue(g, [(R.ACCT_STATUS_TYPE, R.ACCT_STOP)], f"u{i}", R.ACCT_STOP, 0)
        self.assertEqual([e["username"] for e in self.mgr.acct_cache["erp"]], ["u1", "u2"])
        self.assertEqual(self.dev.radius_stats["erp"]["accounting_cache_dropped"], 1)


if __name__ == "__main__":
    unittest.main()
