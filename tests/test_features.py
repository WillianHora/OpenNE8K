"""Testes das funcionalidades da versão 0.2: ajuda/autocompletar, níveis, commit com replay, rollback,
RADIUS (atributos, failover, Accounting-On), CoA com Message-Authenticator, IPv6, QoS, churn, cenários,
registros AAA, paginação, SNMP, syslog, persistência e várias instâncias.

Rodar:  python -m unittest -v tests.test_features
"""
import asyncio
import copy
import hashlib
import hmac
import json
import os
import socket
import struct
import tempfile
import time
import unittest

from huawei_sim import radius as R
from huawei_sim import snmp as S
from huawei_sim.__main__ import build_instances
from huawei_sim.cli import CliSession
from huawei_sim.notify import Syslog
from huawei_sim.state import Device, LocalUser
from huawei_sim.subscribers import SubscriberManager
from huawei_sim.transports import start_telnet

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET = "Huawei@123"


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class FakeRadius(asyncio.DatagramProtocol):
    """RADIUS do 'ERP' com respostas ricas (QoS, IPv6, domínio, timers)."""
    users = {
        "plano300@erp": ("s", [(R.VSA, (R.HUAWEI, R.HW_QOS_PROFILE_NAME, "PLANO-300M")),
                               (R.DELEGATED_IPV6_PREFIX, "2001:db8:aaaa:100::/56"),
                               (R.ACCT_INTERIM_INTERVAL, 120), (R.IDLE_TIMEOUT, 900)]),
        "atrasado@erp": ("s", [(R.VSA, (R.HUAWEI, R.HW_DOMAIN_NAME, "isp1")), (R.FILTER_ID, "BLOQUEIO")]),
        "fixo@erp": ("s", [(R.FRAMED_IP_ADDRESS, "100.64.1.50"),
                           (R.VSA, (R.HUAWEI, R.HW_INPUT_AVG_RATE, 10_000_000)),
                           (R.VSA, (R.HUAWEI, R.HW_OUTPUT_AVG_RATE, 20_000_000)),
                           (R.VSA, (R.HUAWEI, R.HW_OUTPUT_PEAK_RATE, 25_000_000))]),
    }

    def __init__(self):
        self.acct = []

    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        code, ident, ln = struct.unpack("!BBH", data[:4])
        auth = data[4:20]
        attrs = R.decode_attrs(data[20:ln])
        s = SECRET.encode()
        if code == R.ACCESS_REQUEST:
            user = R.get(attrs, R.USER_NAME)
            pw = R.pap_decrypt(R.get(attrs, R.USER_PASSWORD), s, auth)
            u = self.users.get(user)
            if u and u[0] == pw:
                rcode, ra = R.ACCESS_ACCEPT, R.encode_attrs(u[1])
            else:
                rcode, ra = R.ACCESS_REJECT, R.encode_attrs([(R.REPLY_MESSAGE, "Cliente bloqueado")])
            self.t.sendto(R.build(rcode, ident, R.response_authenticator(rcode, ident, auth, ra, s), ra), addr)
        elif code == R.ACCOUNTING_REQUEST:
            self.acct.append((R.get(attrs, R.ACCT_STATUS_TYPE), R.get(attrs, R.USER_NAME), attrs))
            self.t.sendto(R.build(R.ACCOUNTING_RESPONSE, ident,
                                  R.response_authenticator(R.ACCOUNTING_RESPONSE, ident, auth, b"", s), b""), addr)


class UdpSink(asyncio.DatagramProtocol):
    def __init__(self):
        self.packets = []

    def datagram_received(self, data, addr):
        self.packets.append(data)


def load_settings():
    with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
        return json.load(f)


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        st = load_settings()
        loop = asyncio.get_running_loop()
        self.rad_t, self.rad = await loop.create_datagram_endpoint(FakeRadius, local_addr=("127.0.0.1", 0))
        self.rport = self.rad_t.get_extra_info("sockname")[1]
        g = st["initial_config"]["radius_groups"]["erp"]
        g["auth_servers"] = [["127.0.0.1", self.rport]]
        g["acct_servers"] = [["127.0.0.1", self.rport]]
        st["radius_timeout"], st["radius_retries"] = 0.3, 0
        self.st = st
        self.dev = Device(copy.deepcopy(st), state_file=None)
        self.mgr = SubscriberManager(self.dev)

    async def asyncTearDown(self):
        await self.mgr.drain()
        for t in list(self.mgr._bg):
            t.cancel()
        self.rad_t.close()

    def cli(self, level=3, user="admin"):
        return CliSession(self.dev, self.mgr, user, "127.0.0.1", level=level)

    async def run_cmds(self, c, *cmds):
        out = ""
        for cmd in cmds:
            out, _ = await c.handle(cmd)
        return out


# --------------------------------------------------------------------------- CLI
class CliTests(Base):
    async def test_help_lists_next_words(self):
        c = self.cli()
        out = await self.run_cmds(c, "display ?")
        self.assertIn("access-user", out)
        self.assertIn("User access", out)
        out = await self.run_cmds(c, "display access-user ?")
        for w in ("username", "verbose", "<cr>", "|"):
            self.assertIn(w, out)
        out = await self.run_cmds(c, "dis acc?")
        self.assertEqual(out.strip(), "access-user")
        out = await self.run_cmds(c, "system-view", "aaa", "local-user x level ?")
        self.assertIn("INTEGER<0-15>", out)
        out = c.help("")
        self.assertIn("domain", out)
        self.assertIn("local-user", out)

    async def test_completions(self):
        c = self.cli()
        self.assertEqual(c.completions("dis"), ("", ["display"]))
        self.assertEqual(c.completions("display acc"), ("display ", ["access-user"]))
        self.assertEqual(c.completions("display i")[1], ["interface", "ip", "ipv6"])
        self.assertEqual(c.completions("display "), ("display ", []))

    async def test_bad_parameters_do_not_crash(self):
        c = self.cli()
        out = await self.run_cmds(c, "display access-user user-id abc")
        self.assertIn("Wrong parameter", out)
        out = await self.run_cmds(c, "system-view", "aaa", "local-user x level abc")
        self.assertIn("Wrong parameter", out)
        out = await self.run_cmds(c, "local-user x service-type ppp batata")
        self.assertIn("Wrong parameter", out)
        out = await self.run_cmds(c, "quit", "radius-server group erp", "radius-server authentication 1.1.1.1 abc")
        self.assertIn("Wrong parameter", out)
        out = await self.run_cmds(c, "radius-server authentication 1.1.1 1812")
        self.assertIn("Wrong parameter", out)
        out = await self.run_cmds(c, "display acc")
        self.assertIn("Incomplete", out) if "Incomplete" in out else self.assertIn("Normal users", out)

    async def test_levels(self):
        c = self.cli(level=1, user="monitor")
        out = await self.run_cmds(c, "system-view")
        self.assertIn("Unrecognized command", out)
        self.assertNotIn("system-view", c.help(""))
        out = await self.run_cmds(c, "display version")
        self.assertIn("VRP", out)

    async def test_commit_keeps_changes_made_elsewhere(self):
        a, b = self.cli(), self.cli()
        await self.run_cmds(a, "system-view", "aaa", "local-user a@isp1 password cipher Senha@1")
        await self.run_cmds(b, "system-view", "aaa", "local-user b@isp1 password cipher Senha@2", "commit")
        self.dev.running.local_users["api@isp1"] = LocalUser("api@isp1", "x", ["ppp"])   # criado fora da CLI
        out = await self.run_cmds(a, "commit")
        self.assertEqual(out, "")
        for u in ("a@isp1", "b@isp1", "api@isp1", "teste@isp1"):
            self.assertIn(u, self.dev.running.local_users)

    async def test_commit_warns_when_op_cannot_apply(self):
        a, b = self.cli(), self.cli()
        await self.run_cmds(a, "system-view", "ip pool p9 bas local", "gateway 10.9.0.1 24", "commit")
        await self.run_cmds(a, "aaa", "domain isp1", "ip-pool p9")
        await self.run_cmds(b, "system-view", "undo ip pool p9", "commit")
        out = await self.run_cmds(a, "commit")
        self.assertIn("was not applied", out)

    async def test_rollback_and_commit_list(self):
        c = self.cli()
        await self.run_cmds(c, "system-view", "sysname BRAS-X", "commit label nome-x", "sysname BRAS-Y", "commit")
        out = await self.run_cmds(c, "display configuration commit list")
        self.assertIn("nome-x", out)
        await self.run_cmds(c, "return")
        out = await self.run_cmds(c, "rollback configuration to label nome-x")
        self.assertIn("Continue? [Y/N]", out)
        out = await self.run_cmds(c, "y")
        self.assertIn("Rollback succeeded", out)
        self.assertEqual(self.dev.running.sysname, "BRAS-X")
        await self.run_cmds(c, "rollback configuration last 3", "y")
        self.assertEqual(self.dev.running.sysname, "BRAS-LAB-01")

    async def test_candidate_changes_and_abort(self):
        c = self.cli()
        await self.run_cmds(c, "system-view", "sysname NOVO")
        self.assertTrue(c.prompt().startswith("[*NOVO"))
        out = await self.run_cmds(c, "display configuration candidate changes")
        self.assertIn("sysname NOVO", out)
        await self.run_cmds(c, "abort")
        self.assertEqual(c.prompt(), "<BRAS-LAB-01>")
        self.assertEqual(self.dev.running.sysname, "BRAS-LAB-01")

    async def test_display_this_everywhere_and_sections(self):
        c = self.cli()
        out = await self.run_cmds(c, "system-view", "radius-server group erp", "display this")
        self.assertIn("radius-server group erp", out)
        out = await self.run_cmds(c, "qos-profile PLANO-100M", "display this")
        self.assertIn("car cir 102400 outbound", out)
        out = await self.run_cmds(c, "display current-configuration configuration ipv6")
        self.assertIn("ipv6 pool v6-pd bas delegation", out)
        self.assertNotIn("radius-server group", out)

    async def test_new_displays(self):
        c = self.cli()
        await self.mgr.login("teste@isp1", "Huawei@123")
        await self.mgr.login("teste@isp1", "errada")
        for cmd, expect in (("display cpu-usage", "CPU utilization"), ("display memory-usage", "Memory Using"),
                            ("display device", "Device status"), ("display license", "BAS Online Users"),
                            ("display access-user statistics", "PPPoE"), ("display ipv6 pool", "v6-pd"),
                            ("display qos-profile configuration", "PLANO-300M"),
                            ("display radius-server packet", "Access-Request"),
                            ("display aaa online-fail-record", "The number of online users reaches the limit")):
            out = await self.run_cmds(c, cmd)
            self.assertIn(expect, out, cmd)

    async def test_interface_freeform_and_bas(self):
        c = self.cli()
        await self.run_cmds(c, "system-view", "interface GE0/0/3.300", "user-vlan 300", "bas",
                            "access-type layer2-subscriber default-domain authentication isp1", "commit")
        self.assertIn(" access-type layer2-subscriber default-domain authentication isp1",
                      self.dev.running.interfaces["GigabitEthernet0/0/3.300"])


    async def test_ip_interface_brief_and_l3_commands(self):
        c = self.cli()
        out = await self.run_cmds(c, "display ip interface brief")
        self.assertIn("192.168.36.1/24", out)
        self.assertIn("LoopBack0", out)
        self.assertIn("10.255.255.1/32", out)
        self.assertRegex(out, r"GigabitEthernet0/0/3\s+unassigned\s+up\s+down")
        await self.run_cmds(c, "system-view", "interface GigabitEthernet0/0/3", "ip address 172.16.0.1 30",
                            "ip address 172.16.1.1 255.255.255.0 sub", "description UPLINK", "ipv6 enable",
                            "ipv6 address 2001:db8:1::1/64", "undo ipv6 enable", "display foo")
        out = await self.run_cmds(c, "ip address 192.168.36.9 24")
        self.assertIn("conflicts", out)
        out = await self.run_cmds(c, "ip address 1.1.1 24")
        self.assertIn("Wrong parameter", out)
        await self.run_cmds(c, "quit", "interface GigabitEthernet0/0/1", "shutdown", "commit")
        lines = self.dev.running.interfaces["GigabitEthernet0/0/3"]
        self.assertEqual(lines[0], "description UPLINK")
        self.assertFalse([ln for ln in lines if ln.startswith("ipv6")])   # undo ipv6 enable remove os endereços
        self.assertNotIn("display foo", lines)
        out = await self.run_cmds(c, "display ip interface brief")
        self.assertIn("172.16.0.1/30", out)
        self.assertIn("172.16.1.1/24", out)
        self.assertRegex(out, r"GigabitEthernet0/0/1\s+unassigned\s+\*down\s+down")
        await self.run_cmds(c, "interface GigabitEthernet0/0/3", "ip address 172.16.0.5 30", "commit")
        lines = self.dev.running.interfaces["GigabitEthernet0/0/3"]
        self.assertEqual([ln for ln in lines if ln.startswith("ip address")],
                         ["ip address 172.16.0.5 255.255.255.252", "ip address 172.16.1.1 255.255.255.0 sub"])
        self.assertIn("address", c.help("ip "))


# --------------------------------------------------------------------------- RADIUS / assinantes
class RadiusTests(Base):
    async def test_qos_profile_ipv6_and_timers_from_radius(self):
        res = await self.mgr.login("plano300@erp", "s")
        self.assertTrue(res["ok"], res)
        s = res["session"]
        self.assertEqual(s["qos_profile"], "PLANO-300M")
        self.assertEqual(s["down_cir_kbps"], 307200)
        self.assertEqual(s["ipv6_pd"], "2001:db8:aaaa:100::/56")
        self.assertTrue(s["ipv6_prefix"].startswith("2001:db8:100:"), s["ipv6_prefix"])
        self.assertEqual(s["interim_interval"], 120)
        self.assertEqual(s["idle_timeout"], 900)
        await self.mgr.drain()
        start = [a for st, u, a in self.rad.acct if st == R.ACCT_START][0]
        self.assertEqual(R.get(start, R.DELEGATED_IPV6_PREFIX), "2001:db8:aaaa:100::/56")
        out, _ = await self.cli().handle("display access-user username plano300@erp verbose")
        self.assertIn("2001:db8:aaaa:100::/56", out)
        self.assertIn("PLANO-300M", out)

    async def test_domain_override_and_fixed_ip_and_peak(self):
        res = await self.mgr.login("atrasado@erp", "s")
        self.assertEqual(res["session"]["domain"], "isp1")
        self.assertEqual(res["session"]["filter_id"], "BLOQUEIO")
        res = await self.mgr.login("fixo@erp", "s")
        self.assertEqual(res["session"]["ip"], "100.64.1.50")
        self.assertEqual(res["session"]["pool"], "pool1")
        self.assertEqual(res["session"]["down_pir_kbps"], 25000)

    async def test_local_user_gets_dual_stack_from_pools(self):
        r1 = (await self.mgr.login("teste@isp1", "Huawei@123"))["session"]
        self.assertTrue(r1["ipv6_pd"].endswith("/56"))
        self.assertTrue(r1["ipv6_prefix"].endswith("/64"))
        self.dev.running.local_users["b@isp1"] = LocalUser("b@isp1", "x", ["ppp"])
        r2 = (await self.mgr.login("b@isp1", "x"))["session"]
        self.assertNotEqual(r1["ipv6_pd"], r2["ipv6_pd"])
        self.assertNotEqual(r1["ip"], r2["ip"])

    async def test_accounting_on_off(self):
        await self.mgr.accounting_onoff(R.ACCT_ON)
        await self.mgr.accounting_onoff(R.ACCT_OFF)
        types = [st for st, _u, _a in self.rad.acct]
        self.assertIn(R.ACCT_ON, types)
        self.assertIn(R.ACCT_OFF, types)

    async def test_failover_and_server_state(self):
        dead = free_udp_port()
        self.dev.running.radius_groups["erp"].auth_servers = [["127.0.0.1", dead], ["127.0.0.1", self.rport]]
        res = await self.mgr.login("plano300@erp", "s")
        self.assertTrue(res["ok"], res)
        self.assertEqual(self.mgr.server_status("127.0.0.1", dead), "down")
        out, _ = await self.cli().handle("display radius-server configuration group erp")
        self.assertRegex(out, rf"127.0.0.1:{dead} weight 0\s+\[state: down\]")
        self.assertTrue(any(e["event"] == "radius-server-down" for e in self.dev.events))
        # o servidor morto vai para o fim da fila: o próximo login não espera o timeout
        await self.mgr.logout(self.dev.find_sessions(username="plano300@erp")[0])
        t0 = time.time()
        await self.mgr.login("plano300@erp", "s")
        self.assertLess(time.time() - t0, 0.25)

    async def test_radius_outage_scenario_and_fail_record(self):
        await self.mgr.scenario_radius_outage(0.2)
        res = await self.mgr.login("plano300@erp", "s")
        self.assertEqual(res["code"], "radius-timeout")
        out, _ = await self.cli().handle("display aaa online-fail-record username plano300@erp")
        self.assertIn("RADIUS server no response", out)
        await asyncio.sleep(0.3)
        self.assertFalse(self.dev.faults["radius_down"])
        self.assertTrue((await self.mgr.login("plano300@erp", "s"))["ok"])

    async def test_accounting_does_not_block_login(self):
        self.dev.running.radius_groups["erp"].acct_servers = [["127.0.0.1", free_udp_port()]]
        self.st["radius_timeout"] = 1
        t0 = time.time()
        res = await self.mgr.login("plano300@erp", "s")
        self.assertTrue(res["ok"])
        self.assertLess(time.time() - t0, 0.2)

    async def test_test_aaa(self):
        c = self.cli()
        out, _ = await c.handle("test-aaa plano300@erp s radius-template erp")
        self.assertIn("Account test succeed", out)
        self.assertIn("PLANO-300M", out)
        out, _ = await c.handle("test-aaa plano300@erp errada radius-template erp")
        self.assertIn("Account test failed", out)


class CoaTests(Base):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        loop = asyncio.get_running_loop()
        self.coa_t, _ = await loop.create_datagram_endpoint(
            lambda: R.DynAuthServer(SECRET, self.mgr.dyn_auth, self.dev.log, self.dev.coa_stats),
            local_addr=("127.0.0.1", 0))
        self.port = self.coa_t.get_extra_info("sockname")[1]

    async def asyncTearDown(self):
        self.coa_t.close()
        await super().asyncTearDown()

    async def send(self, code, attrs, with_ma=False, bad_ma=False):
        s = SECRET.encode()
        ident = R.next_ident()
        ab = R.encode_attrs(attrs)
        if with_ma:
            ab += struct.pack("!BB", R.MESSAGE_AUTHENTICATOR, 18) + b"\x00" * 16
            pkt = R.build(code, ident, b"\x00" * 16, ab)
            mac = hmac.new(s, pkt, hashlib.md5).digest()
            if bad_ma:
                mac = b"\x01" * 16
            ab = ab[:-16] + mac
        pkt = R.build(code, ident, R.request_authenticator(code, ident, ab, s), ab)
        resp = await R.send(("127.0.0.1", self.port), pkt, timeout=0.5, retries=0)
        return None if resp is None else resp[0]

    async def test_coa_qos_profile_and_message_authenticator(self):
        await self.mgr.login("teste@isp1", "Huawei@123")
        code = await self.send(R.COA_REQUEST, [(R.USER_NAME, "teste@isp1"),
                                               (R.VSA, (R.HUAWEI, R.HW_QOS_PROFILE_NAME, "BLOQUEIO"))], with_ma=True)
        self.assertEqual(code, R.COA_ACK)
        s = self.dev.find_sessions(username="teste@isp1")[0]
        self.assertEqual((s.qos_profile, s.down_cir_kbps), ("BLOQUEIO", 512))
        self.assertIsNone(await self.send(R.COA_REQUEST, [(R.USER_NAME, "teste@isp1")], with_ma=True, bad_ma=True))
        self.assertEqual(self.dev.coa_stats.get("bad_message_authenticator"), 1)
        code = await self.send(R.COA_REQUEST, [(R.USER_NAME, "teste@isp1"),
                                               (R.VSA, (R.HUAWEI, R.HW_QOS_PROFILE_NAME, "NAO-EXISTE"))])
        self.assertEqual(code, R.COA_NAK)

    async def test_dm_by_calling_station_id(self):
        await self.mgr.login("teste@isp1", "Huawei@123", mac="00:11:22:33:44:55")
        code = await self.send(R.DISCONNECT_REQUEST, [(R.CALLING_STATION_ID, "0011-2233-4455")])
        self.assertEqual(code, R.DISCONNECT_ACK)
        out, _ = await self.cli().handle("display aaa offline-record")
        self.assertIn("Radius DM request", out)


class BehaviourTests(Base):
    async def test_idle_cut_and_offline_record(self):
        s = (await self.mgr.login("teste@isp1", "Huawei@123"))["session"]
        sess = self.dev.sessions[s["user_id"]]
        sess.traffic_profile, sess.idle_timeout, sess.last_activity = "idle", 10, time.time() - 20
        await self.mgr.tick(1)
        self.assertEqual(self.dev.sessions, {})
        self.assertEqual(self.dev.offline_records[-1]["reason"], "Idle-cut")

    async def test_churn_reconnects(self):
        await self.mgr.login("teste@isp1", "Huawei@123")
        self.mgr.churn.update(enabled=True, drops_per_minute=6000, reconnect_delay_s=[0, 0])
        await self.mgr._churn_tick(1)
        self.assertEqual(self.dev.sessions, {})
        await asyncio.sleep(0.05)
        self.assertEqual(len(self.dev.find_sessions(username="teste@isp1")), 1)

    async def test_olt_outage(self):
        for i in range(10):
            self.dev.running.local_users[f"c{i}@isp1"] = LocalUser(f"c{i}@isp1", "x", ["ppp"])
            await self.mgr.login(f"c{i}@isp1", "x")
        res = await self.mgr.scenario_olt_outage(percent=50, reconnect_over_s=0.01)
        self.assertEqual(res["dropped"], 5)
        self.assertEqual(len(self.dev.sessions), 5)
        await asyncio.sleep(1.2)
        self.assertEqual(len(self.dev.sessions), 10)

    async def test_large_pool_allocation_is_fast(self):
        p = self.dev.running.pools["pool1"]
        p.sections = {"0": ["10.0.0.1", "10.0.255.254"]}
        p.gateway = "10.0.0.254"
        t0 = time.time()
        for i in range(2000):
            ip = self.dev.allocate_ip("pool1")
            self.dev.used_v4[ip] = i
        self.assertLess(time.time() - t0, 1.0)
        self.assertNotIn("10.0.0.254", self.dev.used_v4)

    async def test_persist_sessions(self):
        await self.mgr.login("teste@isp1", "Huawei@123")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.json")
            self.dev.save_sessions(path, self.mgr.credentials)
            dev2 = Device(copy.deepcopy(self.st))
            creds = dev2.load_sessions(path)
            self.assertEqual(len(dev2.sessions), 1)
            self.assertIn("teste@isp1", creds)
            self.assertEqual(dev2.allocate_ip("pool1"), "100.64.0.3")


# --------------------------------------------------------------------------- transporte (Telnet char a char)
class TelnetTests(Base):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.tel = await start_telnet(self.dev, self.mgr, "127.0.0.1", 0)
        port = self.tel.sockets[0].getsockname()[1]
        self.r, self.w = await asyncio.open_connection("127.0.0.1", port)
        await self.until("Username:")
        await self.send("admin\r\n", "Password:")
        await self.send("Huawei@123\r\n", ">")

    async def asyncTearDown(self):
        self.w.close()
        self.tel.close()
        await super().asyncTearDown()

    async def until(self, *pats, timeout=3):
        buf = b""
        while True:
            buf += await asyncio.wait_for(self.r.read(4096), timeout)
            txt = buf.decode(errors="replace")
            if any(txt.rstrip().endswith(p) for p in pats):
                return txt

    async def send(self, data, *pats):
        self.w.write(data.encode())
        return await self.until(*pats)

    async def test_question_mark_and_tab(self):
        out = await self.send("display ?", "display")
        self.assertIn("access-user", out)
        self.assertIn("System version", out)
        self.assertTrue(out.rstrip().endswith("<BRAS-LAB-01>display"), out[-80:])
        out = await self.send("\x15dis\t", "display")
        self.assertIn("display", out)
        out = await self.send("ver\t", "version")
        out = await self.send("\r\n", ">")
        self.assertIn("VRP (R) software", out)
        # histórico: seta para cima repete o último comando
        out = await self.send("\x1b[A", "version")
        out = await self.send("\r\n", ">")
        self.assertIn("VRP (R) software", out)

    async def test_paging_more(self):
        for i in range(30):
            self.dev.running.local_users[f"p{i}@isp1"] = LocalUser(f"p{i}@isp1", "x", ["ppp"])
            await self.mgr.login(f"p{i}@isp1", "x")
        out = await self.send("display access-user\r\n", "---- More ----")
        self.assertNotIn("Total users", out)
        out = await self.send(" ", ">", "---- More ----")
        while "---- More ----" in out[-20:]:
            out = await self.send(" ", ">", "---- More ----")
        self.assertIn("Total users", out)
        out = await self.send("screen-length 0 temporary\r\n", ">")
        out = await self.send("display access-user\r\n", ">")
        self.assertNotIn("---- More ----", out)
        self.assertIn("Total users", out)


# --------------------------------------------------------------------------- SNMP, syslog, instâncias
class IntegrationTests(Base):
    async def test_snmp_get_and_walk(self):
        cfg = dict(self.st["snmp"], enabled=True)
        loop = asyncio.get_running_loop()
        t, _ = await loop.create_datagram_endpoint(lambda: S.SnmpAgent(self.dev, cfg), local_addr=("127.0.0.1", 0))
        port = t.get_extra_info("sockname")[1]
        await self.mgr.login("teste@isp1", "Huawei@123")

        async def query(tag, oid, community="public"):
            req = S.message(community, tag, 7, 0, 0, S.varbind(oid, S.tlv(S.NULL, b"")))
            fut = loop.create_future()

            class P(asyncio.DatagramProtocol):
                def datagram_received(self, data, addr):
                    fut.set_result(data)
            ct, _ = await loop.create_datagram_endpoint(P, remote_addr=("127.0.0.1", port))
            ct.sendto(req)
            try:
                data = await asyncio.wait_for(fut, 1)
            finally:
                ct.close()
            _t, msg, _ = S.dec(data)
            pdu = S.dec_seq(S.dec_seq(msg)[2][1])
            vb = S.dec_seq(S.dec_seq(pdu[3][1])[0][1])
            return S.dec_oid(vb[0][1]), vb[1]
        try:
            oid, (tag, val) = await query(S.GET, "1.3.6.1.2.1.1.5.0")
            self.assertEqual(val, b"BRAS-LAB-01")
            oid, (tag, val) = await query(S.GETNEXT, "1.3.6.1.2.1.1.5")
            self.assertEqual(oid, "1.3.6.1.2.1.1.5.0")
            oid, (tag, val) = await query(S.GET, cfg["custom_oids"]["online_users"])
            self.assertEqual((tag, int.from_bytes(val, "big")), (S.GAUGE32, 1))
            with self.assertRaises(asyncio.TimeoutError):
                await query(S.GET, "1.3.6.1.2.1.1.5.0", community="errada")
        finally:
            t.close()

    async def test_syslog(self):
        loop = asyncio.get_running_loop()
        t, sink = await loop.create_datagram_endpoint(UdpSink, local_addr=("127.0.0.1", 0))
        await Syslog(self.dev, "127.0.0.1", t.get_extra_info("sockname")[1]).start()
        await self.mgr.login("teste@isp1", "Huawei@123")
        await asyncio.sleep(0.05)
        t.close()
        self.assertTrue(any(b"%%01AAA/6/USER_ONLINE" in p and b"teste@isp1" in p for p in sink.packets))

    async def test_instances(self):
        st = load_settings()
        st["instances"] = [{"ports": {"ssh": 2222}, "initial_config": {"sysname": "BRAS-A"}},
                           {"ports": {"ssh": 3222, "telnet": 3323}, "coa": {"port": 4799}, "nas_ip": "10.0.0.2",
                            "initial_config": {"sysname": "BRAS-B"}}]
        insts = build_instances(st, "sim_state.json")
        self.assertEqual([i[1] for i in insts], ["sim_state_BRAS-A.json", "sim_state_BRAS-B.json"])
        b = insts[1][0]
        self.assertEqual((b["ports"]["telnet"], b["coa"]["port"], b["nas_ip"]), (3323, 4799, "10.0.0.2"))
        self.assertIn("pool1", b["initial_config"]["pools"])


if __name__ == "__main__":
    unittest.main()
