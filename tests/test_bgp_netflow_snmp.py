"""Testes de BGP (dois simuladores fazendo peering entre si), NetFlow (v5/v9/IPFIX decodificados por um
coletor de teste) e SNMP (ifTable/ifXTable com tráfego, GETBULK, v1, BGP4-MIB e traps).

Rodar:  python -m unittest -v tests.test_bgp_netflow_snmp
"""
import asyncio
import copy
import ipaddress
import json
import os
import socket
import struct
import time
import unittest

from huawei_sim import netflow as NF
from huawei_sim import snmp as S
from huawei_sim.bgp import BgpSpeaker
from huawei_sim.cli import CliSession
from huawei_sim.netflow import NetFlowExporter
from huawei_sim.state import Device
from huawei_sim.subscribers import SubscriberManager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_settings():
    with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
        return json.load(f)


def free_tcp_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Sink(asyncio.DatagramProtocol):
    def __init__(self):
        self.packets = []

    def datagram_received(self, data, addr):
        self.packets.append(data)


async def wait_for(cond, timeout=6.0):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        await asyncio.sleep(0.05)
    return cond()


async def run(cli, *cmds):
    out = ""
    for cmd in cmds:
        out, _ = await cli.handle(cmd)
    return out


# --------------------------------------------------------------------------- BGP
class BgpTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        port = free_tcp_port()
        st = load_settings()
        # A: AS 65000, só passivo (escuta na porta de teste)
        a = copy.deepcopy(st)
        a["initial_config"]["bgp"].update({"peers": {"127.0.0.1": {"as": 65001, "listen_only": True,
                                                                   "afs": ["ipv4", "ipv6"]}}})
        a["initial_config"]["bgp"]["ipv4"]["networks"] = ["203.0.113.0/24"]
        # como no VRP, o 'network' só anuncia o que existe na tabela: rotas NULL0 seguram os blocos
        a["initial_config"]["static_routes"] = [{"prefix": "203.0.113.0/24", "nh": "NULL0", "description": ""}]
        # B: AS 65001, só ativo (conecta na porta do A)
        b = copy.deepcopy(st)
        b["initial_config"]["sysname"] = "BRAS-B"
        b["initial_config"]["bgp"] = {"asn": 65001, "router_id": "10.255.255.2",
                                      "peers": {"127.0.0.1": {"as": 65000, "afs": ["ipv4", "ipv6"]}},
                                      "ipv4": {"networks": ["198.51.100.0/24"], "import": []},
                                      "ipv6": {"networks": ["2001:db8:beef::/48"], "import": []}}
        b["initial_config"]["static_routes"] = [
            {"prefix": p, "nh": "NULL0", "description": ""} for p in ("198.51.100.0/24", "192.0.2.0/24",
                                                                    "2001:db8:beef::/48")]
        self.da, self.db = Device(a), Device(b)
        self.ma, self.mb = SubscriberManager(self.da), SubscriberManager(self.db)
        self.sa = await BgpSpeaker(self.da, {"listen_port": port, "connect_port": 0}).start("127.0.0.1")
        self.sb = await BgpSpeaker(self.db, {"listen_port": 0, "connect_port": port,
                                             "connect_retry_s": 0.2}).start("127.0.0.1")

    async def asyncTearDown(self):
        await self.sa.stop()
        await self.sb.stop()
        await asyncio.sleep(0.05)

    def pa(self):
        return self.sa.peers["127.0.0.1"]

    def pb(self):
        return self.sb.peers["127.0.0.1"]

    async def established(self):
        ok = await wait_for(lambda: self.pa().state == "Established" and self.pb().state == "Established")
        self.assertTrue(ok, f"A={self.pa().state} B={self.pb().state} erro={self.pa().last_error_text}")

    async def test_session_and_route_exchange(self):
        await self.established()
        # A anuncia o pool (import-route unr) e o network; B recebe com AS-path 65000
        self.assertTrue(await wait_for(lambda: "100.64.0.0/22" in self.pb().adj_in["ipv4"]))
        r = self.pb().adj_in["ipv4"]["100.64.0.0/22"]
        self.assertEqual((r["path"], r["origin"], r["next_hop"]), ("65000", 2, "127.0.0.1"))
        self.assertEqual(self.pb().adj_in["ipv4"]["203.0.113.0/24"]["origin"], 0)
        # IPv6 via MP-BGP: prefixos ND/PD do BRAS (unr) chegam no B
        self.assertTrue(await wait_for(lambda: "2001:db8:100::/48" in self.pb().adj_in["ipv6"]))
        self.assertIn("2001:db8:8000::/40", self.pb().adj_in["ipv6"])
        # B anuncia para A; lookup de longest match devolve o AS de origem (usado pelo NetFlow)
        self.assertTrue(await wait_for(lambda: "198.51.100.0/24" in self.pa().adj_in["ipv4"]))
        self.assertIn("2001:db8:beef::/48", self.pa().adj_in["ipv6"])
        self.sa._lpm_built = 0
        prefix, attrs = self.sa.lookup("198.51.100.77")
        self.assertEqual((prefix, attrs["origin_as"]), ("198.51.100.0/24", 65001))
        self.assertIsNone(self.sa.lookup("192.0.2.1"))

        cli = CliSession(self.da, self.ma)
        out = await run(cli, "display bgp peer")
        self.assertRegex(out, r"127\.0\.0\.1\s+4\s+65001\s+\d+\s+\d+\s+0\s+\S+\s+Established\s+1")
        out = await run(cli, "display bgp routing-table")
        self.assertRegex(out, r"\*>\s+198\.51\.100\.0/24\s+127\.0\.0\.1\s+.*65001 i")
        self.assertRegex(out, r"\*>\s+100\.64\.0\.0/22\s+0\.0\.0\.0\s+.*\?")
        out = await run(cli, "display bgp routing-table peer 127.0.0.1 advertised-routes")
        self.assertIn("203.0.113.0/24", out)
        self.assertNotIn("198.51.100.0/24", out)
        out = await run(cli, "display bgp peer 127.0.0.1 verbose")
        self.assertIn("BGP current state: Established", out)
        self.assertIn("4-byte-as", out)
        out = await run(CliSession(self.db, self.mb), "display bgp ipv6 routing-table")
        self.assertIn("Network  : 2001:DB8:100::", out)

    async def test_as_loop_discarded(self):
        """Rota com o próprio AS no AS_PATH é descartada (o VRP faz isso); vale como retirada implícita."""
        import socket as _s, struct as _st, types
        from huawei_sim.bgp import attribute, enc_as_path, enc_prefix
        peer = self.sa.peers["127.0.0.1"]
        conn = types.SimpleNamespace(as4=True)

        def update(path):
            attrs = (attribute(0x40, 1, b"\x00") + attribute(0x40, 2, enc_as_path(path, True))
                     + attribute(0x40, 3, _s.inet_aton("127.0.0.1")))
            return _st.pack("!H", 0) + _st.pack("!H", len(attrs)) + attrs + enc_prefix("192.0.2.0/24")

        peer._process_update(conn, update([65001]))
        self.assertIn("192.0.2.0/24", peer.adj_in["ipv4"])
        peer._process_update(conn, update([65001, 65000]))      # 65000 = AS do próprio A
        self.assertNotIn("192.0.2.0/24", peer.adj_in["ipv4"])
        self.assertEqual(peer.loop_dropped, 1)

    async def test_network_needs_exact_route_in_table(self):
        await self.established()
        self.assertTrue(await wait_for(lambda: "198.51.100.0/24" in self.pa().adj_in["ipv4"]))
        cli = CliSession(self.db, self.mb)
        # 10.255.255.2/32 não existe no B (a LoopBack0 dele é 10.255.255.1/32): não pode ser anunciado
        await run(cli, "system-view", "bgp 65001", "ipv4-family unicast", "network 10.255.255.1 255.255.255.0",
                  "network 10.255.255.1 32", "commit")
        self.assertTrue(await wait_for(lambda: "10.255.255.1/32" in self.pa().adj_in["ipv4"]))
        self.assertNotIn("10.255.255.0/24", self.pa().adj_in["ipv4"])
        out = await run(cli, "display bgp routing-table")
        self.assertNotIn("10.255.255.0/24", out)

    async def test_learned_routes_go_to_kernel(self):
        from huawei_sim.hostnet import HostNet
        cmds = []

        def rec(cmd):
            cmds.append(" ".join(cmd))
            return 0, ""
        hn = HostNet(self.da, {"GigabitEthernet0/0/0": "eth0"}, runner=rec, exists=lambda n: True,
                     read_mac=lambda n: "", unique_mac=False)
        await self.established()
        self.assertTrue(await wait_for(lambda: "198.51.100.0/24" in self.pa().adj_in["ipv4"]))
        hn.apply_bgp_routes()
        self.assertIn("ip -4 route replace 198.51.100.0/24 via 127.0.0.1 proto bgp metric 255", cmds)
        self.assertNotIn("203.0.113.0/24", " ".join(c for c in cmds if "proto bgp" in c))   # rota local não
        await run(CliSession(self.db, self.mb), "system-view", "bgp 65001", "ipv4-family unicast",
                  "undo network 198.51.100.0 24", "commit")
        self.assertTrue(await wait_for(lambda: "198.51.100.0/24" not in self.pa().adj_in["ipv4"]))
        hn.apply_bgp_routes()
        self.assertIn("ip -4 route del 198.51.100.0/24 proto bgp metric 255", cmds)
        self.da.listeners.remove(hn._on_event) if hn._on_event in self.da.listeners else None
        self.da.hostnet = None

    async def test_withdraw_on_commit_and_reset(self):
        await self.established()
        self.assertTrue(await wait_for(lambda: "198.51.100.0/24" in self.pa().adj_in["ipv4"]))
        cli = CliSession(self.db, self.mb)
        out = await run(cli, "system-view", "bgp 65001", "ipv4-family unicast", "undo network 198.51.100.0 24",
                        "network 192.0.2.0 255.255.255.0", "commit")
        self.assertEqual(out, "")
        self.assertTrue(await wait_for(lambda: "198.51.100.0/24" not in self.pa().adj_in["ipv4"]
                                       and "192.0.2.0/24" in self.pa().adj_in["ipv4"]))
        # reset bgp all no A: cai e o B reconecta
        ups = self.pa().up_count
        out = await run(CliSession(self.da, self.ma), "reset bgp all")
        self.assertEqual(out, "")
        self.assertTrue(await wait_for(lambda: self.pa().up_count > ups and self.pa().state == "Established"))
        events = [e["event"] for e in self.da.events]
        self.assertIn("bgp-backward-transition", events)

    async def test_bad_peer_as_and_ignore(self):
        await self.established()
        cli = CliSession(self.db, self.mb)
        await run(cli, "system-view", "bgp 65001", "peer 127.0.0.1 as-number 65009", "commit")
        ok = await wait_for(lambda: "OPEN Message Error (2/2)" in self.pb().last_error_text)
        self.assertTrue(ok, self.pb().last_error_text)
        self.assertNotEqual(self.pb().state, "Established")
        await run(cli, "peer 127.0.0.1 as-number 65000", "commit")
        await self.established()
        await run(cli, "peer 127.0.0.1 ignore", "commit")
        self.assertTrue(await wait_for(lambda: self.pa().state != "Established"))
        out = await run(cli, "display bgp peer")
        self.assertIn("Idle(Admin)", out)
        self.assertIn(" peer 127.0.0.1 ignore", self.db.running.render("bgp"))

    async def test_snmp_bgp4_mib(self):
        await self.established()
        agent = S.SnmpAgent(self.da, {"community": "public"})
        mib = agent.mib()
        self.assertEqual(mib[f"{S.BGP_PEER}.2.127.0.0.1"], ("int", 6))
        self.assertEqual(mib[f"{S.BGP_PEER}.9.127.0.0.1"], ("int", 65001))
        self.assertEqual(mib["1.3.6.1.2.1.15.2.0"], ("int", 65000))
        self.assertEqual(mib["1.3.6.1.2.1.15.4.0"], ("ip", "10.255.255.1"))


class BgpCliTests(unittest.IsolatedAsyncioTestCase):
    async def test_config_render_and_validation(self):
        dev = Device(load_settings())
        cli = CliSession(dev, SubscriberManager(dev))
        out = await run(cli, "system-view", "bgp 65010")
        self.assertIn("already exists", out)
        out = await run(cli, "bgp 65000")
        self.assertEqual(cli.prompt(), "[~BRAS-LAB-01-bgp]")       # entrar no bgp que já existe não altera nada
        await run(cli, "peer 192.0.2.1 as-number 65100", "peer 192.0.2.1 description UPSTREAM-A",
                  "peer 192.0.2.1 password cipher Segredo", "peer 2001:db8::1 as-number 65100",
                  "timer keepalive 30 hold 90", "ipv4-family unicast", "network 100.64.0.0 22",
                  "import-route direct")
        self.assertEqual(cli.prompt(), "[*BRAS-LAB-01-bgp-af-ipv4]")
        out = await run(cli, "quit", "timer keepalive 60 hold 90")
        self.assertIn("three times", out)
        out = await run(cli, "peer 198.51.100.1 description x")
        self.assertIn("does not exist", out)
        await run(cli, "commit")
        cfg = dev.running.render("bgp")
        for line in ("bgp 65000", " peer 192.0.2.1 as-number 65100", " peer 192.0.2.1 description UPSTREAM-A",
                     " timer keepalive 30 hold 90", "  network 100.64.0.0 255.255.252.0", "  import-route direct",
                     "  peer 192.0.2.1 enable", " ipv6-family unicast", "  peer 2001:db8::1 enable"):
            self.assertIn(line, cfg)
        self.assertNotIn("Segredo", cfg)
        out = await run(cli, "display bgp peer")
        self.assertIn("Total number of peers : 1", out)
        out = await run(cli, "undo bgp", "commit", "display bgp peer")
        self.assertEqual(out, "Info: BGP is not configured.")


# --------------------------------------------------------------------------- NetFlow
def parse_v9(pkt):
    ver, count, _up, _secs, seq, _src = struct.unpack("!HHIIII", pkt[:20])
    return ver, count, seq, _flowsets(pkt[20:])


def parse_ipfix(pkt):
    ver, length, _t, seq, _dom = struct.unpack("!HHIII", pkt[:16])
    assert length == len(pkt)
    return ver, seq, _flowsets(pkt[16:])


def _flowsets(data):
    out, i = [], 0
    while i < len(data):
        fid, ln = struct.unpack("!HH", data[i:i + 4])
        out.append((fid, data[i + 4:i + ln]))
        i += ln
    return out


def decode_records(version, ver, body):
    fmt = NF.FMT[(version, ver)]
    n = len(body) // fmt.size
    return [fmt.unpack(body[k * fmt.size:(k + 1) * fmt.size]) for k in range(n)]


class NetFlowTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dev = Device(load_settings())
        self.mgr = SubscriberManager(self.dev)
        loop = asyncio.get_running_loop()
        self.t, self.sink = await loop.create_datagram_endpoint(Sink, local_addr=("127.0.0.1", 0))
        self.port = self.t.get_extra_info("sockname")[1]
        self.exp = NetFlowExporter(self.dev, {"flows_per_session": [3, 3], "ipv6_share": 0.5})
        await self.exp._ensure_transport()
        for i in range(3):
            res = await self.mgr.login("teste@isp1", "Huawei@123", mac=f"00:e0:fc:00:00:0{i}")
            self.assertTrue(res["ok"], res)
            if i == 0:
                self.dev.settings["max_sessions_per_user"] = 5
        for s in self.dev.sessions.values():
            s.traffic_profile = "heavy"

    async def asyncTearDown(self):
        self.t.close()
        if self.exp.transport:
            self.exp.transport.close()
        await self.mgr.drain()

    async def export(self, version):
        self.dev.running.netstream.update({"version": version, "hosts": [["127.0.0.1", self.port]]})
        await self.mgr.tick(5)
        self.exp.flush(force=True)
        await asyncio.sleep(0.1)
        return self.sink.packets

    async def test_v9_templates_and_records(self):
        pkts = await self.export("9")
        self.assertTrue(pkts)
        templates, records = {}, {4: [], 6: []}
        for pkt in pkts:
            ver, count, _seq, sets = parse_v9(pkt)
            self.assertEqual(ver, 9)
            n = 0
            for fid, body in sets:
                if fid == 0:
                    i = 0
                    while i + 4 <= len(body):
                        tid, fc = struct.unpack("!HH", body[i:i + 4])
                        templates[tid] = [struct.unpack("!HH", body[i + 4 + 4 * k:i + 8 + 4 * k]) for k in range(fc)]
                        i += 4 + 4 * fc
                        n += 1
                elif fid in (256, 257):
                    recs = decode_records(9, 4 if fid == 256 else 6, body)
                    records[4 if fid == 256 else 6] += recs
                    n += len(recs)
            self.assertEqual(count, n)
        self.assertEqual(templates[256], NF.TPL[(9, 4)])
        self.assertEqual(templates[257], NF.TPL[(9, 6)])
        ips = {s.ip for s in self.dev.sessions.values()}
        access = self.dev.if_index("GigabitEthernet0/0/2.100")
        uplink = self.dev.if_index("GigabitEthernet0/0/1")
        up = [r for r in records[4] if socket.inet_ntoa(r[0]) in ips]
        down = [r for r in records[4] if socket.inet_ntoa(r[1]) in ips]
        self.assertTrue(up and down)
        self.assertTrue(all((r[3], r[4]) == (access, uplink) and r[18] == 1 for r in up))     # egress no uplink
        self.assertTrue(all((r[3], r[4]) == (uplink, access) and r[18] == 0 for r in down))   # ingress no uplink
        self.assertTrue(all(r[5] > 0 and r[6] > 0 for r in up + down))
        self.assertTrue(any(r[15] in (15169, 32934, 2906, 13335, 8075) for r in up))          # dst AS
        total = sum(r[5] for r in up + down if r[3] in (access, uplink))
        sess = sum(s.up_bytes + s.down_bytes for s in self.dev.sessions.values())
        v6 = sum(r[5] for r in records[6])
        self.assertEqual(total + v6, sess)       # todo byte do assinante aparece em algum fluxo
        for r in records[6]:
            self.assertEqual(ipaddress.IPv6Address(r[0]).version, 6)

    async def test_v5_and_ipfix(self):
        pkts = await self.export("5")
        ver, count, _up, _s, _ns, seq, *_ = NF.V5_HDR.unpack(pkts[0][:24])
        self.assertEqual((ver, seq), (5, 0))
        self.assertEqual(len(pkts[0]), 24 + 48 * count)
        self.sink.packets.clear()
        pkts = await self.export("ipfix")
        self.assertTrue(pkts)
        ver, seq, sets = parse_ipfix(pkts[0])
        self.assertEqual(ver, 10)
        self.assertEqual(sets[0][0], 2)                      # template set
        data = [b for fid, b in sets if fid == 256]
        if data:
            rec = decode_records(10, 4, data[0])[0]
            self.assertGreater(rec[8], 1_000_000_000_000)    # flowEndMilliseconds (epoch em ms)

    async def test_interface_gating_and_cli(self):
        self.dev.running.interfaces["GigabitEthernet0/0/1"] = ["description UPLINK"]
        pkts = await self.export("9")
        self.assertEqual(pkts, [])
        cli = CliSession(self.dev, self.mgr)
        await run(cli, "system-view", "ip netstream export version ipfix origin-as",
                  "ip netstream export host 192.0.2.10 2055", "ip netstream timeout active 2",
                  "ip netstream sampler fix-packets 100 inbound",
                  "interface GigabitEthernet0/0/2.100", "ip netstream inbound", "commit")
        ns = self.dev.running.netstream
        self.assertEqual((ns["version"], ns["active_min"], ns["sampler"]), ("ipfix", 2, 100))
        self.assertIn(["192.0.2.10", 2055], ns["hosts"])
        self.assertIn("ip netstream inbound", self.dev.running.interfaces["GigabitEthernet0/0/2.100"])
        cfg = self.dev.running.render()
        self.assertIn("ip netstream export version ipfix", cfg)
        self.assertIn("ip netstream export host 192.0.2.10 2055", cfg)
        out = await run(cli, "undo ip netstream inbound", "commit", "display ip netstream statistics")
        self.assertNotIn("ip netstream inbound", self.dev.running.interfaces["GigabitEthernet0/0/2.100"])
        self.assertIn("192.0.2.10:2055", out)


# --------------------------------------------------------------------------- SNMP
class SnmpTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.st = load_settings()
        self.dev = Device(copy.deepcopy(self.st))
        self.mgr = SubscriberManager(self.dev)
        loop = asyncio.get_running_loop()
        self.agent = S.SnmpAgent(self.dev, self.st["snmp"])
        self.t, _ = await loop.create_datagram_endpoint(lambda: self.agent, local_addr=("127.0.0.1", 0))
        self.port = self.t.get_extra_info("sockname")[1]

    async def asyncTearDown(self):
        self.t.close()
        await self.mgr.drain()

    async def request(self, tag, oids, version=S.V2C, non_rep=0, reps=0):
        loop = asyncio.get_running_loop()
        vbs = b"".join(S.varbind(o, S.tlv(S.NULL, b"")) for o in oids)
        if tag == S.GETBULK:
            pdu = S.tlv(tag, S.enc_int(9) + S.enc_int(non_rep) + S.enc_int(reps) + S.tlv(S.SEQUENCE, vbs))
            req = S.tlv(S.SEQUENCE, S.enc_int(version) + S.tlv(S.OCTET_STRING, b"public") + pdu)
        else:
            req = S.message("public", tag, 9, 0, 0, vbs, version)
        fut = loop.create_future()

        class P(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                fut.set_result(data)
        ct, _ = await loop.create_datagram_endpoint(P, remote_addr=("127.0.0.1", self.port))
        ct.sendto(req)
        try:
            data = await asyncio.wait_for(fut, 1)
        finally:
            ct.close()
        _t, msg, _ = S.dec(data)
        items = S.dec_seq(msg)
        pdu = S.dec_seq(items[2][1])
        err = int.from_bytes(pdu[1][1], "big")
        vbs = [S.dec_seq(vb) for _t, vb in S.dec_seq(pdu[3][1])]
        return err, [(S.dec_oid(v[0][1]), v[1][0], v[1][1]) for v in vbs]

    async def test_interface_counters_follow_traffic(self):
        await self.mgr.login("teste@isp1", "Huawei@123")
        s = next(iter(self.dev.sessions.values()))
        s.traffic_profile = "heavy"
        await self.mgr.tick(5)
        up = self.dev.if_index("GigabitEthernet0/0/1")
        acc = self.dev.if_index("GigabitEthernet0/0/2.100")
        _e, vbs = await self.request(S.GET, [f"1.3.6.1.2.1.31.1.1.1.6.{up}", f"1.3.6.1.2.1.31.1.1.1.10.{up}",
                                             f"1.3.6.1.2.1.31.1.1.1.6.{acc}", f"1.3.6.1.2.1.2.2.1.2.{up}",
                                             f"1.3.6.1.2.1.31.1.1.1.15.{up}"])
        vals = [int.from_bytes(v[2], "big") for v in vbs[:3]]
        self.assertEqual(vbs[0][1], S.COUNTER64)
        self.assertEqual(vals, [s.down_bytes, s.up_bytes, s.up_bytes])      # uplink in = download
        self.assertGreater(vals[0], 0)
        self.assertEqual(vbs[3][2], b"GigabitEthernet0/0/1")
        self.assertEqual(int.from_bytes(vbs[4][2], "big"), 1000)            # ifHighSpeed (Mbps)

    async def test_getbulk_interleaves_columns(self):
        err, vbs = await self.request(S.GETBULK, ["1.3.6.1.2.1.1.5", "1.3.6.1.2.1.2.2.1.2", "1.3.6.1.2.1.2.2.1.8"],
                                      non_rep=1, reps=3)
        self.assertEqual(err, 0)
        oids = [v[0] for v in vbs]
        self.assertEqual(oids, ["1.3.6.1.2.1.1.5.0",
                                "1.3.6.1.2.1.2.2.1.2.1", "1.3.6.1.2.1.2.2.1.8.1",
                                "1.3.6.1.2.1.2.2.1.2.2", "1.3.6.1.2.1.2.2.1.8.2",
                                "1.3.6.1.2.1.2.2.1.2.3", "1.3.6.1.2.1.2.2.1.8.3"])

    async def test_walk_whole_mib_v2c_and_v1(self):
        for version in (S.V2C, S.V1):
            oid, seen = "1.3.6.1", []
            while True:
                err, vbs = await self.request(S.GETNEXT, [oid], version)
                if err or vbs[0][1] == S.END_OF_MIB:
                    break
                oid = vbs[0][0]
                self.assertNotIn(oid, seen)
                seen.append(oid)
                if version == S.V1:
                    self.assertNotEqual(vbs[0][1], S.COUNTER64)
            self.assertIn("1.3.6.1.2.1.1.5.0", seen)
            self.assertIn("1.3.6.1.4.1.2011.5.25.31.1.1.1.1.5.16842753", seen)     # hwEntityCpuUsage
            self.assertTrue(any(o.startswith("1.3.6.1.2.1.4.20.1.2.192.168.36.1") for o in seen))
            self.assertEqual(S.V1 == version, not any(o.startswith("1.3.6.1.2.1.31.1.1.1.6.") for o in seen))
        err, _ = await self.request(S.GET, ["1.3.6.1.2.1.31.1.1.1.6.1"], S.V1)
        self.assertEqual(err, S.ERR_NO_SUCH_NAME)
        err, _ = await self.request(S.SET, ["1.3.6.1.2.1.1.5.0"])
        self.assertEqual(err, S.ERR_NO_ACCESS)                 # community read não escreve

    async def test_link_traps_on_shutdown(self):
        loop = asyncio.get_running_loop()
        t, sink = await loop.create_datagram_endpoint(Sink, local_addr=("127.0.0.1", 0))
        traps = await S.TrapSender(self.dev, self.st["snmp"]).start()
        try:
            cli = CliSession(self.dev, self.mgr)
            port = t.get_extra_info("sockname")[1]
            await run(cli, "system-view", "snmp-agent target-host trap address udp-domain 127.0.0.1 "
                      f"udp-port {port} params securityname cipher public v2c", "snmp-agent trap enable", "commit")
            await run(cli, "interface GigabitEthernet0/0/3", "shutdown", "commit")
            await run(cli, "undo shutdown", "commit")
            await asyncio.sleep(0.1)
            kinds = []
            for pkt in sink.packets:
                _t, msg, _ = S.dec(pkt)
                pdu = S.dec_seq(S.dec_seq(msg)[2][1])
                vbs = [S.dec_seq(vb) for _t, vb in S.dec_seq(pdu[3][1])]
                kinds.append(S.dec_oid(vbs[1][1][1]))
            self.assertEqual(kinds, ["1.3.6.1.6.3.1.1.5.3", "1.3.6.1.6.3.1.1.5.4"])
        finally:
            traps.close()
            t.close()


if __name__ == "__main__":
    unittest.main()
