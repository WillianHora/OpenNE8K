"""Atributos do RADIUS aplicados a um cliente PPPoE real (banda, IP, pool) e CoA/DM como no NE8000:
só aceito do IP em 'radius-server authorization', no destination-port configurado."""
import asyncio
import copy
import hashlib
import os
import struct
import tempfile
import unittest

from huawei_sim import pppoe as P
from huawei_sim import radius as R
from huawei_sim.__main__ import Instance
from huawei_sim.cli import CliSession
from tests.test_pppoe import MAP, Client, FakeIO, Recorder, ipv4_packet, load_settings


def vsa(sub, value):
    return (R.VSA, (R.HUAWEI, sub, value))


class FakeRadiusErp(asyncio.DatagramProtocol):
    """RADIUS que responde como o ERP (radgroupreply): taxas Huawei em bit/s, Framed-Pool/Framed-IP."""
    secret = b"Huawei@123"
    replies = {
        # plano 50M/100M com rajada: Input = upload, Output = download
        "plano@erp": [vsa(R.HW_INPUT_AVG_RATE, 1_000_000), vsa(R.HW_OUTPUT_AVG_RATE, 2_000_000)],
        "fixo@erp": [(R.FRAMED_IP_ADDRESS, "100.64.3.200")],
        "pool@erp": [(R.FRAMED_POOL, "pool2")],
        "perfil@erp": [vsa(R.HW_QOS_PROFILE_NAME, "PLANO-LAB")],
    }

    def connection_made(self, t):
        self.t = t

    def datagram_received(self, data, addr):
        code, ident = data[0], data[1]
        auth, attrs = data[4:20], R.decode_attrs(data[20:])
        if code == R.ACCOUNTING_REQUEST:
            hdr = bytes([R.ACCOUNTING_RESPONSE, ident]) + struct.pack("!H", 20)
            self.t.sendto(hdr + hashlib.md5(hdr + auth + self.secret).digest(), addr)
            return
        user = R.get(attrs, R.USER_NAME)
        ok = user in self.replies
        out = R.encode_attrs(self.replies[user] if ok else [(R.REPLY_MESSAGE, "nao existe")])
        rc = R.ACCESS_ACCEPT if ok else R.ACCESS_REJECT
        hdr = bytes([rc, ident]) + struct.pack("!H", 20 + len(out))
        self.t.sendto(hdr + hashlib.md5(hdr + auth + out + self.secret).digest() + out, addr)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class RadiusQosCoaTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        st = load_settings()
        loop = asyncio.get_running_loop()
        self.rad_t, _ = await loop.create_datagram_endpoint(FakeRadiusErp, local_addr=("127.0.0.1", 0))
        rport = self.rad_t.get_extra_info("sockname")[1]
        g = st["initial_config"]["radius_groups"]["erp"]
        g["auth_servers"], g["acct_servers"] = [["127.0.0.1", rport]], [["127.0.0.1", rport]]
        st["radius_timeout"], st["radius_retries"] = 1, 0
        st["coa"] = {"enabled": True, "port": 0}
        self.tmp = tempfile.TemporaryDirectory()
        self.inst = Instance(copy.deepcopy(st), os.path.join(self.tmp.name, "s.json"))
        self.dev, self.mgr = self.inst.dev, self.inst.mgr
        self.io = FakeIO()
        self.srv = await P.PppoeServer(self.dev, self.mgr, MAP, io=self.io, runner=Recorder()).start()
        self.clock = Clock()
        self.srv.clock = self.clock
        # escuta de CoA do jeito que o Instance sobe (porta base = a que o SO der)
        self.inst.coa_listen, self.inst.coa_base_port = "127.0.0.1", 0
        t, _ = await loop.create_datagram_endpoint(
            lambda: R.DynAuthServer(self.inst.coa_secret, self.mgr.dyn_auth, self.dev.log, self.dev.coa_stats),
            local_addr=("127.0.0.1", 0))
        self.coa_t = t
        self.coa_port = t.get_extra_info("sockname")[1]
        self.inst.coa_base_port = self.coa_port
        self.cli = CliSession(self.dev, self.mgr)

    async def asyncTearDown(self):
        self.srv.stop()
        self.coa_t.close()
        await self.mgr.drain()
        self.rad_t.close()
        self.tmp.cleanup()

    async def cmd(self, *cmds):
        out = ""
        for c in cmds:
            out, _ = await self.cli.handle(c)
        return out

    async def coa(self, code, secret, attrs, port=None):
        ident = R.next_ident()
        ab = R.encode_attrs(attrs)
        pkt = R.build(code, ident, R.request_authenticator(code, ident, ab, secret.encode()), ab)
        resp = await R.send(("127.0.0.1", port or self.coa_port), pkt, timeout=0.4, retries=0)
        if resp is None:
            return None, []
        data = resp[0] if isinstance(resp, tuple) else resp
        return data[0], R.decode_attrs(data[20:])

    def pump_up(self, c, n, size=1000):
        """n pacotes do assinante para a rede no mesmo instante; devolve quantos passaram."""
        before = len(self.io.tun)
        for _ in range(n):
            c.ppp(P.PPP_IP, ipv4_packet(c.ip, "8.8.8.8", b"x" * (size - 20)))
        return len(self.io.tun) - before

    def pump_down(self, c, n, size=1000):
        before = len(c.data)
        for _ in range(n):
            self.srv.on_tun(ipv4_packet("8.8.8.8", c.ip, b"y" * (size - 20)))
        c.handle()
        return len(c.data) - before

    async def test_rates_from_radius_limit_real_traffic_and_coa_changes_plan(self):
        c = Client(self.srv, self.io, "plano@erp", "x", mac="02:00:00:00:00:21", auth="pap")
        self.assertTrue(await c.dial(self.mgr))
        s = self.dev.find_sessions(username="plano@erp")[0]
        self.assertEqual((s.up_cir_kbps, s.down_cir_kbps), (1000, 2000))
        out = await self.cmd("display access-user username plano@erp verbose")
        self.assertIn("Up committed information rate    : 1000(kbps)", out)
        self.assertIn("Down committed information rate  : 2000(kbps)", out)
        # balde de 1 Mbit/s = 125000 B/s; CBS mínimo 16000 B: 16 pacotes de 1000 B passam de uma vez
        self.assertEqual(self.pump_up(c, 50), 25)            # 200 ms de 125 kB/s = 25000 B
        self.clock.t += 1.0                                   # 1 s depois: +125000 B, limitado ao CBS
        self.assertEqual(self.pump_up(c, 50), 25)
        self.assertEqual(self.pump_down(c, 100), 50)          # 2 Mbit/s: 250 kB/s * 0,2 s = 50000 B
        p = self.srv.sessions[(c.link, c.sid)].policed
        self.assertEqual((p[0], p[2]), (50, 50))
        # o contador de accounting conta só o que passou
        self.srv.tick()
        self.assertEqual(s.up_packets, 50)

        # CoA do ERP para o Huawei: User-Name + Framed-IP-Address + um atributo por pacote
        await self.cmd("system-view", "radius-server authorization 127.0.0.1 shared-key-cipher Coa@2026", "commit")
        ident = [(R.USER_NAME, "plano@erp"), (R.FRAMED_IP_ADDRESS, c.ip)]
        code, _ = await self.coa(R.COA_REQUEST, "Coa@2026", ident + [vsa(R.HW_INPUT_AVG_RATE, 4_000_000)])
        self.assertEqual(code, R.COA_ACK)
        self.assertEqual((s.up_cir_kbps, s.down_cir_kbps), (4000, 2000))    # só o upload mudou
        self.clock.t += 1.0
        self.assertEqual(self.pump_up(c, 200), 100)           # 4 Mbit/s: 500 kB/s * 0,2 s
        code, _ = await self.coa(R.COA_REQUEST, "Coa@2026", ident + [vsa(R.HW_OUTPUT_AVG_RATE, 8_000_000)])
        self.assertEqual(code, R.COA_ACK)
        self.assertEqual(s.down_cir_kbps, 8000)
        # IP do assinante errado: não acha a sessão (NAK 503) e nada muda
        code, attrs = await self.coa(R.COA_REQUEST, "Coa@2026",
                                     [(R.USER_NAME, "plano@erp"), (R.FRAMED_IP_ADDRESS, "100.64.9.99"),
                                      vsa(R.HW_INPUT_AVG_RATE, 1_000)])
        self.assertEqual((code, R.get(attrs, R.ERROR_CAUSE)), (R.COA_NAK, 503))
        self.assertEqual(s.up_cir_kbps, 4000)
        # Disconnect como o ERP manda (só User-Name): derruba o cliente PPPoE de verdade
        code, _ = await self.coa(R.DISCONNECT_REQUEST, "Coa@2026", [(R.USER_NAME, "plano@erp")])
        self.assertEqual(code, R.DISCONNECT_ACK)
        await self.mgr.drain()
        c.handle()
        self.assertTrue(c.term_received)
        self.assertEqual(self.dev.find_sessions(username="plano@erp"), [])
        self.assertEqual(self.dev.offline_records[-1]["cause"], "radius-dm")

    async def test_no_rate_and_no_qos_profile_means_no_limit(self):
        c = Client(self.srv, self.io, "teste@isp1", "Huawei@123", mac="02:00:00:00:00:22")
        self.assertTrue(await c.dial(self.mgr))
        s = self.dev.find_sessions(username="teste@isp1")[0]
        self.assertEqual((s.up_cir_kbps, s.down_cir_kbps), (None, None))
        self.assertEqual(self.pump_up(c, 500), 500)
        out = await self.cmd("display access-user username teste@isp1 verbose")
        self.assertIn("Up committed information rate    : -", out)

    async def test_qos_profile_from_radius_and_coa(self):
        await self.cmd("system-view", "qos-profile PLANO-LAB", "car cir 1000 inbound", "car cir 3000 outbound",
                       "quit", "qos-profile PLANO-TURBO", "car cir 5000 inbound", "car cir 10000 outbound",
                       "quit", "radius-server authorization 127.0.0.1 shared-key-cipher Coa@2026", "commit")
        c = Client(self.srv, self.io, "perfil@erp", "x", mac="02:00:00:00:00:23", auth="pap")
        self.assertTrue(await c.dial(self.mgr))
        s = self.dev.find_sessions(username="perfil@erp")[0]
        self.assertEqual((s.qos_profile, s.up_cir_kbps, s.down_cir_kbps), ("PLANO-LAB", 1000, 3000))
        self.assertEqual(self.pump_up(c, 50), 25)
        ident = [(R.USER_NAME, "perfil@erp"), (R.FRAMED_IP_ADDRESS, c.ip)]
        code, _ = await self.coa(R.COA_REQUEST, "Coa@2026", ident + [vsa(R.HW_QOS_PROFILE_NAME, "PLANO-TURBO")])
        self.assertEqual(code, R.COA_ACK)
        self.assertEqual((s.qos_profile, s.up_cir_kbps, s.down_cir_kbps), ("PLANO-TURBO", 5000, 10000))
        self.clock.t += 1.0
        self.assertEqual(self.pump_up(c, 300), 125)           # 5 Mbit/s * 0,2 s = 125000 B
        # qos-profile que não existe no equipamento: NAK 407 e o plano fica como estava
        code, attrs = await self.coa(R.COA_REQUEST, "Coa@2026", ident + [vsa(R.HW_QOS_PROFILE_NAME, "NAO-EXISTE")])
        self.assertEqual((code, R.get(attrs, R.ERROR_CAUSE)), (R.COA_NAK, 407))
        self.assertEqual(s.qos_profile, "PLANO-TURBO")

    async def test_framed_ip_and_framed_pool_from_radius(self):
        await self.cmd("system-view", "ip pool pool2 bas local", "gateway 100.65.0.1 255.255.255.0",
                       "section 0 100.65.0.10 100.65.0.20", "commit")
        c = Client(self.srv, self.io, "fixo@erp", "x", mac="02:00:00:00:00:24", auth="pap")
        self.assertTrue(await c.dial(self.mgr))
        self.assertEqual(c.ip, "100.64.3.200")
        c2 = Client(self.srv, self.io, "pool@erp", "x", mac="02:00:00:00:00:25", auth="pap")
        self.assertTrue(await c2.dial(self.mgr))
        self.assertEqual(c2.ip, "100.65.0.10")
        self.assertEqual(self.dev.find_sessions(username="pool@erp")[0].pool, "pool2")

    async def test_coa_only_from_authorized_source_ip_and_port(self):
        c = Client(self.srv, self.io, "plano@erp", "x", mac="02:00:00:00:00:26", auth="pap")
        self.assertTrue(await c.dial(self.mgr))
        dm = [(R.USER_NAME, "plano@erp")]
        # nenhum 'radius-server authorization': o NE8000 descarta sem responder, qualquer secret
        self.assertEqual(await self.coa(R.DISCONNECT_REQUEST, "Huawei@123", dm), (None, []))
        # authorization para outro IP (o ERP de produção): 127.0.0.1 continua sem resposta
        await self.cmd("system-view", "radius-server authorization 192.0.2.10 shared-key-cipher Coa@2026", "commit")
        self.assertEqual(await self.coa(R.DISCONNECT_REQUEST, "Coa@2026", dm), (None, []))
        self.assertEqual(self.dev.coa_stats.get("unknown_client"), 2)
        # IP certo, secret errado: descartado (Request Authenticator não confere)
        await self.cmd("radius-server authorization 127.0.0.1 shared-key-cipher Coa@2026", "commit")
        self.assertEqual(await self.coa(R.DISCONNECT_REQUEST, "Errado", dm), (None, []))
        self.assertEqual(self.dev.coa_stats.get("bad_secret"), 1)
        # destination-port diferente da porta em que o pacote chegou: descartado
        await self.cmd("radius-server authorization 127.0.0.1 destination-port 1700 shared-key-cipher Coa@2026",
                       "commit")
        self.assertEqual(await self.coa(R.DISCONNECT_REQUEST, "Coa@2026", dm), (None, []))
        self.assertEqual(self.dev.coa_stats.get("wrong_port"), 1)
        self.assertEqual(len(self.dev.find_sessions(username="plano@erp")), 1)
        # tudo certo: ACK e o cliente cai
        await self.cmd("radius-server authorization 127.0.0.1 destination-port 3799 shared-key-cipher Coa@2026",
                       "commit")
        code, _ = await self.coa(R.DISCONNECT_REQUEST, "Coa@2026", dm)
        self.assertEqual(code, R.DISCONNECT_ACK)
        out = await self.cmd("display radius-server authorization")
        self.assertIn("127.0.0.1", out)

    async def test_authorization_server_group_scopes_users(self):
        c = Client(self.srv, self.io, "teste@isp1", "Huawei@123", mac="02:00:00:00:00:27")
        self.assertTrue(await c.dial(self.mgr))
        # authorization amarrado ao grupo 'erp': usuário do domínio isp1 (sem esse grupo) não é afetado
        await self.cmd("system-view", "radius-server authorization 127.0.0.1 shared-key-cipher Coa@2026 "
                       "server-group erp", "commit")
        code, attrs = await self.coa(R.DISCONNECT_REQUEST, "Coa@2026", [(R.USER_NAME, "teste@isp1")])
        self.assertEqual((code, R.get(attrs, R.ERROR_CAUSE)), (R.DISCONNECT_NAK, 503))
        self.assertEqual(len(self.dev.find_sessions(username="teste@isp1")), 1)


if __name__ == "__main__":
    unittest.main()
