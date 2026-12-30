"""Teste ponta a ponta: CLI (Telnet), sessões PPPoE, RADIUS auth/acct contra um servidor falso, CoA e DM.

Rodar:  python -m unittest -v tests.test_e2e
"""
import asyncio
import copy
import json
import os
import struct
import unittest

from huawei_sim import radius as R
from huawei_sim.state import LocalUser
from huawei_sim.state import Device
from huawei_sim.subscribers import SubscriberManager
from huawei_sim.transports import start_telnet

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET = "Huawei@123"


class FakeRadius(asyncio.DatagramProtocol):
    """Servidor RADIUS mínimo que imita o RADIUS do ERP."""
    users = {"cliente1@erp": ("senha1", "100.64.9.9", 20_000_000, 200_000_000)}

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
            enc = R.get(attrs, R.USER_PASSWORD)
            # decifra PAP
            plain, last = b"", auth
            for i in range(0, len(enc), 16):
                import hashlib
                b = hashlib.md5(s + last).digest()
                plain += bytes(x ^ y for x, y in zip(enc[i:i + 16], b))
                last = enc[i:i + 16]
            pw = plain.rstrip(b"\x00").decode()
            assert R.get(attrs, R.MESSAGE_AUTHENTICATOR) is not None
            u = self.users.get(user)
            if u and u[0] == pw:
                rcode = R.ACCESS_ACCEPT
                ra = R.encode_attrs([(R.FRAMED_IP_ADDRESS, u[1]), (R.VSA, (R.HUAWEI, R.HW_INPUT_AVG_RATE, u[2])),
                                     (R.VSA, (R.HUAWEI, R.HW_OUTPUT_AVG_RATE, u[3])), (R.FILTER_ID, "PLANO-200M")])
            else:
                rcode = R.ACCESS_REJECT
                ra = R.encode_attrs([(R.REPLY_MESSAGE, "Cliente bloqueado")])
            self.t.sendto(R.build(rcode, ident, R.response_authenticator(rcode, ident, auth, ra, s), ra), addr)
        elif code == R.ACCOUNTING_REQUEST:
            assert R.request_authenticator(code, ident, data[20:ln], s) == auth, "acct authenticator invalido"
            self.acct.append({R.get(attrs, R.ACCT_STATUS_TYPE): R.get(attrs, R.USER_NAME)})
            self.t.sendto(R.build(R.ACCOUNTING_RESPONSE, ident,
                                  R.response_authenticator(R.ACCOUNTING_RESPONSE, ident, auth, b"", s), b""), addr)


async def coa(code, attrs, port, secret=SECRET):
    ab = R.encode_attrs(attrs)
    ident = R.next_ident()
    pkt = R.build(code, ident, R.request_authenticator(code, ident, ab, secret.encode()), ab)
    resp = await R.send(("127.0.0.1", port), pkt, timeout=1, retries=0)
    return None if resp is None else resp[0]


class Telnet:
    def __init__(self, r, w):
        self.r, self.w = r, w

    async def read_until(self, *pats, timeout=3):
        buf = b""
        while True:
            chunk = await asyncio.wait_for(self.r.read(4096), timeout)
            if not chunk:
                return buf.decode(errors="replace")
            buf += chunk
            txt = buf.decode(errors="replace")
            if any(txt.rstrip().endswith(p) for p in pats):
                return txt

    async def cmd(self, line, *pats):
        self.w.write(line.encode() + b"\r\n")
        return await self.read_until(*(pats or (">", "]", ":")))


class E2E(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
            st = json.load(f)
        loop = asyncio.get_running_loop()
        # RADIUS falso em porta aleatória
        self.rad_t, self.rad = await loop.create_datagram_endpoint(FakeRadius, local_addr=("127.0.0.1", 0))
        rport = self.rad_t.get_extra_info("sockname")[1]
        cfg = st["initial_config"]["radius_groups"]["erp"]
        cfg["auth_servers"] = [["127.0.0.1", rport]]
        cfg["acct_servers"] = [["127.0.0.1", rport]]
        st["radius_timeout"], st["radius_retries"] = 1, 0
        self.dev = Device(copy.deepcopy(st), state_file=None)
        self.mgr = SubscriberManager(self.dev)
        self.tel = await start_telnet(self.dev, self.mgr, "127.0.0.1", 0)
        self.tport = self.tel.sockets[0].getsockname()[1]
        self.coa_t, _ = await loop.create_datagram_endpoint(
            lambda: R.DynAuthServer(SECRET, self.mgr.dyn_auth, self.dev.log), local_addr=("127.0.0.1", 0))
        self.coa_port = self.coa_t.get_extra_info("sockname")[1]

    async def asyncTearDown(self):
        await self.mgr.drain()
        self.tel.close()
        self.rad_t.close()
        self.coa_t.close()

    async def dial(self, username, password, mac=None):
        """Assinante disca PPPoE (o mesmo caminho do servidor PPPoE)."""
        return await self.mgr.login(username, password, mac)

    async def login_cli(self):
        r, w = await asyncio.open_connection("127.0.0.1", self.tport)
        t = Telnet(r, w)
        await t.read_until("Username:")
        await t.cmd("admin", "Password:")
        out = await t.cmd("Huawei@123", ">")
        self.assertIn("<BRAS-LAB-01>", out)
        return t

    # -------------------------------------------------------------- testes
    async def test_local_login_and_cli_display(self):
        res = await self.dial("teste@isp1", "Huawei@123", "00:11:22:33:44:55")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["session"]["ip"], "100.64.0.2")
        t = await self.login_cli()
        out = await t.cmd("screen-length 0 temporary")
        out = await t.cmd("dis access-user")
        self.assertIn("teste@isp1", out)
        self.assertIn("0011-2233-4455", out)
        self.assertIn("Total users                     : 1", out)
        out = await t.cmd("display access-user username teste@isp1 verbose")
        self.assertIn("User IP address                  : 100.64.0.2", out)
        self.assertIn("Down committed information rate  : -", out)   # sem taxa do RADIUS nem qos-profile: sem limite
        out = await t.cmd("display ip pool name pool1 used")
        self.assertIn("100.64.0.2", out)
        out = await t.cmd("display access-user | include teste")
        self.assertIn("teste@isp1", out)
        self.assertNotIn("UserID", out)
        out = await t.cmd("display acess-user")
        self.assertIn("Error: Unrecognized command", out)

    async def test_wrong_password_and_duplicate(self):
        res = await self.dial("teste@isp1", "x")
        self.assertFalse(res["ok"])
        self.assertEqual(res["code"], "auth-reject")
        await self.dial("teste@isp1", "Huawei@123")
        res = await self.dial("teste@isp1", "Huawei@123")
        self.assertEqual(res["code"], "user-limit")

    async def test_radius_login_acct_coa_dm(self):
        res = await self.dial("cliente1@erp", "senha1")
        self.assertTrue(res["ok"], res)
        s = res["session"]
        self.assertEqual(s["ip"], "100.64.9.9")
        self.assertEqual(s["down_cir_kbps"], 200000)
        self.assertEqual(s["filter_id"], "PLANO-200M")
        await self.mgr.drain()
        self.assertIn({1: "cliente1@erp"}, self.rad.acct)      # Accounting-Start
        # reject do ERP
        res = await self.dial("cliente1@erp", "errada")
        # limite de sessão vem antes; derruba e testa reject depois
        # CoA: troca plano para 50M
        code = await coa(R.COA_REQUEST, [(R.USER_NAME, "cliente1@erp"),
                                         (R.VSA, (R.HUAWEI, R.HW_OUTPUT_AVG_RATE, 50_000_000))], self.coa_port)
        self.assertEqual(code, R.COA_ACK)
        self.assertEqual(self.dev.find_sessions(username="cliente1@erp")[0].down_cir_kbps, 50000)
        # CoA com secret errado: descartado (sem resposta)
        self.assertIsNone(await coa(R.COA_REQUEST, [(R.USER_NAME, "cliente1@erp")], self.coa_port, secret="errado"))
        # DM para usuário inexistente -> NAK
        self.assertEqual(await coa(R.DISCONNECT_REQUEST, [(R.USER_NAME, "naoexiste@erp")], self.coa_port), R.DISCONNECT_NAK)
        # DM -> derruba e envia Accounting-Stop
        self.assertEqual(await coa(R.DISCONNECT_REQUEST, [(R.FRAMED_IP_ADDRESS, "100.64.9.9")], self.coa_port), R.DISCONNECT_ACK)
        self.assertEqual(self.dev.sessions, {})
        await self.mgr.drain()
        self.assertIn({2: "cliente1@erp"}, self.rad.acct)
        res = await self.dial("cliente1@erp", "errada")
        self.assertEqual(res["reason"], "RADIUS: Cliente bloqueado")

    async def test_cli_config_commit_and_cut(self):
        t = await self.login_cli()
        await t.cmd("system-view", "]")
        await t.cmd("aaa", "]")
        out = await t.cmd("local-user novo@isp1 password cipher Senha@1", "]")
        self.assertTrue(out.rstrip().endswith("[*BRAS-LAB-01-aaa]"), out)
        await t.cmd("local-user novo@isp1 service-type ppp", "]")
        out = await t.cmd("return", ":")
        self.assertIn("Uncommitted configurations found", out)
        out = await t.cmd("y", ">")
        self.assertIn("novo@isp1", self.dev.running.local_users)
        res = await self.dial("novo@isp1", "Senha@1")
        self.assertTrue(res["ok"], res)
        await t.cmd("system-view", "]")
        await t.cmd("aaa", "]")
        out = await t.cmd("cut access-user username novo@isp1", "]")
        self.assertIn("1 user(s) have been cut", out)
        self.assertEqual(self.dev.sessions, {})
        await t.cmd("ip pool pool2 bas local", "]")
        await t.cmd("gateway 10.99.0.1 255.255.255.0", "]")
        await t.cmd("section 0 10.99.0.2 10.99.0.10", "]")
        out = await t.cmd("commit", "]")
        self.assertTrue(out.rstrip().endswith("[~BRAS-LAB-01-ip-pool-pool2]"), out)
        out = await t.cmd("display current-configuration | include pool2")
        self.assertIn("ip pool pool2 bas local", out)

    async def test_load_and_cut_all(self):
        for i in range(1, 31):
            name = f"carga{i:04d}@isp1"
            self.dev.running.local_users[name] = LocalUser(name, "Huawei@123", ["ppp"])
            self.assertTrue((await self.dial(name, "Huawei@123"))["ok"])
        t = await self.login_cli()
        await t.cmd("screen-length 0 temporary")
        out = await t.cmd("display ip pool name pool1")
        self.assertRegex(out, r"100.64.3.254\s+1021\s+30\s")
        self.dev.faults["force_auth_reject"] = True
        self.assertFalse((await self.dial("teste@isp1", "Huawei@123"))["ok"])
        await t.cmd("system-view", "]")
        await t.cmd("aaa", "]")
        out = await t.cmd("cut access-user all", "]")
        self.assertIn("30 user(s) have been cut", out)
        self.assertEqual(self.dev.sessions, {})


if __name__ == "__main__":
    unittest.main()
