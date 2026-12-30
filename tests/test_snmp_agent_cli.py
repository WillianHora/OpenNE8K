"""Configuração SNMP pela CLI (snmp-agent) e o agente seguindo essa configuração: communities, ACL, mib-view,
versões, SNMPv3 (USM/VACM), SET e traps.

Rodar:  python -m unittest -v tests.test_snmp_agent_cli
Os testes com net-snmp (snmpget) rodam só se ele estiver instalado.
"""
import asyncio
import json
import os
import shutil
import unittest

from huawei_sim import snmp as S
from huawei_sim import snmpcfg as SC
from huawei_sim import snmpv3 as usm
from huawei_sim.cli import CliSession
from huawei_sim.state import Device
from huawei_sim.subscribers import SubscriberManager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SYSNAME = "1.3.6.1.2.1.1.5.0"


def load_settings():
    with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
        return json.load(f)


async def run(cli, *cmds):
    out = ""
    for cmd in cmds:
        out, _ = await cli.handle(cmd)
    return out


class Sink(asyncio.DatagramProtocol):
    def __init__(self):
        self.packets = []

    def datagram_received(self, data, addr):
        self.packets.append(data)


class SnmpCliTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dev = Device(load_settings())
        self.cli = CliSession(self.dev, SubscriberManager(self.dev))
        await run(self.cli, "system-view")

    async def test_render_and_defaults(self):
        cfg = self.dev.running.render("snmp")
        self.assertIn("snmp-agent\nsnmp-agent local-engineid 800007DB03", cfg)
        self.assertIn("snmp-agent community read cipher %^%#", cfg)
        self.assertNotIn("public", cfg)                          # community nunca aparece em texto claro
        await run(self.cli, "snmp-agent sys-info contact NOC ISP 24h", "snmp-agent sys-info location POP Centro",
                  "snmp-agent target-host trap address udp-domain 10.0.0.5 params securityname cipher public v2c",
                  "snmp-agent target-host trap address udp-domain 10.0.0.6 udp-port 1162 params securityname nms "
                  "v3 privacy", "snmp-agent trap source LoopBack0", "commit")
        cfg = self.dev.running.render("snmp")
        for ln in ("snmp-agent sys-info contact NOC ISP 24h", "snmp-agent sys-info location POP Centro",
                   "snmp-agent target-host trap address udp-domain 10.0.0.5 params securityname cipher %^%#",
                   "snmp-agent target-host trap address udp-domain 10.0.0.6 udp-port 1162 params securityname nms "
                   "v3 privacy", "snmp-agent trap source LoopBack0", "snmp-agent trap enable"):
            self.assertIn(ln, cfg)
        out = await run(self.cli, "display snmp-agent sys-info")
        self.assertIn("NOC ISP 24h", out)
        self.assertIn("SNMPv1 SNMPv2c SNMPv3", out)
        out = await run(self.cli, "display snmp-agent target-host")
        self.assertIn("Target-host NO. 2", out)
        self.assertIn("Level             : Privacy", out)
        await run(self.cli, "undo snmp-agent target-host trap address udp-domain 10.0.0.5 params securityname "
                            "cipher public", "commit")
        self.assertNotIn("10.0.0.5", self.dev.running.render("snmp"))

    async def test_community_rules(self):
        await run(self.cli, "undo snmp-agent community complexity-check disable")
        out = await run(self.cli, "snmp-agent community read curta")
        self.assertIn("at least 8 characters", out)
        out = await run(self.cli, "snmp-agent community write cipher Write@1234 acl 2001")
        self.assertIn("ACL 2001 does not exist", out)                # aviso, mas configura
        out = await run(self.cli, "undo snmp-agent community naoexiste")
        self.assertIn("does not exist", out)
        await run(self.cli, "commit")
        self.assertEqual(self.dev.running.snmp["communities"]["Write@1234"],
                         {"access": "write", "mib_view": None, "acl": 2001})
        self.assertIn("snmp-agent community write cipher %^%#************************%^%# acl 2001",
                      self.dev.running.render("snmp"))

    async def test_version_warning_and_undo(self):
        await run(self.cli, "undo snmp-agent sys-info version", "commit")
        self.assertEqual(self.dev.running.snmp["versions"], ["v3"])
        out = await run(self.cli, "snmp-agent sys-info version v2c")
        self.assertIn("SNMPv1/SNMPv2c is not secure", out)
        await run(self.cli, "n")
        self.assertFalse(self.cli.dirty)
        await run(self.cli, "snmp-agent sys-info version v2c", "y", "commit")
        self.assertEqual(self.dev.running.snmp["versions"], ["v2c", "v3"])
        self.assertIn("snmp-agent sys-info version v2c v3", self.dev.running.render("snmp"))
        out = await run(self.cli, "undo snmp-agent sys-info version v2c v3")
        self.assertIn("At least one SNMP version", out)

    async def test_usm_user_password_prompt_survives_commit(self):
        await run(self.cli, "snmp-agent usm-user v3 nms", "snmp-agent usm-user v3 nms group nms")
        out = await run(self.cli, "snmp-agent usm-user v3 nms privacy-mode aes128 cipher Priv@1234")
        self.assertIn("authentication mode before", out)
        out = await run(self.cli, "snmp-agent usm-user v3 nms authentication-mode sha")
        self.assertTrue(out.endswith("Enter Password:"))
        self.assertTrue(getattr(self.cli.pending, "secret", False))      # terminal não ecoa
        out = await run(self.cli, "Auth@1234")
        self.assertEqual(out, "Confirm Password:")
        await run(self.cli, "Auth@1234")                                  # maiúsculas preservadas
        await run(self.cli, "snmp-agent usm-user v3 nms privacy-mode aes256", "Priv@12345", "Priv@12345", "commit")
        u = self.dev.running.snmp["usm_users"]["nms"]
        self.assertEqual((u["auth"], u["auth_key"], u["priv"], u["priv_key"]),
                         ("sha", "Auth@1234", "aes256", "Priv@12345"))
        out = await run(self.cli, "snmp-agent usm-user v3 nms authentication-mode md5", "Abcd@1234", "Outra@1234")
        self.assertIn("two passwords are different", out)
        out = await run(self.cli, "display snmp-agent usm-user username nms")
        self.assertIn("Authentication Protocol: sha", out)
        self.assertIn("inactive", out)                                    # grupo nms ainda não existe


class SnmpAgentTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dev = Device(load_settings())
        self.cli = CliSession(self.dev, SubscriberManager(self.dev))
        self.agent = S.SnmpAgent(self.dev, {})
        loop = asyncio.get_running_loop()
        self.t, _ = await loop.create_datagram_endpoint(lambda: self.agent, local_addr=("127.0.0.1", 0))
        self.port = self.t.get_extra_info("sockname")[1]
        await run(self.cli, "system-view")

    async def asyncTearDown(self):
        self.t.close()

    async def send(self, pkt: bytes):
        loop = asyncio.get_running_loop()
        fut = loop.create_future()

        class P(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                if not fut.done():
                    fut.set_result(data)
        ct, _ = await loop.create_datagram_endpoint(P, remote_addr=("127.0.0.1", self.port))
        ct.sendto(pkt)
        try:
            return await asyncio.wait_for(fut, 0.5)
        except asyncio.TimeoutError:
            return None
        finally:
            ct.close()

    async def v2get(self, community="public", oid=SYSNAME, version=S.V2C):
        vbs = S.varbind(oid, S.tlv(S.NULL, b""))
        data = await self.send(S.message(community, S.GET, 1, 0, 0, vbs, version))
        if data is None:
            return None
        pdu = S.dec_seq(S.dec_seq(S.dec(data)[1])[2][1])
        vb = S.dec_seq(S.dec_seq(pdu[3][1])[0][1])
        return int.from_bytes(pdu[1][1], "big"), vb[1][0], vb[1][1]

    async def test_agent_follows_config(self):
        self.assertEqual((await self.v2get())[2], b"BRAS-LAB-01")
        self.assertIsNone(await self.v2get("errada"))
        await run(self.cli, "acl number 2000", "rule 5 permit source 10.9.9.0 0.0.0.255", "quit",
                  "snmp-agent community read cipher public acl 2000", "commit")
        self.assertIsNone(await self.v2get())                            # 127.0.0.1 fora da ACL
        await run(self.cli, "acl number 2000", "rule 10 permit source 127.0.0.0 0.255.255.255", "quit", "commit")
        self.assertIsNotNone(await self.v2get())
        await run(self.cli, "snmp-agent mib-view included so-system system",
                  "snmp-agent community read cipher public mib-view so-system acl 2000", "commit")
        self.assertEqual((await self.v2get())[2], b"BRAS-LAB-01")
        self.assertEqual((await self.v2get(oid="1.3.6.1.2.1.2.1.0"))[1], S.NO_SUCH_OBJECT)   # fora da view
        await run(self.cli, "undo snmp-agent sys-info version v1", "commit")
        self.assertIsNone(await self.v2get(version=S.V1))
        await run(self.cli, "undo snmp-agent", "commit")
        self.assertIsNone(await self.v2get())                            # agente desligado: não responde

    async def test_set_goes_to_running_config(self):
        await run(self.cli, "snmp-agent community write cipher Write@1234", "commit")
        vbs = S.varbind("1.3.6.1.2.1.1.6.0", S.tlv(S.OCTET_STRING, b"POP-Centro"))
        data = await self.send(S.message("Write@1234", S.SET, 7, 0, 0, vbs))
        self.assertEqual(int.from_bytes(S.dec_seq(S.dec_seq(S.dec(data)[1])[2][1])[1][1], "big"), 0)
        self.assertIn("snmp-agent sys-info location POP-Centro", self.dev.running.render("snmp"))
        data = await self.send(S.message("public", S.SET, 8, 0, 0, vbs))
        self.assertEqual(int.from_bytes(S.dec_seq(S.dec_seq(S.dec(data)[1])[2][1])[1][1], "big"), S.ERR_NO_ACCESS)

    async def v3(self, user, level, oid=SYSNAME, engine=None, akey_pw="Auth@1234"):
        """Cliente SNMPv3 mínimo: descobre o engine e faz um GET (reportable)."""
        eng = engine or self.agent.engine_id()
        u = self.dev.running.snmp["usm_users"].get(user) or {"auth": "sha", "priv": None, "priv_key": None}
        pdu = S.tlv(S.GET, S.enc_int(5) + S.enc_int(0) + S.enc_int(0) + S.tlv(S.SEQUENCE, S.varbind(oid, S.tlv(S.NULL, b""))))
        scoped = S.tlv(S.SEQUENCE, S.tlv(S.OCTET_STRING, eng) + S.tlv(S.OCTET_STRING, b"") + pdu)
        auth = level != "noauth"
        uu = dict(u, auth_key=akey_pw)
        pkt = S.build_v3(99, eng, self.agent.boots, self.agent.engine_time(), user.encode(), scoped,
                         uu if auth else None, usm.local_key(u["auth"], akey_pw, eng) if auth else None,
                         level == "priv", 1)
        g = S.dec_seq(S.dec(pkt)[1])                                    # liga o bit reportable
        glob = S.dec_seq(g[1][1])
        flags = glob[2][1][0] | S.FLAG_REPORTABLE
        new_glob = S.tlv(S.SEQUENCE, S.enc_int(99) + S.enc_int(65507) + S.tlv(S.OCTET_STRING, bytes([flags]))
                         + S.enc_int(3))
        body = S.enc_int(3) + new_glob + S.tlv(g[2][0], g[2][1]) + S.tlv(g[3][0], g[3][1])
        raw = S.tlv(S.SEQUENCE, body)
        if auth:                                                         # refaz o HMAC com o novo flags
            sp = S.dec_seq(S.dec(g[2][1])[1])
            zero = raw.replace(sp[4][1], b"\x00" * len(sp[4][1]), 1)
            raw = zero.replace(b"\x00" * len(sp[4][1]), usm.digest(u["auth"], usm.local_key(u["auth"], akey_pw, eng),
                                                                   zero), 1)
        data = await self.send(raw)
        if data is None:
            return None
        it = S.dec_seq(S.dec(data)[1])
        sp = S.dec_seq(S.dec(it[2][1])[1])
        if it[3][0] == S.OCTET_STRING:                                   # resposta cifrada
            pk = usm.priv_key(u["auth"], u["priv"], u["priv_key"], eng)
            sc = usm.decrypt(u["priv"], pk, int.from_bytes(sp[1][1], "big"), int.from_bytes(sp[2][1], "big"),
                             it[3][1], sp[5][1])
            sc_val = S.dec(sc)[1]
        else:
            sc_val = it[3][1]
        tag, pdu = S.dec_seq(sc_val)[2]
        f = S.dec_seq(pdu)
        vb = S.dec_seq(S.dec_seq(f[3][1])[0][1])
        return tag, int.from_bytes(f[1][1], "big"), S.dec_oid(vb[0][1]), vb[1][1]

    async def v3_setup(self):
        await run(self.cli, "snmp-agent mib-view included iso-view iso",
                  "snmp-agent group v3 nms privacy read-view iso-view",
                  "snmp-agent usm-user v3 nms group nms",
                  "snmp-agent usm-user v3 nms authentication-mode sha2-256 cipher Auth@1234",
                  "snmp-agent usm-user v3 nms privacy-mode aes128 cipher Priv@1234", "commit")

    async def test_snmpv3_usm_and_vacm(self):
        await self.v3_setup()
        tag, err, oid, val = await self.v3("nms", "priv")
        self.assertEqual((tag, err, val), (S.RESPONSE, 0, b"BRAS-LAB-01"))
        tag, _err, oid, _v = await self.v3("nms", "priv", engine=b"\x80\x00\x00\x00\x01")
        self.assertEqual((tag, oid), (S.REPORT, f"{S.USM_STATS}.4.0"))  # descoberta: unknownEngineIDs
        tag, _err, oid, _v = await self.v3("nms", "priv", akey_pw="Errada@123")
        self.assertEqual((tag, oid), (S.REPORT, f"{S.USM_STATS}.5.0"))  # wrongDigests
        tag, err, _oid, _v = await self.v3("nms", "auth")
        self.assertEqual((tag, err), (S.RESPONSE, S.ERR_AUTHORIZATION))  # grupo exige privacy
        tag, _err, oid, _v = await self.v3("ninguem", "noauth")
        self.assertEqual((tag, oid), (S.REPORT, f"{S.USM_STATS}.3.0"))  # unknownUserNames

    async def test_traps_v1_v2c_v3_from_target_hosts(self):
        await self.v3_setup()
        loop = asyncio.get_running_loop()
        sinks = {}
        for v in ("v1", "v2c", "v3"):
            t, p = await loop.create_datagram_endpoint(Sink, local_addr=("127.0.0.1", 0))
            sinks[v] = (t, p)
        traps = await S.TrapSender(self.dev, {}).start()
        try:
            port = {v: t.get_extra_info("sockname")[1] for v, (t, _p) in sinks.items()}
            await run(self.cli,
                      f"snmp-agent target-host trap address udp-domain 127.0.0.1 udp-port {port['v1']} params "
                      "securityname cipher public v1",
                      f"snmp-agent target-host trap address udp-domain 127.0.0.1 udp-port {port['v2c']} params "
                      "securityname cipher public v2c",
                      f"snmp-agent target-host trap address udp-domain 127.0.0.1 udp-port {port['v3']} params "
                      "securityname nms v3 privacy", "commit")
            await run(self.cli, "undo snmp-agent trap enable", "commit", "interface GigabitEthernet0/0/3",
                      "shutdown", "commit")
            await asyncio.sleep(0.1)
            self.assertEqual([len(p.packets) for _t, p in sinks.values()], [0, 0, 0])   # trap desligada
            await run(self.cli, "quit", "snmp-agent trap enable", "commit", "interface GigabitEthernet0/0/3",
                      "undo shutdown", "commit")
            await asyncio.sleep(0.1)
            v1 = S.dec_seq(S.dec_seq(S.dec(sinks["v1"][1].packets[0])[1])[2][1])
            self.assertEqual(int.from_bytes(v1[2][1], "big"), 3)                       # generic linkUp
            v2 = S.dec_seq(S.dec_seq(S.dec(sinks["v2c"][1].packets[0])[1])[2][1])
            self.assertEqual(S.dec_oid(S.dec_seq(S.dec_seq(v2[3][1])[1][1])[1][1]), "1.3.6.1.6.3.1.1.5.4")
            it = S.dec_seq(S.dec(sinks["v3"][1].packets[0])[1])
            self.assertEqual(it[3][0], S.OCTET_STRING)                                 # authPriv: cifrado
            sp = S.dec_seq(S.dec(it[2][1])[1])
            pk = usm.priv_key("sha2-256", "aes128", "Priv@1234", sp[0][1])
            sc = usm.decrypt("aes128", pk, int.from_bytes(sp[1][1], "big"), int.from_bytes(sp[2][1], "big"),
                             it[3][1], sp[5][1])
            pdu = S.dec_seq(S.dec_seq(S.dec(sc)[1])[2][1])
            self.assertEqual(S.dec_oid(S.dec_seq(S.dec_seq(pdu[3][1])[1][1])[1][1]), "1.3.6.1.6.3.1.1.5.4")
        finally:
            traps.close()
            for t, _p in sinks.values():
                t.close()

    @unittest.skipUnless(shutil.which("snmpget"), "net-snmp não instalado")
    async def test_net_snmp_client(self):
        await self.v3_setup()
        await run(self.cli, "snmp-agent usm-user v3 md5u group nms",
                  "snmp-agent usm-user v3 md5u authentication-mode md5 cipher Auth@1234",
                  "snmp-agent usm-user v3 md5u privacy-mode des56 cipher Priv@1234", "commit")
        for user, a, x in (("nms", "SHA-256", "AES"), ("md5u", "MD5", "DES")):
            p = await asyncio.create_subprocess_exec(
                "snmpget", "-On", "-r", "0", "-t", "2", "-v3", "-l", "authPriv", "-u", user, "-a", a,
                "-A", "Auth@1234", "-x", x, "-X", "Priv@1234", f"127.0.0.1:{self.port}", SYSNAME,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
            out, _ = await p.communicate()
            self.assertIn('STRING: "BRAS-LAB-01"', out.decode(), (user, out))


class SnmpCfgTests(unittest.TestCase):
    def test_rfc3414_keys_and_views(self):
        eid = bytes.fromhex("000000000000000000000002")
        self.assertEqual(usm.local_key("md5", "maplesyrup", eid).hex(), "526f5eed9fcce26f8964c2930787d82b")
        self.assertEqual(usm.local_key("sha", "maplesyrup", eid).hex(), "6695febc9288e36282235fc7151f128497b38f3f")
        rules = [["included", "iso"], ["excluded", "1.3.6.1.2.1.2"]]
        self.assertTrue(SC.in_view(rules, "1.3.6.1.2.1.1.5.0"))
        self.assertFalse(SC.in_view(rules, "1.3.6.1.2.1.2.2.1.2.1"))
        self.assertFalse(SC.in_view(SC.DEFAULT_VIEW_RULES, "1.3.6.1.6.3.15.1.2.2.1.3"))


if __name__ == "__main__":
    unittest.main()
