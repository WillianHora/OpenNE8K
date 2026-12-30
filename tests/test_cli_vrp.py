"""Comportamentos da CLI que precisam ser iguais aos do VRP8 do NE8000 (interfaces, BAS, PPPoE e commit)."""
import copy
import json
import os
import unittest

from huawei_sim.cli import CliSession
from huawei_sim.state import Device
from huawei_sim.subscribers import SubscriberManager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class VrpCliTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
            st = json.load(f)
        self.dev = Device(copy.deepcopy(st), state_file=None)
        self.c = CliSession(self.dev, SubscriberManager(self.dev))

    async def run_cmds(self, *cmds):
        out = ""
        for cmd in cmds:
            out, _ = await self.c.handle(cmd)
        return out

    async def test_entering_existing_view_is_not_a_change(self):
        await self.run_cmds("system-view", "interface GigabitEthernet0/0/1")
        self.assertEqual(self.c.prompt(), "[~BRAS-LAB-01-GigabitEthernet0/0/1]")
        await self.run_cmds("quit", "aaa", "domain isp1", "quit", "quit", "interface GigabitEthernet0/0/3")
        self.assertTrue(self.c.prompt().startswith("[~"))
        await self.run_cmds("description NOVA")                     # agora sim há alteração
        self.assertTrue(self.c.prompt().startswith("[*"))
        await self.run_cmds("quit", "interface LoopBack7")          # interface lógica nova
        self.assertEqual(self.c.prompt(), "[*BRAS-LAB-01-LoopBack7]")

    async def test_interface_help_types_and_abbreviations(self):
        await self.run_cmds("system-view")
        out = await self.run_cmds("interface ?")
        for word in ("Eth-Trunk", "GigabitEthernet", "LoopBack", "NULL", "Virtual-Template"):
            self.assertIn(word, out)
        self.assertNotIn("STRING", out)
        self.assertEqual(self.c.completions("interface Gi"), ("interface ", ["GigabitEthernet"]))
        for typed, prompt in (("interface GigabitEthernet0/0/2", "GigabitEthernet0/0/2"),
                              ("interface GigabitEthernet 0/0/3", "GigabitEthernet0/0/3"),
                              ("int g0/0/1", "GigabitEthernet0/0/1"), ("interface GE0/0/2.100", "GigabitEthernet0/0/2.100"),
                              ("interface lo0", "LoopBack0"), ("int Virtual-Template1", "Virtual-Template1")):
            await self.run_cmds(typed)
            self.assertEqual(self.c.prompt(), f"[~BRAS-LAB-01-{prompt}]", typed)
        out = await self.run_cmds("interface GigabitEthernet9/0/0")
        self.assertIn("Wrong parameter", out)
        self.assertEqual(self.c.prompt(), "[~BRAS-LAB-01-Virtual-Template1]")   # comando recusado não muda a view
        out = await self.run_cmds("interface ?")                  # comandos do system-view valem nas sub-views
        self.assertIn("GigabitEthernet", out)
        await self.run_cmds("quit", "q")
        self.assertEqual(self.c.prompt(), "<BRAS-LAB-01>")       # 'q' é quit mesmo com qos-profile no system-view

    async def test_pppoe_bind_is_single_and_needs_vt(self):
        await self.run_cmds("system-view", "interface GigabitEthernet0/0/2.100")
        await self.run_cmds("pppoe-server bind virtual-template 1", "pppoe-server bind Virtual-Template 1")
        self.assertTrue(self.c.prompt().startswith("[~"))          # igual ao que já estava
        out = await self.run_cmds("pppoe-server bind virtual-template 5")
        self.assertIn("does not exist", out)
        await self.run_cmds("quit", "interface Virtual-Template5", "ppp authentication-mode chap", "quit",
                            "interface GigabitEthernet0/0/2.100", "pppoe-server bind virtual-template 5", "commit")
        lines = self.dev.running.interfaces["GigabitEthernet0/0/2.100"]
        self.assertEqual([ln for ln in lines if ln.startswith("pppoe-server")], ["pppoe-server bind Virtual-Template 5"])
        out = await self.run_cmds("quit", "undo interface Virtual-Template5")
        self.assertIn("bound", out)

    async def test_bas_block_order_and_no_duplicates(self):
        await self.run_cmds("system-view", "interface GigabitEthernet0/0/3", "bas",
                            "authentication-method ppp",
                            "access-type layer2-subscriber default-domain authentication isp1",
                            "access-type layer2-subscriber default-domain authentication isp1",
                            "quit", "pppoe-server bind virtual-template 1", "pppoe-server bind virtual-template 1",
                            "description ACESSO", "commit")
        out = await self.run_cmds("display this")
        self.assertIn("interface GigabitEthernet0/0/3\n undo shutdown\n description ACESSO\n"
                      " pppoe-server bind Virtual-Template 1\n bas\n #\n"
                      "  access-type layer2-subscriber default-domain authentication isp1\n"
                      "  authentication-method ppp\n #\n#", out)
        self.assertEqual(out.count("pppoe-server bind"), 1)
        self.assertEqual(out.count("access-type"), 1)
        out = await self.run_cmds("foo bar")
        self.assertIn("Unrecognized command", out)
        self.assertNotIn("foo", self.dev.running.render(phys=self.dev.physical_interfaces()))

    async def test_user_vlan_view_and_interface_kinds(self):
        await self.run_cmds("system-view", "interface GigabitEthernet0/0/3.200", "user-vlan 200 210")
        self.assertEqual(self.c.prompt(), "[*BRAS-LAB-01-GigabitEthernet0/0/3.200-vlan-200-210]")
        out = await self.run_cmds("user-vlan 205")
        self.assertIn("overlaps", out)
        await self.run_cmds("pppoe-server bind virtual-template 1")   # comando da interface: sobe para ela
        self.assertEqual(self.c.prompt(), "[*BRAS-LAB-01-GigabitEthernet0/0/3.200]")
        out = await self.run_cmds("quit", "interface GigabitEthernet0/0/3", "user-vlan 10")
        self.assertIn("Unrecognized command", out)                   # user-vlan só em subinterface
        await self.run_cmds("quit", "interface GigabitEthernet0/0/0")
        for cmd in ("bas", "pppoe-server bind virtual-template 1", "ip netstream inbound"):
            out = await self.run_cmds(cmd)
            self.assertIn("Unrecognized command", out, cmd)         # GE0/0/0 é a interface de gerência
        out = await self.run_cmds("quit", "interface GigabitEthernet0/0/0.10")
        self.assertIn("management interface", out)
        out = await self.run_cmds("interface LoopBack0", "shutdown")
        self.assertIn("Unrecognized command", out)

    async def test_current_configuration_header(self):
        await self.run_cmds("system-view", "sysname NE8000-LAB", "commit", "return")
        out = await self.run_cmds("display current-configuration")
        head = out.splitlines()[:4]
        self.assertTrue(head[0].startswith("!Software Version V800"))
        self.assertTrue(head[1].startswith("!Last configuration was updated at "))
        self.assertTrue(head[1].endswith(" by admin"))
        self.assertEqual(head[2:4], ["#", "sysname NE8000-LAB"])
        self.assertIn("interface GigabitEthernet0/0/3\n undo shutdown\n#", out)   # física sem config também aparece

    async def test_dot1q_subinterfaces(self):
        await self.run_cmds("system-view", "interface gigabitethernet 0/0/3.500")
        self.assertEqual(self.c.prompt(), "[*BRAS-LAB-01-GigabitEthernet0/0/3.500]")
        await self.run_cmds("vlan-type dot1q 500", "ip address 10.50.0.1 30", "description CLIENTE-X")
        out = await self.run_cmds("vlan-type dot1q 501")                 # troca a VLAN (valor único)
        self.assertEqual(out, "")
        out = await self.run_cmds("display this")
        self.assertIn("interface GigabitEthernet0/0/3.500\n vlan-type dot1q 501\n description CLIENTE-X\n"
                      " ip address 10.50.0.1 255.255.255.252\n#", out)
        out = await self.run_cmds("dot1q termination vid 10")
        self.assertIn("vlan-type dot1q", out)                            # um encapsulamento por subinterface
        out = await self.run_cmds("quit", "interface GigabitEthernet0/0/3.600", "dot1q termination vid 501")
        self.assertIn("conflicts", out)                                  # VLAN já usada na mesma porta
        await self.run_cmds("control-vid 600 dot1q-termination", "dot1q termination vid 600",
                            "dot1q termination vid 700 to 710", "ip address 10.60.0.1 24", "arp broadcast enable")
        out = await self.run_cmds("dot1q termination vid 705")
        self.assertIn("overlaps", out)
        out = await self.run_cmds("display this")
        self.assertIn(" control-vid 600 dot1q-termination\n dot1q termination vid 600\n"
                      " dot1q termination vid 700 to 710\n ip address 10.60.0.1 255.255.255.0\n"
                      " arp broadcast enable\n#", out)
        out = await self.run_cmds("quit", "interface GigabitEthernet0/0/4.100", "vlan-type dot1q 501")
        self.assertEqual(out, "")                                        # outra porta: a VLAN pode repetir
        await self.run_cmds("quit", "interface GigabitEthernet0/0/3.700",
                            "qinq termination pe-vid 100 ce-vid 200 to 210", "commit")
        out = await self.run_cmds("display interface GigabitEthernet0/0/3.500")
        self.assertIn("Encapsulation dot1q Virtual LAN, The number of VLAN is 1, VLAN ID 501", out)
        self.assertIn("Internet Address is 10.50.0.1/30", out)
        self.assertIn("Line protocol current state : UP", out)
        out = await self.run_cmds("display interface gigabitethernet 0/0/3.700")
        self.assertIn("Encapsulation qinq termination, PE VLAN ID 100, CE VLAN ID 200 to 210", out)
        self.assertIn("ARP broadcast is disabled", out)
        out = await self.run_cmds("display interface GigabitEthernet0/0/3.999")
        self.assertIn("Wrong parameter", out)
        out = await self.run_cmds("interface GigabitEthernet0/0/3", "vlan-type dot1q 10")
        self.assertIn("Unrecognized command", out)                       # dot1q só em subinterface
        await self.run_cmds("quit", "interface GigabitEthernet0/0/3.800", "commit")
        out = await self.run_cmds("display interface GigabitEthernet0/0/3.800")
        self.assertIn("Line protocol current state : DOWN", out)         # subinterface sem VLAN não sobe

    async def test_tab_completes_configured_names(self):
        await self.run_cmds("system-view", "aaa")
        self.assertEqual(self.c.completions("domain i"), ("domain ", ["isp1"]))
        self.assertEqual(self.c.completions("authentication-scheme auth")[1], ["auth-local", "auth-radius"])
        await self.run_cmds("domain novo")                           # ainda não commitado: aparece também
        self.assertEqual(self.c.completions("ip-pool p")[1], ["pool1"])
        self.assertEqual(self.c.completions("radius-server group e")[1], ["erp"])
        await self.run_cmds("quit")
        self.assertEqual(self.c.completions("domain n")[1], ["novo"])
        self.assertEqual(self.c.completions("display domain name e")[1], ["erp"])
        self.assertEqual(self.c.completions("display ipv6 prefix name pfx")[1], ["pfx-nd", "pfx-pd"])

    async def test_vrp8_syntax_ipv6_prefix_accounting_coa(self):
        out = await self.run_cmds("system-view", "ipv6 prefix lan delegation",
                                  "prefix 2804:1880:1800::/40 delegating-prefix-length 56")
        self.assertEqual(out, "")
        out = await self.run_cmds("assign-length 56")
        self.assertIn("Unrecognized command", out)
        await self.run_cmds("quit", "ipv6 prefix wan local")
        out = await self.run_cmds("prefix 2804:1880:1900::/42 delegating-prefix-length 64")
        self.assertIn("only for a delegation prefix", out)
        await self.run_cmds("prefix 2804:1880:1900::/42", "quit",
                            "radius-server authorization 10.9.9.9 destination-port 3799 shared-key-cipher K "
                            "server-group erp", "commit")
        conf = self.dev.running.render()
        self.assertIn("ipv6 prefix lan delegation\n prefix 2804:1880:1800::/40 delegating-prefix-length 56\n#", conf)
        self.assertIn("ipv6 prefix wan local\n prefix 2804:1880:1900::/42\n#", conf)
        self.assertIn("radius-server authorization 10.9.9.9 destination-port 3799 shared-key-cipher %^%#", conf)
        self.assertEqual(self.dev.running.ipv6_prefixes["wan"].assign_len, 64)

    async def test_old_saved_interim_minutes_still_load(self):
        from huawei_sim.state import Config, interim_seconds
        cfg = Config.from_dict({"acct_interim": {"default1": 5}})
        self.assertEqual(cfg.acct_interim["default1"]["value"], 5)
        self.assertEqual(interim_seconds(cfg.acct_interim["default1"]), 300)
        self.assertIn("  accounting interim interval 5\n", cfg.render("aaa") + "\n")

    async def test_deleted_subinterface_stays_deleted_after_restart(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
                st = json.load(f)
            dev = Device(copy.deepcopy(st), state_file=path)
            c = CliSession(dev, SubscriberManager(dev))
            for cmd in ("system-view", "undo interface GigabitEthernet0/0/2.100", "commit"):
                await c.handle(cmd)
            self.assertNotIn("GigabitEthernet0/0/2.100", dev.running.interfaces)
            again = Device(copy.deepcopy(st), state_file=path)          # "reinicia" o simulador
            self.assertNotIn("GigabitEthernet0/0/2.100", again.running.interfaces)
            self.assertIn("GigabitEthernet0/0/1", again.interface_names())


if __name__ == "__main__":
    unittest.main()
