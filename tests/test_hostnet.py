"""Testes da aplicação da config nas placas de rede (modo VM: EVE-NG/PNETLab), rotas estáticas,
dhcp-alloc e display ip routing-table.

Rodar:  python -m unittest -v tests.test_hostnet
"""
import json
import os
import unittest

from huawei_sim.cli import CliSession
from huawei_sim.hostnet import HostNet, desired
from huawei_sim.state import Device
from huawei_sim.subscribers import SubscriberManager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAP = {"GigabitEthernet0/0/0": "eth0", "GigabitEthernet0/0/1": "eth1", "LoopBack0": "lo"}


def load_settings():
    with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
        return json.load(f)


class Recorder:
    def __init__(self):
        self.cmds = []

    def __call__(self, cmd):
        self.cmds.append(" ".join(cmd))
        return 0, ""

    def take(self):
        out, self.cmds = self.cmds, []
        return out


async def run(cli, *cmds):
    out = ""
    for cmd in cmds:
        out, _ = await cli.handle(cmd)
    return out


class HostNetTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.st = load_settings()
        self.dev = Device(self.st)
        self.mgr = SubscriberManager(self.dev)
        self.rec = Recorder()
        self.hn = HostNet(self.dev, MAP, runner=self.rec, exists=lambda nic: True, read_mac=lambda nic: "")
        await self.hn.start(poll_s=3600)
        self.cli = CliSession(self.dev, self.mgr)

    async def asyncTearDown(self):
        self.hn.stop()

    def test_desired(self):
        d = desired(["description X", "ip address 10.0.0.1 255.255.255.0", "ip address 10.0.1.1 24 sub",
                     "ipv6 address 2001:db8::1/64", "shutdown"])
        self.assertEqual(d, {"up": False, "dhcp": False, "v4": ["10.0.0.1/24", "10.0.1.1/24"],
                             "v6": ["2001:db8::1/64"], "arp": True})
        self.assertTrue(desired(["ip address dhcp-alloc"])["dhcp"])

    async def test_initial_apply_and_commit_diff(self):
        cmds = self.rec.take()
        self.assertIn("ip link set lo up", cmds)
        self.assertIn("ip -4 addr flush dev eth0", cmds)
        self.assertIn("ip -4 addr replace 192.168.36.1/24 dev eth0", cmds)
        self.assertIn("ip -4 addr replace 10.255.255.1/32 dev lo", cmds)
        self.assertNotIn("ip -4 addr flush dev lo", cmds)          # nunca apaga o 127.0.0.1
        await run(self.cli, "system-view", "interface GigabitEthernet0/0/0", "ip address 192.168.36.9 24",
                  "ipv6 enable", "ipv6 address 2001:db8:36::9/64", "quit", "interface GigabitEthernet0/0/1",
                  "ip address 172.16.0.2 30", "shutdown", "quit",
                  "ip route-static 0.0.0.0 0 192.168.36.254 description DEFAULT",
                  "ipv6 route-static :: 0 2001:db8:36::1", "commit")
        cmds = self.rec.take()
        self.assertIn("ip -4 addr del 192.168.36.1/24 dev eth0", cmds)
        self.assertIn("ip -4 addr replace 192.168.36.9/24 dev eth0", cmds)
        self.assertIn("ip -6 addr replace 2001:db8:36::9/64 dev eth0", cmds)
        self.assertIn("ip link set dev eth1 down", cmds)
        self.assertIn("ip -4 addr replace 172.16.0.2/30 dev eth1", cmds)
        self.assertIn("ip -4 route replace 0.0.0.0/0 via 192.168.36.254", cmds)
        self.assertIn("ip -6 route replace ::/0 via 2001:db8:36::1", cmds)
        self.assertNotIn("ip -4 addr flush dev eth0", cmds)        # commit só aplica a diferença
        # sem mudança: nenhum comando
        await run(self.cli, "description GERENCIA2", "commit")
        self.assertEqual(self.rec.take(), [])
        await run(self.cli, "undo ip route-static 0.0.0.0 0", "interface GigabitEthernet0/0/1", "undo shutdown",
                  "commit")
        cmds = self.rec.take()
        self.assertIn("ip -4 route del 0.0.0.0/0 via 192.168.36.254", cmds)
        self.assertIn("ip link set dev eth1 up", cmds)
        cfg = self.dev.running.render()
        self.assertIn("ipv6 route-static :: 0 2001:DB8:36::1", cfg)
        self.assertNotIn("ip route-static 0.0.0.0", cfg)

    async def test_dhcp_alloc_display_and_nas_ip(self):
        self.st["nas_ip"] = "auto"
        await run(self.cli, "system-view", "interface GigabitEthernet0/0/0", "ip address dhcp-alloc", "commit")
        self.assertEqual([ln for ln in self.dev.running.interfaces["GigabitEthernet0/0/0"]
                          if ln.startswith("ip address")], ["ip address dhcp-alloc"])
        self.assertIn("ip -4 addr del 192.168.36.1/24 dev eth0", self.rec.take())
        self.dev.host_addrs["GigabitEthernet0/0/0"] = ["10.20.30.40/24"]      # o que o DHCP entregou
        out = await run(self.cli, "display ip interface brief")
        self.assertRegex(out, r"GigabitEthernet0/0/0\s+10\.20\.30\.40/24\s+up\s+up")
        self.assertEqual(self.mgr._nas_ip(), "10.20.30.40")
        out = await run(self.cli, "display ip routing-table")
        self.assertRegex(out, r"10\.20\.30\.0/24 Direct\s+0\s+0\s+D\s+10\.20\.30\.40\s+GigabitEthernet0/0/0")
        out = await run(self.cli, "undo ip address dhcp-alloc", "commit")
        self.assertEqual(out, "")
        self.assertNotIn("ip address dhcp-alloc", self.dev.running.interfaces["GigabitEthernet0/0/0"])

    async def test_extra_loopback_becomes_dummy_interface(self):
        self.hn.exists = lambda nic: nic.startswith("eth") or nic == "lo"
        self.rec.take()
        await run(self.cli, "system-view", "interface LoopBack1", "ip address 172.16.0.1 255.255.255.255", "commit")
        cmds = self.rec.take()
        self.assertIn("ip link add LoopBack1 type dummy", cmds)
        self.assertIn("ip -4 addr replace 172.16.0.1/32 dev LoopBack1", cmds)
        self.assertEqual(self.hn.nic_of("LoopBack1"), "LoopBack1")
        await run(self.cli, "quit", "undo interface LoopBack1", "commit")
        self.assertIn("ip link del dev LoopBack1", self.rec.take())

    async def test_routing_table(self):
        await run(self.cli, "system-view", "ip route-static 8.8.8.0 24 192.168.36.254", "commit")
        out = await run(self.cli, "display ip routing-table")
        self.assertRegex(out, r"192\.168\.36\.0/24 Direct\s+0\s+0\s+D\s+192\.168\.36\.1\s+GigabitEthernet0/0/0")
        self.assertRegex(out, r"8\.8\.8\.0/24 Static\s+60\s+0\s+RD\s+192\.168\.36\.254\s+GigabitEthernet0/0/0")
        # entradas que o VRP sempre mostra: host e broadcast da sub-rede, LoopBack via 127.0.0.1 e InLoopBack0
        self.assertRegex(out, r"192\.168\.36\.1/32 Direct\s+0\s+0\s+D\s+127\.0\.0\.1\s+GigabitEthernet0/0/0")
        self.assertRegex(out, r"192\.168\.36\.255/32 Direct\s+0\s+0\s+D\s+127\.0\.0\.1\s+GigabitEthernet0/0/0")
        self.assertRegex(out, r"10\.255\.255\.1/32 Direct\s+0\s+0\s+D\s+127\.0\.0\.1\s+LoopBack0")
        self.assertRegex(out, r"127\.0\.0\.0/8 Direct\s+0\s+0\s+D\s+127\.0\.0\.1\s+InLoopBack0")
        out = await run(self.cli, "display ip routing-table protocol static")
        self.assertIn("8.8.8.0/24", out)
        self.assertNotIn("Direct", out)
        out = await run(self.cli, "undo ip route-static 9.9.9.0 24")
        self.assertIn("does not exist", out)


if __name__ == "__main__":
    unittest.main()


class UniqueMacTests(unittest.TestCase):
    """O MAC padrão do EVE (50:00:00:<nó>:00:<placa>) se repete entre labs; a VM troca por um único."""

    def test_replaces_only_eve_default_macs_and_keeps_seed(self):
        import tempfile
        settings = load_settings()
        dev = Device(settings, os.path.join(tempfile.mkdtemp(), "state.json"))
        macs = {"eth0": "50:00:00:01:00:00", "eth1": "50:00:00:01:00:01", "eth2": "52:54:00:12:34:56"}
        seed = os.path.join(tempfile.mkdtemp(), "mac-seed")
        mapping = {"GigabitEthernet0/0/0": "eth0", "GigabitEthernet0/0/1": "eth1",
                   "GigabitEthernet0/0/2": "eth2", "LoopBack0": "lo"}

        def build():
            rec = Recorder()
            hn = HostNet(dev, mapping, runner=rec, exists=lambda nic: True,
                         read_mac=macs.get, mac_seed_file=seed)
            hn.fix_macs()
            return hn, rec.take()

        hn, cmds = build()
        self.assertEqual(set(hn.macs), {"eth0", "eth1"})          # eth2 já tinha MAC próprio, lo nunca
        new0, new1 = hn.macs["eth0"], hn.macs["eth1"]
        self.assertTrue(new0.startswith("02:") and new0.endswith(":01:00") and new1.endswith(":01:01"))
        self.assertEqual(new0[:11], new1[:11])                       # mesma semente por VM
        self.assertIn(f"ip link set dev eth0 address {new0}", cmds)
        self.assertFalse(any("eth2" in c or " lo " in c for c in cmds))
        hn2, _ = build()                                             # reboot: mesmo MAC
        self.assertEqual(hn2.macs, hn.macs)


class Dot1qVlanTests(unittest.IsolatedAsyncioTestCase):
    """Subinterface com dot1q/QinQ vira uma VLAN de verdade na placa da VM (eth3.500, eth3.100.200)."""

    async def asyncSetUp(self):
        self.dev = Device(load_settings())
        self.rec = Recorder()
        mapping = {"GigabitEthernet0/0/0": "eth0", "GigabitEthernet0/0/3": "eth3"}
        self.hn = HostNet(self.dev, mapping, runner=self.rec, exists=lambda nic: nic in ("eth0", "eth3"),
                          read_mac=lambda nic: "")
        await self.hn.start(poll_s=3600)
        self.cli = CliSession(self.dev, SubscriberManager(self.dev))
        self.rec.take()

    async def asyncTearDown(self):
        self.hn.stop()

    async def test_vlan_type_dot1q_creates_vlan_link_with_ip(self):
        await run(self.cli, "system-view", "interface GigabitEthernet0/0/3.500", "vlan-type dot1q 500",
                  "ip address 10.50.0.1 30", "commit")
        cmds = self.rec.take()
        self.assertIn("ip link add link eth3 name eth3.500 type vlan id 500", cmds)
        self.assertIn("ip -4 addr replace 10.50.0.1/30 dev eth3.500", cmds)
        self.assertNotIn("ip link set dev eth3.500 arp off", cmds)
        self.assertTrue(self.dev.if_oper_up("GigabitEthernet0/0/3.500"))
        await run(self.cli, "shutdown", "commit")
        self.assertIn("ip link set dev eth3.500 down", self.rec.take())
        await run(self.cli, "quit", "undo interface GigabitEthernet0/0/3.500", "commit")
        self.assertIn("ip link del dev eth3.500", self.rec.take())

    async def test_termination_needs_arp_broadcast_and_qinq_stacks(self):
        await run(self.cli, "system-view", "interface GigabitEthernet0/0/3.501", "control-vid 501 dot1q-termination",
                  "dot1q termination vid 501", "ip address 10.51.0.1 24", "commit")
        cmds = self.rec.take()
        self.assertIn("ip link add link eth3 name eth3.501 type vlan id 501", cmds)
        self.assertIn("ip link set dev eth3.501 arp off", cmds)        # sem arp broadcast enable não há ARP
        await run(self.cli, "arp broadcast enable", "commit")
        self.assertIn("ip link set dev eth3.501 arp on", self.rec.take())
        await run(self.cli, "quit", "interface GigabitEthernet0/0/3.502", "qinq termination pe-vid 100 ce-vid 200",
                  "arp broadcast enable", "ip address 10.52.0.1 24", "commit")
        cmds = self.rec.take()
        self.assertIn("ip link add link eth3 name eth3.100 type vlan id 100", cmds)
        self.assertIn("ip link add link eth3.100 name eth3.100.200 type vlan id 200", cmds)
        self.assertIn("ip -4 addr replace 10.52.0.1/24 dev eth3.100.200", cmds)

    async def test_port_without_nic_is_down(self):
        self.assertTrue(self.dev.if_phy_up("GigabitEthernet0/0/3"))
        self.assertFalse(self.dev.if_phy_up("GigabitEthernet0/0/6"))      # sem placa ligada na VM
        out = await run(self.cli, "display interface brief")
        self.assertRegex(out, r"GigabitEthernet0/0/6\s+down\s+down")
