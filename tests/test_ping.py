"""ping, tracert e display arp usam a rede de verdade (nada de respostas inventadas)."""
import copy
import json
import os
import shutil
import unittest

from huawei_sim.cli import CliSession
from huawei_sim.state import Device
from huawei_sim.subscribers import SubscriberManager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class PingTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
            self.dev = Device(copy.deepcopy(json.load(f)), state_file=None)
        self.c = CliSession(self.dev, SubscriberManager(self.dev))

    async def run_cmd(self, cmd):
        out, _ = await self.c.handle(cmd)
        return out

    @unittest.skipUnless(shutil.which("ping"), "sem o comando ping")
    async def test_ping_reachable_and_unreachable(self):
        out = await self.run_cmd("ping -c 2 -s 100 127.0.0.1")
        self.assertIn("Reply from 127.0.0.1: bytes=100 Sequence=2", out)
        self.assertIn("2 packet(s) received", out)
        self.assertIn("round-trip min/avg/max", out)
        # 192.0.2.0/24 (TEST-NET-1) não responde: antes o simulador inventava 5 respostas
        out = await self.run_cmd("ping -c 2 -t 300 192.0.2.77")
        self.assertEqual(out.count("Request time out"), 2)
        self.assertIn("0 packet(s) received", out)
        self.assertIn("100.00% packet loss", out)
        self.assertNotIn("round-trip", out)

    async def test_ping_parameter_errors(self):
        self.assertIn("Wrong parameter", await self.run_cmd("ping -x 3 10.0.0.1"))
        self.assertIn("Wrong parameter", await self.run_cmd("ping -c 0 10.0.0.1"))
        self.assertIn("not a local address", await self.run_cmd("ping -a 9.9.9.9 10.0.0.1"))
        self.assertIn("does not exist", await self.run_cmd("ping -i GigabitEthernet0/0/9 10.0.0.1"))

    async def test_display_arp_lists_own_addresses(self):
        out = await self.run_cmd("display arp")
        self.assertRegex(out, r"192\.168\.36\.1\s+\S+\s+I -\s+GE0/0/0")
        self.assertIn("Interface:1", out)
        self.assertNotIn("10.255.255.1", out)                    # LoopBack não entra na tabela ARP


if __name__ == "__main__":
    unittest.main()
