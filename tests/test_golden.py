"""Compara as saídas dos comandos display com arquivos de referência em tests/golden/.

Para que o parser do huaweibox funcione igual no simulador e no NE8000, cole em tests/golden/<arquivo>.txt
a saída REAL do equipamento (trocando logins, IPs e MACs pelos do cenário abaixo) e ajuste o simulador até o
teste passar. Datas, horários, tempo online e Acct-Session-Id são mascarados antes da comparação.

Regenerar as referências a partir do simulador:  UPDATE_GOLDEN=1 python -m unittest tests.test_golden
"""
import asyncio
import copy
import json
import os
import re
import unittest

from huawei_sim.cli import CliSession
from huawei_sim.state import Device, LocalUser
from huawei_sim.subscribers import SubscriberManager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOLDEN = os.path.join(ROOT, "tests", "golden")

CASES = {
    "display_access_user": "display access-user",
    "display_access_user_verbose": "display access-user username teste@isp1 verbose",
    "display_ip_pool": "display ip pool",
    "display_ip_pool_name": "display ip pool name pool1",
    "display_ip_pool_used": "display ip pool name pool1 used",
    "display_domain": "display domain",
    "display_domain_name": "display domain name isp1",
    "display_local_user": "display local-user",
    "display_radius_configuration": "display radius-server configuration",
    "display_current_configuration": "display current-configuration",
    "display_access_user_statistics": "display access-user statistics",
    "display_ipv6_pool": "display ipv6 pool",
    "display_qos_profile": "display qos-profile configuration",
    "display_ip_interface_brief": "display ip interface brief",
    "display_interface_brief": "display interface brief",
}

MASKS = [
    (re.compile(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}"), "<DATETIME>"),
    (re.compile(r"(Online time \(h:min:sec\)\s+: )\S+"), r"\1<ONLINE>"),
    (re.compile(r"(Acct-session-id\s+: )\S+"), r"\1<ACCTID>"),
    (re.compile(r"(Software Version )\S+"), r"\1<VER>"),
]


def normalize(text: str) -> str:
    for rx, rep in MASKS:
        text = rx.sub(rep, text)
    return "\n".join(ln.rstrip() for ln in text.replace("\r\n", "\n").strip("\n").split("\n"))


async def scenario():
    with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
        st = json.load(f)
    dev = Device(copy.deepcopy(st), state_file=None)
    mgr = SubscriberManager(dev)
    import random
    random.seed(1)
    dev.running.local_users["cliente2@isp1"] = LocalUser("cliente2@isp1", "x", ["ppp"])
    await mgr.login("teste@isp1", "Huawei@123", mac="00:e0:fc:12:34:56")
    await mgr.login("cliente2@isp1", "x", mac="00:e0:fc:ab:cd:ef", interface="GigabitEthernet0/0/3.200", vlan=200)
    return dev, mgr


class Golden(unittest.IsolatedAsyncioTestCase):
    async def test_outputs(self):
        dev, mgr = await scenario()
        cli = CliSession(dev, mgr)
        update = os.environ.get("UPDATE_GOLDEN") == "1"
        os.makedirs(GOLDEN, exist_ok=True)
        for name, cmd in CASES.items():
            out, _ = await cli.handle(cmd)
            path = os.path.join(GOLDEN, name + ".txt")
            if update or not os.path.exists(path):
                with open(path, "w", encoding="utf-8", newline="\n") as f:
                    f.write(f"# {cmd}\n" + normalize(out) + "\n")
                continue
            with open(path, encoding="utf-8") as f:
                lines = f.read().split("\n")
            expected = "\n".join(ln for ln in lines if not ln.startswith("# "))
            with self.subTest(cmd=cmd):
                self.assertEqual(normalize(out), normalize(expected), f"saida diferente de {path}")
        await mgr.drain()


if __name__ == "__main__":
    asyncio.run(scenario())
    unittest.main()
