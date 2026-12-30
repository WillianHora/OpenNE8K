"""Inicia o simulador:  python -m huawei_sim --config config.json

Com "instances" no config.json, sobe vários BRAS no mesmo processo (cada um com portas próprias).
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import json
import os
import signal

from . import radius as R
from .bgp import BgpSpeaker
from .hostnet import HostNet
from .pppoe import PppoeServer
from .netflow import NetFlowExporter
from .notify import Syslog
from .radius import DynAuthServer
from .snmp import SnmpAgent, TrapSender
from .state import Device
from .subscribers import SubscriberManager
from .transports import start_ssh, start_telnet


def deep_merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def build_instances(settings: dict, state_file: str):
    """Lista de (settings, arquivo_de_estado) — uma por BRAS."""
    instances = settings.get("instances")
    if not instances:
        return [(settings, state_file)]
    base = {k: v for k, v in settings.items() if k != "instances"}
    out = []
    root, ext = os.path.splitext(state_file)
    for i, over in enumerate(instances, 1):
        s = deep_merge(base, over)
        name = s.get("initial_config", {}).get("sysname", f"bras{i}")
        out.append((s, f"{root}_{name}{ext}"))
    return out


class Instance:
    def __init__(self, settings, state_file, reset=False):
        self.settings = settings
        self.state_file = state_file
        if reset:
            for f in (state_file, self.sessions_file):
                if os.path.exists(f):
                    os.remove(f)
        self.dev = Device(settings, state_file=state_file)
        self.mgr = SubscriberManager(self.dev)
        self.servers = []
        self.lines = []
        self.bgp = None
        self.netflow = None
        self.hostnet = None
        self.pppoe = None
        self.persist = settings.get("restart_behavior", "clean") == "persist"

    @property
    def sessions_file(self):
        root, ext = os.path.splitext(self.state_file)
        return f"{root}_sessions{ext}"

    async def start(self):
        st, dev, mgr = self.settings, self.dev, self.mgr
        listen = st.get("listen", "0.0.0.0")
        ports = st.get("ports", {})
        loop = asyncio.get_running_loop()

        if st.get("host_interfaces"):
            self.hostnet = await HostNet(dev, st["host_interfaces"],
                                         unique_mac=st.get("host_unique_mac", True),
                                         mac_seed_file=st.get("host_mac_seed_file", "mac-seed")).start()
            self.lines.append("Rede     : " + ", ".join(f"{k}={v}" for k, v in st["host_interfaces"].items()))
            pcfg = st.get("pppoe", {})
            if pcfg.get("enabled", True):
                try:
                    self.pppoe = await PppoeServer(dev, mgr, st["host_interfaces"], settings=pcfg).start()
                    links = ", ".join(f"{v[0]} ({k})" for k, v in self.pppoe.links.items()) or \
                        "nenhuma interface com pppoe-server bind"
                    self.lines.append(f"PPPoE    : servidor ativo em {links}")
                except OSError as e:
                    self.pppoe = None
                    self.lines.append(f"PPPoE    : desativado ({e}; precisa de root e /dev/net/tun)")

        if st.get("syslog", {}).get("enabled"):
            sl = st["syslog"]
            await Syslog(dev, sl["server"], sl.get("port", 514), sl.get("facility", 23), sl.get("all_events", False)).start()
            self.lines.append(f"Syslog   : {sl['server']}:{sl.get('port', 514)}")

        self.servers.append(await start_telnet(dev, mgr, listen, ports.get("telnet", 2323)))
        ssh = await start_ssh(dev, mgr, listen, ports.get("ssh", 2222), st.get("ssh_host_key", "ssh_host_key"))

        coa_cfg = st.get("coa", {})
        if coa_cfg.get("enabled", True):
            self.coa_listen = listen
            self.coa_base_port = coa_cfg.get("port", 3799)
            await self._coa_sync()
            dev.listeners.append(self._coa_on_event)
            self.lines.append(f"CoA/DM   : UDP {self.coa_base_port}; aceito so dos IPs em 'radius-server authorization' "
                              f"({len(dev.running.radius_authorizations)} configurado(s))")

        snmp_cfg = st.get("snmp", {})
        if snmp_cfg.get("enabled"):
            # o socket fica aberto sempre; quem decide se responde é o 'snmp-agent' da configuração
            agent = SnmpAgent(dev, snmp_cfg)
            await loop.create_datagram_endpoint(lambda: agent, local_addr=(listen, snmp_cfg.get("port", 1161)))
            traps = await TrapSender(dev, snmp_cfg).start()
            traps.send(traps.oids["cold-start"])
            sn = dev.running.snmp
            self.lines.append(f"SNMP     : UDP {snmp_cfg.get('port', 1161)} ("
                              + (f"snmp-agent {'/'.join(sn['versions'])}, {len(sn['communities'])} community(s), "
                                 f"{len(sn['usm_users'])} usm-user(s), {len(sn['targets'])} target-host(s))"
                                 if sn["enabled"] else "snmp-agent desligado na configuração)"))

        bgp_cfg = st.get("bgp", {})
        if bgp_cfg.get("enabled", True):
            self.bgp = await BgpSpeaker(dev, bgp_cfg).start(listen)
            b = dev.running.bgp
            passive = (f"TCP {self.bgp.listen_port}" if not self.bgp.listen_error else
                       f"so ativo (porta {self.bgp.listen_port} indisponivel: {self.bgp.listen_error})")
            self.lines.append(f"BGP      : {passive}, AS {b['asn'] if b['asn'] is not None else '(nao configurado)'}"
                              f", router-id {self.bgp.router_id}, {len(b['peers'])} peer(s)")

        nf_cfg = st.get("netflow", {})
        if nf_cfg.get("enabled", True):
            self.netflow = await NetFlowExporter(dev, nf_cfg).start()
            ns = dev.running.netstream
            hosts = ", ".join(f"{h}:{pt}" for h, pt in ns["hosts"])
            self.lines.append(f"NetFlow  : versao {ns['version']} -> "
                              f"{hosts or 'sem coletor (ip netstream export host <ip> <porta>)'}")

        if self.persist:
            mgr.credentials.update(dev.load_sessions(self.sessions_file))
            restored = len(dev.sessions)
            self.lines.append(f"Sessoes  : {restored} restauradas (restart_behavior=persist)")
        else:
            res = await mgr.accounting_onoff(R.ACCT_ON)
            if res:
                self.lines.append("Acct-On  : " + ", ".join(f"{g} {'ok' if ok else 'sem resposta'}"
                                                         for g, ok in res.items()))

        mgr.spawn(mgr.traffic_loop())
        mgr.spawn(mgr.acct_cache_loop())
        if self.persist:
            mgr.spawn(self._persist_loop())

        self.lines = [
            f"SSH      : porta {ports.get('ssh', 2222)} {'(ativo)' if ssh else '(desativado: pip install asyncssh)'}",
            f"Telnet   : porta {ports.get('telnet', 2323)}",
            f"CoA/DM   : UDP {coa_cfg.get('port', 3799)} {'(ativo)' if coa_cfg.get('enabled', True) else '(desativado)'}",
        ] + self.lines

    def coa_secret(self, client_ip: str, port: int | None = None):
        """CoA/DM só de quem está em 'radius-server authorization <ip> ...', como no NE8000: outro IP de
        origem, ou pacote que chegou numa porta diferente do destination-port configurado, é descartado
        sem resposta. Devolve a entrada do authorization (o secret está em "key")."""
        auth = self.dev.running.radius_authorizations.get(client_ip)
        if not auth:
            return None
        want = auth.get("port", 3799)
        base = getattr(self, "coa_base_port", 3799)
        if port is not None and port != want and not (want == 3799 and port == base):
            self.dev.coa_stats["wrong_port"] = self.dev.coa_stats.get("wrong_port", 0) + 1
            self.dev.log("coa-wrong-port", client=client_ip, port=port, expected=want)
            return False
        return dict(auth)

    def _coa_ports(self) -> set:
        ports = {self.coa_base_port}
        for a in self.dev.running.radius_authorizations.values():
            p = a.get("port", 3799)
            if p != 3799:
                ports.add(p)
        return ports

    async def _coa_sync(self):
        """Uma escuta UDP por destination-port em uso (3799 = a porta base do config.json)."""
        if not hasattr(self, "coa_transports"):
            self.coa_transports = {}
        want = self._coa_ports()
        loop = asyncio.get_running_loop()
        for port in sorted(want - set(self.coa_transports)):
            try:
                t, _ = await loop.create_datagram_endpoint(
                    lambda: DynAuthServer(self.coa_secret, self.mgr.dyn_auth, self.dev.log, self.dev.coa_stats),
                    local_addr=(self.coa_listen, port))
                self.coa_transports[port] = t
            except OSError as e:
                self.dev.log("coa-listen-error", port=port, error=str(e))
        for port in set(self.coa_transports) - want:
            self.coa_transports.pop(port).close()

    def _coa_on_event(self, ev):
        if ev.get("event") == "commit":
            asyncio.ensure_future(self._coa_sync())

    async def _persist_loop(self):
        while True:
            await asyncio.sleep(15)
            self.dev.save_sessions(self.sessions_file, self.mgr.credentials)

    async def stop(self):
        if self.pppoe:
            self.pppoe.stop()
        if self.hostnet:
            self.hostnet.stop()
        if self.bgp:
            await self.bgp.stop()
        if self.netflow:
            await self.netflow.stop()
        if self.persist:
            self.dev.save_sessions(self.sessions_file, self.mgr.credentials)
        else:
            await self.mgr.flush_acct_cache()
            await self.mgr.accounting_onoff(R.ACCT_OFF)
        for s in self.servers:
            s.close()
        for t in getattr(self, "coa_transports", {}).values():
            t.close()


async def main_async(args):
    with open(args.config, encoding="utf-8") as f:
        settings = json.load(f)
    insts = [Instance(s, sf, args.reset) for s, sf in build_instances(settings, args.state)]
    # Ctrl+C e "systemctl stop" (SIGTERM) encerram do mesmo jeito: Accounting-Off / salvar sessões.
    # Também cobre o caso em que o processo herdou SIGINT ignorado (iniciado em segundo plano).
    if os.name != "nt":
        main_task = asyncio.current_task()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, main_task.cancel)
            except (NotImplementedError, RuntimeError, ValueError):
                pass
    for inst in insts:
        await inst.start()
    for inst in insts:
        st = inst.settings
        print(f"\n huawei-sim ({st.get('model', 'NetEngine 8000')}) em execucao - sysname {inst.dev.running.sysname}")
        for ln in inst.lines:
            print("   " + ln)
    print(" Ctrl+C para sair.\n")
    try:
        await asyncio.gather(*(s.serve_forever() for i in insts for s in i.servers))
    except asyncio.CancelledError:
        pass
    finally:
        print(" Encerrando (Accounting-Off / salvando sessoes)...")
        for inst in insts:
            try:
                await asyncio.wait_for(inst.stop(), 15)
            except (asyncio.TimeoutError, Exception):  # noqa: BLE001
                pass


def main():
    ap = argparse.ArgumentParser(description="Simulador CLI Huawei NE40E/NE8000 (BRAS PPPoE)")
    ap.add_argument("--config", default="config.json")
    ap.add_argument("--state", default="sim_state.json", help="config salva pelo commit/save")
    ap.add_argument("--reset", action="store_true", help="ignora o estado salvo e volta ao config.json")
    args = ap.parse_args()
    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
