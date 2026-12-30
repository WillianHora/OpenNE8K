"""Aplica a configuração da CLI nas placas de rede reais (uso em VM: EVE-NG, PNETLab, GNS3).

Ativado por "host_interfaces" no config.json, que liga cada interface simulada a uma placa Linux:
    "host_interfaces": {"GigabitEthernet0/0/0": "eth0", "GigabitEthernet0/0/1": "eth1", "LoopBack0": "lo"}

A cada commit (e ao iniciar):
  - ip address A M [sub] / ipv6 address X/len -> endereços na placa (só os que o simulador colocou saem)
  - ip address dhcp-alloc                     -> cliente DHCP na placa (dhcpcd, dhclient ou udhcpc)
  - shutdown / undo shutdown                  -> ip link set down/up
  - ip route-static / ipv6 route-static       -> rotas no kernel
Ao iniciar, troca o MAC padrão do EVE-NG (50:00:00:<nó>:00:<placa>, igual em todo lab) por um MAC
único e fixo da VM (02:xx:xx:xx:<nó>:<placa>), guardado em "mac_seed_file". Sem isso, dois nós 1 de
labs diferentes ligados na mesma rede física (pnet/Cloud) disputam o mesmo MAC.
Precisa de root (CAP_NET_ADMIN). Sem "host_interfaces", nada disso roda.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import shutil
import subprocess

from . import ifcfg

EVE_DEFAULT_MAC = "50:00:00:"


def _run(cmd: list[str]) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return p.returncode, (p.stdout + p.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)


def _read_mac(nic: str) -> str:
    try:
        with open(f"/sys/class/net/{nic}/address") as f:
            return f.read().strip()
    except OSError:
        return ""


def desired(lines: list[str]) -> dict:
    """Estado desejado de uma interface a partir das linhas de configuração."""
    v4, v6, dhcp = [], [], False
    for ln in lines:
        t = ln.split()
        if t[:2] == ["ip", "address"]:
            if len(t) >= 3 and t[2] == "dhcp-alloc":
                dhcp = True
            elif len(t) >= 4:
                try:
                    v4.append(str(ipaddress.IPv4Interface(f"{t[2]}/{t[3]}")))
                except ValueError:
                    pass
        elif t[:2] == ["ipv6", "address"] and len(t) >= 3 and "/" in t[2]:
            try:
                v6.append(str(ipaddress.IPv6Interface(t[2])))
            except ValueError:
                pass
    return {"up": not any(ln.strip() == "shutdown" for ln in lines), "dhcp": dhcp, "v4": v4, "v6": v6,
            "arp": not ifcfg.needs_arp_broadcast(lines)}


class HostNet:
    def __init__(self, dev, mapping: dict, runner=None, exists=None, read_mac=None,
                 unique_mac: bool = True, mac_seed_file: str = "mac-seed"):
        self.dev = dev
        self.unique_mac = unique_mac
        self.mac_seed_file = mac_seed_file
        self.read_mac = read_mac or _read_mac
        self.macs: dict[str, str] = {}          # placa -> MAC trocado (antigo, novo)
        self.map = dict(mapping)
        self.run = runner or _run
        self.exists = exists or (lambda nic: os.path.exists(f"/sys/class/net/{nic}"))
        self.applied: dict[str, dict] = {}      # placa -> estado aplicado
        self.routes: set[tuple] = set()         # (prefixo, next-hop) aplicadas
        self.bgp_routes: dict[str, str] = {}    # prefixo -> next-hop das rotas BGP instaladas no kernel
        self._bgp_seen = None
        self.dhcp_running: set[str] = set()
        self.vlan_links: dict[str, str] = {}    # subinterface -> placa VLAN criada (eth3.500, eth1.100.200)
        self.loop_links: dict[str, str] = {}    # LoopBack N (fora do mapa) -> placa dummy criada (LoopBack1)
        self.errors: list[str] = []
        self.task = None
        dev.hostnet = self

    # ---- ciclo de vida
    async def start(self, poll_s: float = 3.0):
        self.ip("link", "set", "lo", "up")
        if self.unique_mac:
            self.fix_macs()
        self.apply()
        self.dev.listeners.append(self._on_event)
        self.task = asyncio.get_running_loop().create_task(self._poll(poll_s))
        return self

    def stop(self):
        if self.task:
            self.task.cancel()
        for nic in list(self.dhcp_running):
            self._dhcp_stop(nic)

    def _on_event(self, ev):
        if ev.get("event") == "commit":
            self.apply()

    def ip(self, *args) -> bool:
        rc, out = self.run(["ip", *args])
        if rc != 0:
            msg = f"ip {' '.join(args)}: {out}"
            self.errors = (self.errors + [msg])[-50:]
            self.dev.log("hostnet-error", command="ip " + " ".join(args), error=out)
        return rc == 0

    # ---- MAC único
    def _seed(self) -> bytes:
        try:
            with open(self.mac_seed_file, "rb") as f:
                seed = f.read(3)
            if len(seed) == 3:
                return seed
        except OSError:
            pass
        seed = os.urandom(3)
        try:
            with open(self.mac_seed_file, "wb") as f:
                f.write(seed)
        except OSError as e:
            self.dev.log("hostnet-error", command="mac-seed", error=str(e))
        return seed

    def fix_macs(self):
        seed = None
        for nic in self.map.values():
            if nic == "lo" or not self.exists(nic):
                continue
            mac = (self.read_mac(nic) or "").lower()
            if not mac.startswith(EVE_DEFAULT_MAC):
                continue
            seed = seed or self._seed()
            parts = mac.split(":")
            new = "02:%02x:%02x:%02x:%s:%s" % (seed[0], seed[1], seed[2], parts[3], parts[5])
            self.ip("link", "set", "dev", nic, "down")
            if self.ip("link", "set", "dev", nic, "address", new):
                self.macs[nic] = new
                self.dev.log("hostnet-mac", interface=nic, old=mac, new=new)

    # ---- subinterfaces dot1q/QinQ como VLAN no Linux
    def nic_of(self, sim: str) -> str | None:
        return self.map.get(sim) or self.vlan_links.get(sim) or self.loop_links.get(sim)

    def _has(self, nic):
        return nic in self.vlan_links.values() or nic in self.loop_links.values() or self.exists(nic)

    def _sync_loopbacks(self, cfg):
        """Cada LoopBack N fora do mapa (o LoopBack0 usa o 'lo') vira uma placa dummy com o mesmo nome no Linux,
        para que os endereços dela respondam a ping, BGP e rotas de verdade."""
        want = [sim for sim in cfg.interfaces if sim.startswith("LoopBack") and sim not in self.map]
        for sim, link in list(self.loop_links.items()):
            if sim not in want:
                self.ip("link", "del", "dev", link)
                del self.loop_links[sim]
                self.applied.pop(link, None)
        for sim in want:
            if sim in self.loop_links:
                continue
            if not self.exists(sim):
                self.ip("link", "add", sim, "type", "dummy")
            self.ip("link", "set", "dev", sim, "up")
            self.loop_links[sim] = sim
            self.dev.log("hostnet-loopback", interface=sim)

    def _sync_vlans(self, cfg):
        want = {}
        for sim, lines in cfg.interfaces.items():
            if "." not in sim:
                continue
            parent = self.map.get(sim.split(".")[0])
            tags = ifcfg.linux_tags(lines)
            if not parent or parent == "lo" or not tags or not self.exists(parent):
                continue
            want[sim] = (parent, tags, ".".join([parent, *map(str, tags)]))
        for sim, link in list(self.vlan_links.items()):
            if sim not in want or want[sim][2] != link:
                self.ip("link", "del", "dev", link)
                if link.count(".") == 2:                       # QinQ: apaga a VLAN externa se ninguém mais usa
                    outer = link.rsplit(".", 1)[0]
                    if not any(v != link and v.startswith(outer + ".") for v in self.vlan_links.values()):
                        self.ip("link", "del", "dev", outer)
                del self.vlan_links[sim]
                self.applied.pop(link, None)
        for sim, (parent, tags, link) in want.items():
            if sim in self.vlan_links:
                continue
            self.ip("link", "set", "dev", parent, "up")
            base = parent
            for tag in tags:
                name = f"{base}.{tag}"
                if not self.exists(name) and name not in self.vlan_links.values():
                    self.ip("link", "add", "link", base, "name", name, "type", "vlan", "id", str(tag))
                self.ip("link", "set", "dev", name, "up")
                base = name
            self.vlan_links[sim] = link
            self.dev.log("hostnet-vlan", interface=sim, link=link)

    # ---- aplicação
    def apply(self):
        cfg = self.dev.running
        self._sync_vlans(cfg)
        self._sync_loopbacks(cfg)
        for sim, nic in [*self.map.items(), *self.vlan_links.items(), *self.loop_links.items()]:
            if not self._has(nic):
                continue
            want = desired(cfg.interfaces.get(sim, []))
            if nic == "lo" or sim.startswith("LoopBack"):
                want["up"], want["dhcp"], want["arp"] = True, False, True
            have = self.applied.get(nic)
            if have == want:
                continue
            first = have is None
            have = have or {"up": None, "dhcp": False, "v4": [], "v6": [], "arp": True}
            if want["up"] != have["up"]:
                self.ip("link", "set", "dev", nic, "up" if want["up"] else "down")
            if want["arp"] != have["arp"] or (first and not want["arp"]):
                self.ip("link", "set", "dev", nic, "arp", "on" if want["arp"] else "off")
            if want["dhcp"] and not have["dhcp"]:
                self._dhcp_start(nic)
            elif have["dhcp"] and not want["dhcp"]:
                self._dhcp_stop(nic)
                self.dev.host_addrs.pop(sim, None)
            if first and nic != "lo" and not want["dhcp"]:
                self.ip("-4", "addr", "flush", "dev", nic)
                self.ip("-6", "addr", "flush", "dev", nic, "scope", "global")
            for fam, key in (("-4", "v4"), ("-6", "v6")):
                for a in have[key]:
                    if a not in want[key]:
                        self.ip(fam, "addr", "del", a, "dev", nic)
                for a in want[key]:
                    if a not in have[key] or first:
                        self.ip(fam, "addr", "replace", a, "dev", nic)
            self.applied[nic] = want
        self._apply_routes()

    def _apply_routes(self):
        want = {(r["prefix"], r["nh"]) for r in self.dev.running.static_routes}
        for prefix, nh in self.routes - want:
            fam = "-6" if ":" in prefix else "-4"
            if nh == "NULL0":
                self.ip(fam, "route", "del", "blackhole", prefix)
            else:
                self.ip(fam, "route", "del", prefix, "via", nh)
        for prefix, nh in want - self.routes:
            fam = "-6" if ":" in prefix else "-4"
            if nh == "NULL0":
                self.ip(fam, "route", "replace", "blackhole", prefix)
            else:
                self.ip(fam, "route", "replace", prefix, "via", nh)
        self.routes = want
        self.apply_bgp_routes(force=True)

    # Rotas aprendidas por BGP no kernel. Métrica 255 (preferência do BGP no VRP): a rota estática (métrica 0)
    # para o mesmo prefixo continua valendo, como no equipamento (estática 60 ganha de BGP 255).
    BGP_METRIC = "255"

    def apply_bgp_routes(self, force=False):
        sp = self.dev.bgp
        version = sp.rib_version if sp else None
        if not force and version == self._bgp_seen:
            return
        self._bgp_seen = version
        want = {}
        if sp is not None:
            for af in ("ipv4", "ipv6"):
                want.update(sp.fib_routes(af))
        for prefix, nh in list(self.bgp_routes.items()):
            if prefix not in want:
                fam = "-6" if ":" in prefix else "-4"
                self.ip(fam, "route", "del", prefix, "proto", "bgp", "metric", self.BGP_METRIC)
                del self.bgp_routes[prefix]
        for prefix, nh in want.items():
            if self.bgp_routes.get(prefix) == nh:
                continue
            fam = "-6" if ":" in prefix else "-4"
            if self.ip(fam, "route", "replace", prefix, "via", nh, "proto", "bgp", "metric", self.BGP_METRIC):
                self.bgp_routes[prefix] = nh

    # ---- DHCP
    def _dhcp_start(self, nic):
        if shutil.which("dhcpcd"):
            cmd = ["dhcpcd", "-4", "-b", nic]
        elif shutil.which("dhclient"):
            cmd = ["dhclient", "-4", "-nw", "-pf", f"/run/dhclient.{nic}.pid", nic]
        elif shutil.which("udhcpc"):
            cmd = ["udhcpc", "-b", "-i", nic, "-p", f"/run/udhcpc.{nic}.pid"]
        else:
            self.dev.log("hostnet-error", command="dhcp", error="nenhum cliente DHCP instalado")
            return
        rc, out = self.run(cmd)
        if rc == 0:
            self.dhcp_running.add(nic)
        else:
            self.dev.log("hostnet-error", command=" ".join(cmd), error=out)

    def _dhcp_stop(self, nic):
        if shutil.which("dhcpcd"):
            self.run(["dhcpcd", "-k", nic])
        elif shutil.which("dhclient"):
            self.run(["dhclient", "-r", "-pf", f"/run/dhclient.{nic}.pid", nic])
        else:
            self.run(["pkill", "-f", f"udhcpc.*{nic}"])
        self.ip("-4", "addr", "flush", "dev", nic)
        self.dhcp_running.discard(nic)

    async def _poll(self, every):
        """Atualiza os endereços aprendidos por DHCP (display ip interface brief, NAS-IP, router-id) e
        instala no kernel as rotas que o BGP aprendeu."""
        while True:
            await asyncio.sleep(every)
            self.apply_bgp_routes()
            for sim, nic in self.map.items():
                if nic not in self.dhcp_running:
                    continue
                try:
                    p = await asyncio.create_subprocess_exec("ip", "-4", "-o", "addr", "show", "dev", nic,
                                                             stdout=asyncio.subprocess.PIPE,
                                                             stderr=asyncio.subprocess.DEVNULL)
                    out, _ = await p.communicate()
                except OSError:
                    continue
                addrs = [ln.split()[3] for ln in out.decode().splitlines() if " inet " in ln]
                if addrs != self.dev.host_addrs.get(sim):
                    self.dev.host_addrs[sim] = addrs
                    self.dev.log("dhcp-address", interface=sim, address=",".join(addrs) or "-")

    def stats(self, sim: str) -> dict | None:
        """Contadores reais da placa (ou VLAN) da interface, lidos do Linux."""
        nic = self.nic_of(sim)
        if not nic or nic == "lo":
            return None
        out = {}
        try:
            for k, f in (("in_octets", "rx_bytes"), ("out_octets", "tx_bytes"), ("in_pkts", "rx_packets"),
                         ("out_pkts", "tx_packets")):
                with open(f"/sys/class/net/{nic}/statistics/{f}") as fh:
                    out[k] = int(fh.read())
        except (OSError, ValueError):
            return None
        return out

    def mac_of(self, sim: str) -> str | None:
        nic = self.nic_of(sim)
        if not nic or nic == "lo":
            return None
        return self.macs.get(nic) or self.read_mac(nic.split(".")[0]) or None

    def status(self) -> dict:
        return {"map": self.map, "vlans": self.vlan_links, "loopbacks": self.loop_links, "macs": self.macs, "applied": self.applied, "routes": sorted(self.routes),
                "dhcp": sorted(self.dhcp_running), "dhcp_addresses": self.dev.host_addrs, "errors": self.errors[-10:]}
