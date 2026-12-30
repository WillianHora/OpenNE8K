"""Linhas de configuração das interfaces: tipo da interface, ordem canônica e forma de exibição do VRP8.

A configuração de cada interface continua sendo uma lista de linhas (o resto do simulador lê essas linhas),
mas a CLI só grava comandos conhecidos, sem repetição, e o display segue a ordem fixa do equipamento,
independente da ordem em que os comandos foram digitados. As linhas do bloco bas são gravadas com um
espaço na frente (" access-type ...").
"""
from __future__ import annotations

import re

MGMT_DEFAULT = "GigabitEthernet0/0/0"


def if_kind(name: str, mgmt: str = MGMT_DEFAULT) -> str:
    """Visão da CLI para a interface: interface (física/Eth-Trunk), subif, mgmtif, loopif, vtif ou nullif."""
    if name == mgmt:
        return "mgmtif"
    if "." in name:
        return "subif"
    if name.startswith("LoopBack"):
        return "loopif"
    if name.startswith("Virtual-Template"):
        return "vtif"
    if name.startswith("NULL"):
        return "nullif"
    return "interface"


def is_physical(name: str) -> bool:
    return "." not in name and bool(re.fullmatch(r"(GigabitEthernet|XGigabitEthernet|GE)\d+/\d+/\d+", name))


# ordem das linhas no display current-configuration (prefixo -> posição)
_ORDER = [
    ("shutdown", 0), ("undo shutdown", 0),
    # encapsulamento da subinterface vem logo no início do bloco
    ("control-vid ", 1), ("vlan-type dot1q ", 2), ("dot1q termination vid ", 3), ("qinq termination ", 4),
    ("description ", 10), ("mtu ", 11), ("user-vlan ", 12),
    ("ppp authentication-mode", 13), ("ipv6 enable", 14), ("ip address dhcp-alloc", 16), ("ip address ", 15),
    ("ipv6 address ", 17), ("arp broadcast enable", 18), ("ip netstream inbound", 19), ("ip netstream outbound", 20),
    ("ipv6 netstream inbound", 21), ("ipv6 netstream outbound", 22), ("pppoe-server bind ", 23),
]
_BAS_ORDER = [("access-type ", 0), ("authentication-method ", 1)]


def _rank(line: str, table) -> int:
    for prefix, pos in table:
        if line == prefix.strip() or line.startswith(prefix):
            return pos
    return 50


def normalize(lines: list[str]) -> list[str]:
    """Remove repetições e corrige a grafia de linhas antigas (ex.: 'pppoe-server bind virtual-template 1')."""
    out, seen = [], set()
    for ln in lines:
        if not ln.strip():
            continue
        t = ln.split()
        if t[:3] == ["pppoe-server", "bind", "virtual-template"] or t[:3] == ["pppoe-server", "bind", "Virtual-Template"]:
            ln = "pppoe-server bind Virtual-Template " + (t[3] if len(t) > 3 else "1")
            out = [x for x in out if not x.startswith("pppoe-server bind ")]
        key = ln.rstrip()
        if key in seen:
            continue
        seen.add(key)
        out.append(key)
    return out


def split_bas(lines: list[str]) -> tuple[list[str], bool, list[str]]:
    """(linhas da interface, tem bas, linhas do bloco bas sem o espaço inicial)."""
    main, bas = [], []
    has_bas = False
    for ln in lines:
        if ln == "bas":
            has_bas = True
        elif ln.startswith(" "):
            bas.append(ln.strip())
        else:
            main.append(ln)
    return main, has_bas or bool(bas), bas


def join_bas(main: list[str], has_bas: bool, bas: list[str]) -> list[str]:
    return main + ((["bas"] + [" " + b for b in bas]) if has_bas else [])


def render(name: str, lines: list[str]) -> list[str]:
    """Bloco 'interface X' do display current-configuration."""
    main, has_bas, bas = split_bas(lines)
    main = sorted(main, key=lambda ln: _rank(ln, _ORDER))          # sort estável: ip address principal antes do sub
    if is_physical(name) and "shutdown" not in main:
        main.insert(0, "undo shutdown")
    out = [f"interface {name}"] + [" " + ln for ln in main]
    if has_bas:
        out += [" bas", " #"] + ["  " + b for b in sorted(bas, key=lambda ln: _rank(ln, _BAS_ORDER))] + [" #"]
    return out + ["#"]


def sort_names(names, brief: bool = False) -> list[str]:
    """Ordem do VRP. Na configuração: Virtual-Template, Eth-Trunk, físicas (cada uma seguida das subinterfaces),
    LoopBack, NULL. Nos displays de interface (brief=True): por tipo em ordem alfabética, VT no fim."""
    kind_rank = {"Virtual-Template": 0, "Eth-Trunk": 1, "GigabitEthernet": 2, "XGigabitEthernet": 3, "LoopBack": 4,
                 "NULL": 5}
    if brief:
        kind_rank = {"Eth-Trunk": 0, "GigabitEthernet": 1, "XGigabitEthernet": 2, "LoopBack": 3, "NULL": 4,
                     "Virtual-Template": 5}

    def key(n):
        m = re.match(r"([A-Za-z-]+)([\d/.]*)", n)
        kind = m[1] if m else n
        nums = [int(x) for x in re.findall(r"\d+", m[2] if m else "")]
        return kind_rank.get(kind, 9), kind, nums
    return sorted(names, key=key)


# --------------------------------------------------------------------------- encapsulamento de subinterface
def _range(t, i):
    """Lê 'A [to B]' a partir de t[i]; devolve ((A, B), próximo índice)."""
    lo = int(t[i])
    if i + 2 < len(t) and t[i + 1] == "to":
        return (lo, int(t[i + 2])), i + 3
    return (lo, lo), i + 1


def encapsulation(lines: list[str]) -> dict:
    """Como a subinterface termina VLAN.

    kind: dot1q (vlan-type dot1q), dot1q-term (dot1q termination vid), qinq-term (qinq termination),
    user-vlan (BRAS) ou None. ranges: [(lo, hi)] de VLAN (para qinq: [((pe_lo, pe_hi), (ce_lo, ce_hi))]).
    """
    out = {"kind": None, "ranges": [], "control_vid": None, "control_type": None,
           "arp_broadcast": "arp broadcast enable" in lines}
    for ln in lines:
        t = ln.split()
        if t[:2] == ["vlan-type", "dot1q"] and len(t) >= 3:
            out["kind"] = "dot1q"
            out["ranges"] = [(int(t[2]), int(t[2]))]
        elif t[:3] == ["dot1q", "termination", "vid"]:
            out["kind"] = "dot1q-term"
            out["ranges"].append(_range(t, 3)[0])
        elif t[:3] == ["qinq", "termination", "pe-vid"]:
            out["kind"] = "qinq-term"
            pe, i = _range(t, 3)
            ce = _range(t, i + 1)[0] if i < len(t) and t[i] == "ce-vid" else (0, 0)
            out["ranges"].append((pe, ce))
        elif t[:1] == ["user-vlan"] and len(t) >= 2:
            out["kind"] = out["kind"] or "user-vlan"
            out["ranges"].append(_range([*t[:2], *(["to", t[2]] if len(t) >= 3 else [])], 1)[0])
        elif t[:1] == ["control-vid"] and len(t) >= 3:
            out["control_vid"], out["control_type"] = int(t[1]), t[2]
    return out


def linux_tags(lines: list[str]) -> list[int] | None:
    """Tags 802.1Q para criar a subinterface no Linux (VM). Só existe para uma VLAN (ou um par QinQ) fixa;
    faixas de VLAN e user-vlan (tratado pelo servidor PPPoE) devolvem None."""
    e = encapsulation(lines)
    if e["kind"] in ("dot1q", "dot1q-term") and len(e["ranges"]) == 1 and e["ranges"][0][0] == e["ranges"][0][1]:
        return [e["ranges"][0][0]]
    if e["kind"] == "qinq-term" and len(e["ranges"]) == 1:
        (pl, ph), (cl, ch) = e["ranges"][0]
        if pl == ph and cl == ch and cl:
            return [pl, cl]
    return None


def needs_arp_broadcast(lines: list[str]) -> bool:
    """Subinterface de terminação (dot1q/QinQ termination) só faz ARP com 'arp broadcast enable', como no VRP."""
    e = encapsulation(lines)
    return e["kind"] in ("dot1q-term", "qinq-term") and not e["arp_broadcast"]
