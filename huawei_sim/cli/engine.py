"""Motor da CLI estilo Huawei VRP8: árvore de comandos, parser, ajuda (?), autocompletar (Tab) e commit.

Os comandos são declarados nos módulos cmd_*.py com um mini-DSL:

    r.cmd(views, "display access-user username {username:USER} [(verbose)=v]", handler, level=1)

    palavra          -> palavra-chave (aceita abreviação, como no VRP)
    {nome:TIPO}      -> parâmetro validado pelo TIPO (ver TYPES)
    (a|b|c)=nome     -> palavras-chave alternativas; a escolhida vai em args[nome]
    [ ... ]          -> trecho opcional (pode aninhar)

Cada CliSession tem uma visão (user/system/aaa/...), uma configuração candidata e a lista de operações
feitas. No commit, as operações são reaplicadas sobre a running atual: mudanças feitas por outra sessão
nesse meio-tempo não se perdem.
"""
from __future__ import annotations

import copy
import inspect
import ipaddress
import re
import time

ERR_UNRECOGNIZED = "Error: Unrecognized command found at '^' position."
ERR_INCOMPLETE = "Error: Incomplete command found at '^' position."
ERR_WRONG_PARAM = "Error: Wrong parameter found at '^' position."
ERR_AMBIGUOUS = "Error: Ambiguous command found at '^' position."
UNCOMMITTED_Q = ("Warning: Uncommitted configurations found. Are you sure to commit them before exiting? "
                 "[Y(yes)/N(no)/C(cancel)]:")

# Visões de interface: cada tipo tem o seu conjunto de comandos, como no VRP (ex.: a GE0/0/0 de gerência não
# aceita bas nem pppoe-server bind; user-vlan só existe em subinterface).
IF_VIEWS = ["interface", "subif", "mgmtif", "loopif", "vtif", "nullif"]
ALL_VIEWS = ["user", "system", "aaa", "domain", "authen", "acct", "pool", "radius", *IF_VIEWS, "uvlan", "bas", "qos",
             "v6prefix", "v6pool", "acl", "vty", "bgp", "bgp-af4", "bgp-af6"]
CONFIG_VIEWS = [v for v in ALL_VIEWS if v != "user"]
# palavras-chave que aceitam o número colado (interface GigabitEthernet0/0/1, interface lo0)
GLUE_WORDS = {"gigabitethernet", "eth-trunk", "loopback", "virtual-template", "null"}
GLUE_ALIASES = {"ge": "gigabitethernet"}
PRIORITY_WORDS = {"quit", "display", "undo", "interface", "return", "system-view"}        # interface GE0/0/1 (nome curto usado nos displays)


class CliError(Exception):
    """Erro de comando: a mensagem vai para o terminal e a operação não é registrada."""


# --------------------------------------------------------------------------- tipos de parâmetro
class ParamType:
    def __init__(self, label, conv, rest=False):
        self.label, self.conv, self.rest = label, conv, rest


def _int_range(lo, hi):
    def conv(t):
        if not re.fullmatch(r"\d+", t):
            raise ValueError(t)
        v = int(t)
        if not lo <= v <= hi:
            raise ValueError(t)
        return v
    return conv


def _str_range(lo, hi):
    def conv(t):
        if not lo <= len(t) <= hi:
            raise ValueError(t)
        return t
    return conv


def _ipv4(t):
    if t.count(".") != 3:
        raise ValueError(t)
    return str(ipaddress.IPv4Address(t))


def _ipv6(t):
    return str(ipaddress.IPv6Address(t))


def _mask(t):
    if t.isdigit():
        n = int(t)
        if not 0 <= n <= 32:
            raise ValueError(t)
        return str(ipaddress.IPv4Network(f"0.0.0.0/{n}").netmask)
    ipaddress.IPv4Network(f"0.0.0.0/{t}")
    return t


def _mac(t):
    h = re.sub(r"[-:.]", "", t)
    if not re.fullmatch(r"[0-9a-fA-F]{12}", h):
        raise ValueError(t)
    return t


def _ipv6prefix(t):
    if "/" not in t:
        raise ValueError(t)
    return str(ipaddress.IPv6Network(t, strict=False))


TYPES = {
    "STR": ParamType("STRING<1-253>", _str_range(1, 253)),
    "USER": ParamType("STRING<1-253>", _str_range(1, 253)),
    "NAME": ParamType("STRING<1-64>", _str_range(1, 64)),
    "PASS": ParamType("STRING<1-128>", _str_range(1, 128)),
    "INT": ParamType("INTEGER<0-4294967295>", _int_range(0, 2 ** 32 - 1)),
    "UID": ParamType("INTEGER<0-4294967295>", _int_range(0, 2 ** 32 - 1)),
    "PORT": ParamType("INTEGER<1-65535>", _int_range(1, 65535)),
    "WEIGHT": ParamType("INTEGER<0-100>", _int_range(0, 100)),
    "LEVEL": ParamType("INTEGER<0-15>", _int_range(0, 15)),
    "VTY": ParamType("INTEGER<0-20>", _int_range(0, 20)),
    "MINUTES": ParamType("INTEGER<0-35791>", _int_range(0, 35791)),
    "SECONDS": ParamType("INTEGER<0-59>", _int_range(0, 59)),
    "SECTION": ParamType("INTEGER<0-255>", _int_range(0, 255)),
    "LINES": ParamType("INTEGER<0-512>", _int_range(0, 512)),
    "COUNT": ParamType("INTEGER<1-100>", _int_range(1, 100)),
    "COMMIT": ParamType("INTEGER<1000000001-1999999999>", _int_range(1000000001, 1999999999)),
    "KBPS": ParamType("INTEGER<8-4294967295>", _int_range(8, 2 ** 32 - 1)),
    "PLEN": ParamType("INTEGER<1-128>", _int_range(1, 128)),
    "DPLEN": ParamType("INTEGER<1-128>", _int_range(1, 128)),
    "RTIMEOUT": ParamType("INTEGER<1-60>", _int_range(1, 60)),
    "RETRANS": ParamType("INTEGER<1-5>", _int_range(1, 5)),
    "TRIAL": ParamType("INTEGER<60-65535>", _int_range(60, 65535)),
    "ACLNUM": ParamType("INTEGER<2000-4999>|INTEGER<6000-9999>", _int_range(2000, 9999)),
    "RULEID": ParamType("INTEGER<0-4294967294>", _int_range(0, 4294967294)),
    "STEP": ParamType("INTEGER<1-20>", _int_range(1, 20)),
    "INTERIM": ParamType("INTEGER<0-65535>", _int_range(0, 65535)),
    "IPV4": ParamType("IP_ADDR<X.X.X.X>", _ipv4),
    "IPV6": ParamType("IPV6_ADDR<X:X::X:X>", _ipv6),
    "IPV6P": ParamType("IPV6_ADDR_MASK<X:X::X:X/M>", _ipv6prefix),
    "MASK": ParamType("IP_MASK<X.X.X.X>|INTEGER<0-32>", _mask),
    "MAC": ParamType("MAC_ADDR<H-H-H>", _mac),
    "HOST": ParamType("STRING<1-255>|IP_ADDR<X.X.X.X>", _str_range(1, 255)),
    "IFNAME": ParamType("STRING<1-63>", _str_range(1, 63), rest=True),
    "REST": ParamType("TEXT", lambda t: t, rest=True),
}

KW_HELP = {
    "display": "Display information", "system-view": "Enter the system view", "quit": "Exit from current mode",
    "return": "Return to the user view", "commit": "Commit configuration", "abort": "Abort configuration",
    "save": "Save the configuration", "ping": "Ping function", "screen-length": "Set the number of lines on a screen",
    "temporary": "Temporary", "rollback": "Rollback", "configuration": "Configuration", "to": "To",
    "commit-id": "Commit ID", "label": "Label", "last": "Last N commits", "sysname": "Specify the host name",
    "aaa": "AAA", "domain": "Domain", "authentication-scheme": "Authentication scheme",
    "accounting-scheme": "Accounting scheme", "authentication-mode": "Authentication mode",
    "accounting-mode": "Accounting mode", "local": "Local", "radius": "RADIUS", "none": "None",
    "local-user": "Local user", "password": "Password", "cipher": "Cipher text",
    "irreversible-cipher": "Irreversible cipher text", "service-type": "Service type", "level": "User level",
    "undo": "Undo a command or set to its default status", "cut": "Cut", "access-user": "User access",
    "username": "User name", "user-id": "User ID", "ip-address": "IP address", "mac-address": "MAC address",
    "all": "All", "interface": "Interface", "verbose": "Detailed information", "statistics": "Statistics",
    "algorithm": "Server selection algorithm", "master-backup": "Primary/secondary (highest weight first)",
    "loading-share": "Load balancing by weight", "timeout": "Response timeout (seconds)",
    "retransmit": "Number of retransmissions", "source": "Source address of RADIUS packets",
    "authorization": "Dynamic authorization (CoA/DM) client", "server-group": "RADIUS server group",
    "simple": "Plain text", "vpn-instance": "VPN instance", "trial": "Trial commit with automatic rollback",
    "status": "Status", "acl": "Access control list", "number": "ACL number", "rule": "ACL rule",
    "permit": "Permit", "deny": "Deny", "step": "Rule ID step", "online-total": "Total number of online users",
    "radius-group": "RADIUS server group", "interim-interval": "Real-time accounting interval (minutes)",
    "realtime": "Real-time accounting interval (minutes)",
    "stelnet": "STelnet (SSH) server", "telnet": "Telnet", "server": "Server", "enable": "Enable",
    "ssh": "SSH", "user": "User", "authentication-type": "Authentication type", "password-rsa": "Password and RSA",
    "password-ecc": "Password and ECC", "rsa": "RSA public key", "ecc": "ECC public key", "sftp": "SFTP",
    "snetconf": "NETCONF over SSH", "user-interface": "User interface", "vty": "Virtual terminal",
    "protocol": "Protocol", "inbound": "Inbound", "privilege": "Privilege", "idle-timeout": "Idle timeout",
    "state": "User state", "active": "Active", "block": "Blocked", "free": "Free a user interface",
    "user-information": "SSH user information",
    "address": "Specify IP address", "sub": "Indicate a subordinate address", "shutdown": "Shut down the interface",
    "description": "Describe the interface",
    "ip": "IP", "ipv6": "IPv6", "pool": "Pool", "prefix": "Prefix", "bas": "BAS", "name": "Name", "used": "Used",
    "gateway": "Gateway", "section": "Section", "dns-server": "DNS server", "delegation": "Delegation",
    "assign-length": "Length of the prefix assigned to each user", "ip-pool": "IP pool", "ipv6-pool": "IPv6 pool",
    "radius-server": "RADIUS server", "group": "Group", "authentication": "Authentication",
    "accounting": "Accounting", "shared-key-cipher": "Shared key (cipher)", "shared-key": "Shared key",
    "weight": "Weight", "version": "System version", "clock": "Clock", "users": "Users",
    "this": "Current view configuration", "current-configuration": "Current configuration",
    "brief": "Brief information", "cpu-usage": "CPU usage", "memory-usage": "Memory usage",
    "device": "Device status", "license": "License", "candidate": "Candidate configuration",
    "changes": "Changes", "list": "List", "packet": "Packet statistics", "online-fail-record": "Online fail record",
    "offline-record": "Offline record", "test-aaa": "Test AAA", "radius-template": "RADIUS template",
    "pap": "PAP", "qos-profile": "QoS profile", "car": "Committed access rate", "cir": "Committed information rate",
    "pir": "Peak information rate", "inbound": "Inbound", "outbound": "Outbound", "ip-pool-cfg": "IP pool",
    "bgp": "Border Gateway Protocol (BGP)", "peer": "Specify a peer", "as-number": "Specify the AS number",
    "router-id": "Router ID", "ipv4-family": "IPv4 address family", "ipv6-family": "IPv6 address family",
    "unicast": "Unicast", "network": "Advertise a network", "import-route": "Import routes from other protocols",
    "direct": "Direct (connected) routes", "unr": "User network routes (BAS pools)", "static": "Static routes",
    "ignore": "Disable the session with the peer", "listen-only": "Only listen for connections from the peer",
    "connect-interface": "Source interface of the TCP connection", "ebgp-max-hop": "EBGP multihop",
    "timer": "Timers", "keepalive": "Keepalive time", "hold": "Hold time", "routing-table": "Routing table",
    "received-routes": "Routes received from the peer", "advertised-routes": "Routes advertised to the peer",
    "synchronization": "IGP synchronization", "reset": "Reset", "netstream": "NetStream",
    "export": "Export", "host": "Export destination", "timeout": "Timeout", "active": "Active timeout (minutes)",
    "inactive": "Inactive timeout (seconds)", "sampler": "Sampler", "fix-packets": "Sample every N packets",
    "cache": "Flow cache", "origin-as": "Export the origin AS", "peer-as": "Export the peer AS",
    "ipfix": "IPFIX", "5": "NetFlow version 5", "9": "NetFlow version 9",
    "route-static": "Static route", "routing-table": "Routing table", "dhcp-alloc": "Obtain an address through DHCP",
    "GigabitEthernet": "GigabitEthernet interface", "Eth-Trunk": "Ethernet-Trunk interface",
    "LoopBack": "LoopBack interface", "NULL": "NULL interface", "Virtual-Template": "Virtual-Template interface",
    "virtual-template": "Virtual template", "pppoe-server": "PPPoE server", "bind": "Bind",
    "user-vlan": "User VLAN", "access-type": "Access type", "layer2-subscriber": "Layer 2 subscriber",
    "default-domain": "Default domain", "pre-authentication": "Pre-authentication domain",
    "authentication-method": "Authentication method", "ppp": "PPP", "web": "Web", "fast": "Fast",
    "bind-auth": "Bind", "dot1x": "802.1X", "mtu": "Maximum transmission unit", "link-local": "Link-local address",
    "auto": "Automatically", "chap": "CHAP", "eui-64": "EUI-64",
    "vlan-type": "VLAN type", "dot1q": "802.1Q encapsulation", "control-vid": "Control VLAN ID",
    "dot1q-termination": "Dot1q termination", "qinq-termination": "QinQ termination",
    "termination": "VLAN tag termination", "vid": "VLAN ID", "pe-vid": "Outer VLAN ID (PE VLAN)",
    "ce-vid": "Inner VLAN ID (CE VLAN)", "arp": "ARP", "broadcast": "Broadcast", "qinq": "QinQ",
    "interim": "Interim accounting", "interval": "Interval", "second": "Unit: second", "traffic": "Traffic-based",
    "hash": "Hash", "send-update": "Send accounting update packets", "destination-port": "Destination port",
    "delegating-prefix-length": "Length of the delegated prefix",
}

PARAM_HELP = {
    "username": "User name", "user": "User name", "password": "Password", "name": "Name", "uid": "User ID",
    "ip": "IP address", "mac": "MAC address", "domain": "Domain name", "ifname": "Interface name",
    "port": "Port", "key": "Key", "mask": "Mask", "start": "Start address", "end": "End address", "id": "ID",
    "d1": "DNS server", "d2": "DNS server", "level": "Level", "n": "Value", "cid": "Commit ID", "label": "Label",
    "host": "IP address or host name", "group": "Group name", "cir": "CIR (kbps)", "pir": "PIR (kbps)",
    "prefix": "IPv6 prefix", "len": "Prefix length", "pname": "Prefix name", "w": "Weight",
    "types": "Service types (ppp ssh telnet terminal ftp)", "text": "Text",
    "asn": "AS number", "peer": "IPv4 or IPv6 peer address", "hops": "Maximum number of hops",
    "ka": "Keepalive time (seconds)", "hold": "Hold time (seconds)", "minutes": "Minutes", "secs": "Seconds",
    "rate": "Packet sampling rate", "rid": "Router ID", "plen": "Prefix length",
    "num": "Interface number", "vt": "Virtual template number", "vlan": "Start VLAN ID", "vlan2": "End VLAN ID",
    "dom": "Domain name", "pre": "Domain name", "mtu": "MTU (bytes)",
    "vid": "VLAN ID", "vid2": "End VLAN ID", "cvid": "Control VLAN ID", "pe": "Start PE VLAN ID",
    "pe2": "End PE VLAN ID", "ce": "Start CE VLAN ID", "ce2": "End CE VLAN ID",
}


# --------------------------------------------------------------------------- árvore
class Node:
    __slots__ = ("word", "ptype", "name", "help", "children", "handler", "hlevel", "level", "cfg", "setarg", "pipe")

    def __init__(self, word=None, ptype=None, name=None, help=""):
        self.word, self.ptype, self.name, self.help = word, ptype, name, help
        self.children: list[Node] = []
        self.handler = None
        self.hlevel = 0
        self.level = 99          # menor nível entre os comandos abaixo deste nó (visibilidade)
        self.cfg = False
        self.setarg = None
        self.pipe = False

    def get(self, word=None, ptype=None, name=None, help=""):
        for c in self.children:
            if word is not None and c.word == word:
                return c
            if ptype is not None and c.ptype is ptype and c.name == name:
                return c
        c = Node(word, ptype, name, help)
        self.children.append(c)
        return c


def expand(p: str) -> list[str]:
    i = p.find("[")
    if i < 0:
        return [" ".join(p.split())]
    depth = 0
    for j in range(i, len(p)):
        if p[j] == "[":
            depth += 1
        elif p[j] == "]":
            depth -= 1
            if depth == 0:
                break
    return expand(p[:i] + p[i + 1:j] + p[j + 1:]) + expand(p[:i] + p[j + 1:])


class Registry:
    def __init__(self):
        self.trees: dict[str, Node] = {}

    def tree(self, view) -> Node:
        return self.trees.setdefault(view, Node())

    def cmd(self, views, pattern, handler, level=1, cfg=False, help=None):
        views = views.split() if isinstance(views, str) else views
        for pat in expand(pattern):
            toks = pat.split()
            for v in views:
                root = self.tree(v)
                root.level = min(root.level, level)
                self._add(root, toks, handler, level, cfg, help or {}, toks[0] == "display")

    def _add(self, node, toks, handler, level, cfg, help, pipe):
        if not toks:
            node.handler, node.hlevel, node.cfg, node.pipe = handler, level, cfg, pipe
            return
        t = toks[0]
        if t.startswith("{"):
            name, typ = t[1:-1].split(":")
            kids = [node.get(ptype=TYPES[typ], name=name, help=help.get(name) or PARAM_HELP.get(name, ""))]
        elif t.startswith("("):
            body, name = t.split(")=")
            kids = []
            for alt in body[1:].split("|"):
                c = node.get(word=alt, help=help.get(alt) or KW_HELP.get(alt, ""))
                c.setarg = (name, alt)
                kids.append(c)
        else:
            kids = [node.get(word=t, help=help.get(t) or KW_HELP.get(t, ""))]
        for c in kids:
            c.level = min(c.level, level)
            self._add(c, toks[1:], handler, level, cfg, help, pipe)


REGISTRY = Registry()


# --------------------------------------------------------------------------- sessão
PROMPT_SUFFIX = {
    "system": lambda a: "", "aaa": lambda a: "-aaa", "domain": lambda a: f"-aaa-domain-{a}",
    "authen": lambda a: f"-aaa-authen-{a}", "acct": lambda a: f"-aaa-accounting-{a}",
    "pool": lambda a: f"-ip-pool-{a}", "radius": lambda a: f"-radius-{a}",
    **{v: (lambda a: f"-{a}") for v in IF_VIEWS},
    "uvlan": lambda a: f"-{a[0]}-vlan-{a[1]}-{a[2]}",
    "bas": lambda a: f"-{a}-bas", "qos": lambda a: f"-qos-profile-{a}", "v6prefix": lambda a: f"-ipv6-prefix-{a}",
    "v6pool": lambda a: f"-ipv6-pool-{a}",
    "vty": lambda a: f"-ui-vty{a}",
    "bgp": lambda a: "-bgp", "bgp-af4": lambda a: "-bgp-af-ipv4", "bgp-af6": lambda a: "-bgp-af-ipv6",
    "acl": lambda a: "-acl4-" + ("basic" if int(a) < 3000 else "advance" if int(a) < 4000 else
                                 "L2" if int(a) < 5000 else "ucl") + f"-{a}",
}


class CliSession:
    def __init__(self, device, manager, login_user: str = "admin", peer: str = "-", level: int = 3,
                 interactive: bool = False):
        self.dev = device
        self.mgr = manager
        self.login_user = login_user
        self.peer = peer
        self.level = level
        self.view: list[tuple] = [("user", None)]
        self.cand = None             # configuração candidata (cópia privada da sessão)
        self.ops: list[tuple] = []   # (views, linha) de cada comando de configuração
        self.pending = None          # callback aguardando resposta Y/N
        self.recording = True
        self.line = ""
        self.vty_no = 0
        self.last_input = time.time()
        self.screen_length = device.settings.get("screen_length", 24) if interactive else 0

    # ------------------------------------------------------------------ estado
    @property
    def view_name(self):
        return self.view[-1][0]

    @property
    def arg(self):
        return self.view[-1][1]

    @property
    def dirty(self):
        return bool(self.ops)

    @property
    def host(self):
        return (self.cand or self.dev.running).sysname

    def cfg(self):
        if self.cand is None:
            self.cand = self.dev.candidate()
        return self.cand

    def enter(self, view, arg=None):
        self.view.append((view, arg))

    def prompt(self) -> str:
        if self.pending:
            return ""
        v, a = self.view[-1]
        if v == "user":
            return f"<{self.host}>"
        return f"[{'*' if self.dirty else '~'}{self.host}{PROMPT_SUFFIX[v](a)}]"

    def banner(self) -> str:
        n = max(1, self.dev.vty)
        return (
            "\nInfo: The max number of VTY users is 21, the number of current VTY users online is "
            f"{n}, and total number of terminal users online is {n}.\n"
            f"      The current login time is {time.strftime('%Y-%m-%d %H:%M:%S')}.\n"
        )

    # ------------------------------------------------------------------ parser
    def walk(self, view, toks):
        """Percorre a árvore. Retorna (nó, args, posição_do_erro, erro)."""
        node, args, i = REGISTRY.tree(view), {}, 0
        toks, glued = list(toks), []
        self.walk_path = path = []          # palavras-chave percorridas (para o Tab completar nomes)
        while i < len(toks):
            tok = toks[i]
            kids = [c for c in node.children if c.level <= self.level]
            kws = [c for c in kids if c.word is not None]
            low = tok.lower()
            hit = [c for c in kws if c.word.lower() == low] or [c for c in kws if c.word.lower().startswith(low)]
            if not hit:
                m = re.fullmatch(r"([A-Za-z][A-Za-z-]*?)(\d\S*)", tok)
                alpha = m and GLUE_ALIASES.get(m[1].lower(), m[1].lower())
                g = m and [c for c in kws if c.word.lower() in GLUE_WORDS and c.word.lower().startswith(alpha)]
                if g and len(g) == 1:
                    toks[i:i + 1] = [g[0].word, m[2]]
                    glued.append(i)
                    continue
            if len(hit) > 1:
                pri = [c for c in hit if c.word in PRIORITY_WORDS]
                if len(pri) == 1:              # como no VRP: 'q' é quit mesmo com qos-profile na mesma view
                    hit = pri
            if len(hit) == 1:
                node = hit[0]
                path.append(node.word.lower())
                if node.setarg:
                    args[node.setarg[0]] = node.setarg[1]
                i += 1
                continue
            if len(hit) > 1:
                return None, args, i - sum(1 for g in glued if g < i), ERR_AMBIGUOUS
            params = [c for c in kids if c.ptype is not None]
            for c in params:
                if c.ptype.rest:
                    args[c.name] = " ".join(toks[i:])
                    node, i = c, len(toks)
                    break
                try:
                    args[c.name] = c.ptype.conv(tok)
                    node, i = c, i + 1
                    break
                except (ValueError, TypeError):
                    continue
            else:
                pos = i - sum(1 for g in glued if g < i)
                return None, args, pos, (ERR_WRONG_PARAM if params else ERR_UNRECOGNIZED)
        return node, args, len(toks) - len(glued), None

    def caret(self, line: str, tok_index: int, msg: str) -> str:
        toks = line.split()
        col = len(self.prompt())
        if tok_index >= len(toks):
            col += len(line.rstrip()) + 1
        else:
            pos = 0
            for i, t in enumerate(toks):
                pos = line.index(t, pos)
                if i == tok_index:
                    break
                pos += len(t)
            col += pos
        return " " * col + "^\n" + msg

    # ------------------------------------------------------------------ ajuda e autocompletar
    def _visible(self, node):
        return [c for c in node.children if c.level <= self.level]

    def help(self, line: str) -> str:
        """Ajuda da view atual; se o comando não existe nela, usa a primeira view superior que o conhece (como no VRP,
        os comandos do system-view também funcionam dentro de interface, aaa etc.)."""
        toks = line.split()
        if toks and len(self.view) > 2:
            node, _a, pos, err = self.walk(self.view_name, toks[:1])
            partial_ok = not (line[-1:].isspace()) and len(toks) == 1
            if err and pos == 0 and not partial_ok:
                saved = self.view
                for depth in range(len(self.view) - 2, 0, -1):
                    if not self.walk(self.view[depth][0], toks[:1])[3]:
                        try:
                            self.view = self.view[:depth + 1]
                            out = self._help(line)
                        finally:
                            self.view = saved
                        if "\n" in out or not out.lstrip().startswith("^"):
                            return out
                        break
        return self._help(line)

    def _help(self, line: str) -> str:
        """Saída do '?': 'display ?' lista os próximos argumentos; 'dis?' lista as palavras que começam com 'dis'."""
        trailing = line == "" or line[-1].isspace()
        toks = line.split()
        if trailing:
            node, _a, pos, err = self.walk(self.view_name, toks)
            if err:
                return self.caret(line, pos, err)
            if node.ptype is not None and node.ptype.rest and toks:
                items = [("<cr>", "")] if node.handler else []
            else:
                items = []
                for c in sorted(self._visible(node), key=lambda c: (c.word is None, (c.word or "").lower())):
                    items.append((c.word, c.help) if c.word is not None else (c.ptype.label, c.help))
                if node.handler is not None and node.hlevel <= self.level and toks:
                    if node.pipe:
                        items.append(("|", "Matching output"))
                    items.append(("<cr>", ""))
            if not items:
                return self.caret(line, len(toks), ERR_INCOMPLETE)
            out = []
            for a, b in items:
                out.append(f"  {a:<30}{b}" if len(a) < 30 else f"  {a}\n  {'':<30}{b}")
            return "\n".join(ln.rstrip() for ln in out)
        partial = toks[-1].lower()
        node, _a, pos, err = self.walk(self.view_name, toks[:-1])
        if err:
            return self.caret(line, pos, err)
        words = sorted((c.word for c in self._visible(node)
                        if c.word is not None and c.word.lower().startswith(partial)), key=str.lower)
        if words:
            return "\n".join("  " + "  ".join(words[i:i + 4]) for i in range(0, len(words), 4))
        params = [c for c in self._visible(node) if c.ptype is not None]
        for c in params:
            try:
                c.ptype.conv(toks[-1])
                return f"  {c.ptype.label:<30}{c.help}"
            except (ValueError, TypeError):
                pass
        return self.caret(line, len(toks) - 1, ERR_UNRECOGNIZED)

    def completions(self, line: str) -> tuple[str, list[str]]:
        """Para o Tab: (prefixo_da_linha, palavras possíveis para o último token)."""
        if not line or line[-1].isspace():
            return line, []
        toks = line.split()
        node, _a, _pos, err = self.walk(self.view_name, toks[:-1])
        if err:
            return line, []
        partial = toks[-1].lower()
        words = sorted((c.word for c in self._visible(node)
                        if c.word is not None and c.word.lower().startswith(partial)), key=str.lower)
        if any(c.ptype is not None for c in self._visible(node)):
            names = sorted((n for n in self._known_names(self.walk_path) if n.lower().startswith(partial)),
                           key=str.lower)
            words += [n for n in names if n not in words]
        return line[:len(line) - len(toks[-1])], words

    def _known_names(self, path: list[str]) -> list[str]:
        """Nomes já configurados que cabem no parâmetro depois de 'path' (Tab em 'domain i' completa 'isp1').
        Usa a configuração candidata, como o VRP8 (o que foi criado antes do commit também aparece)."""
        if not path:
            return []
        cfg, last, has = self.cfg(), path[-1], set(path)
        if (last == "domain" or (last == "name" and "domain" in has)
                or (last in ("authentication", "pre-authentication") and "default-domain" in has)):
            return list(cfg.domains)
        if last == "authentication-scheme":
            return list(cfg.auth_schemes)
        if last == "accounting-scheme":
            return list(cfg.acct_schemes)
        if last == "server-group" or (last == "group" and "radius-server" in has):
            return list(cfg.radius_groups)
        if "ipv6" in has and (last == "pool" or (last == "name" and "pool" in has)) or last == "ipv6-pool":
            return list(cfg.ipv6_pools)
        if ("ipv6" in has and (last == "prefix" or (last == "name" and "prefix" in has))
                or (last == "prefix" and self.view_name == "v6pool")):
            return list(cfg.ipv6_prefixes)
        if last == "ip-pool" or (last == "pool" and "ip" in has) or (last == "name" and "pool" in has):
            return list(cfg.pools)
        if last in ("local-user", "username") or (last == "user" and "ssh" not in has and "test-aaa" not in has):
            return list(cfg.local_users)
        if last == "user" and "ssh" in has:
            return list(cfg.ssh_users)
        if last == "qos-profile" or (last == "configuration" and "qos-profile" in has):
            return list(cfg.qos_profiles)
        if last == "peer" and "bgp" in has or (last == "peer" and self.view_name.startswith("bgp")):
            return list(cfg.bgp.get("peers", {}))
        if last in ("acl", "number"):
            return list(cfg.acls)
        if last == "interface" or (last == "source" and "trap" in has):
            return list(cfg.interfaces)
        return []

    # ------------------------------------------------------------------ execução
    async def handle(self, raw: str):
        line = raw.replace("\r", "").rstrip("\n")
        self.last_input = time.time()
        lat = self.dev.faults.get("cli_latency_ms") or 0
        if lat:
            import asyncio
            await asyncio.sleep(lat / 1000)

        if self.pending:
            cb = self.pending
            self.pending = None
            # senha (atributo raw): vai como foi digitada; Y/N e afins vão em minúsculas
            return await cb(line.strip() if getattr(cb, "raw", False) else line.strip().lower())

        if not line.strip():
            return "", False

        for bad in self.dev.faults.get("cli_error_commands") or []:
            if line.strip().lower().startswith(bad.lower()):
                return "Error: The system is busy. Please try again later. (falha simulada)", False

        if line.rstrip().endswith("?"):
            return self.help(line.rstrip()[:-1]), False

        pipe = None
        if " | " in line:
            line, pipe = line.split(" | ", 1)
        try:
            out, close = await self.dispatch(line)
        except CliError as e:
            out, close = str(e), False
        except Exception as e:  # noqa: BLE001 - nunca derrubar a sessão por erro interno
            self.dev.log("cli-internal-error", command=line, error=repr(e), user=self.login_user)
            out, close = "Error: Failed to execute the command.", False
        if pipe and out:
            out = self._apply_pipe(out, pipe)
        return out, close

    def _apply_pipe(self, out: str, pipe: str) -> str:
        p = pipe.split(None, 1)
        if len(p) < 2:
            return out
        kind, pattern = p[0].lower(), p[1]
        lines = out.split("\n")
        try:
            rx = re.compile(pattern)
        except re.error:
            rx = re.compile(re.escape(pattern))
        if "include".startswith(kind):
            return "\n".join(ln for ln in lines if rx.search(ln))
        if "exclude".startswith(kind):
            return "\n".join(ln for ln in lines if not rx.search(ln))
        if "begin".startswith(kind):
            for i, ln in enumerate(lines):
                if rx.search(ln):
                    return "\n".join(lines[i:])
            return ""
        if "count".startswith(kind):
            return f"Total lines: {len([ln for ln in lines if rx.search(ln)])}" if pattern else \
                f"Total lines: {len(lines)}"
        return out

    async def dispatch(self, line: str):
        toks = line.split()
        node, args, pos, err = self.walk(self.view_name, toks)
        if err is None and (node.handler is None or node.hlevel > self.level):
            err, pos = ERR_INCOMPLETE, len(toks)
        if err is None:
            return await self.execute(node, args, line)
        # como no VRP: comando de uma view superior é aceito e a sessão sobe para ela
        for depth in range(len(self.view) - 2, 0, -1):
            n2, a2, _p2, e2 = self.walk(self.view[depth][0], toks)
            if e2 is None and n2.handler is not None and n2.hlevel <= self.level:
                saved = self.view
                self.view = self.view[:depth + 1]
                try:
                    return await self.execute(n2, a2, line)
                except CliError:
                    self.view = saved          # comando recusado: continua na view em que estava
                    raise
        return self.caret(line, pos, err), False

    def _fingerprint(self, cfg):
        """Estado comparável da configuração. Interface física sem linhas = interface que não foi configurada."""
        if cfg is None:
            return None
        d = cfg.to_dict()
        phys = set(self.dev.physical_interfaces())
        # a ordem das linhas não importa (o display usa a ordem fixa do VRP)
        d["interfaces"] = {k: sorted(v) for k, v in d["interfaces"].items() if v or k not in phys}
        return d

    async def execute(self, node, args, line):
        snapshot = list(self.view)
        self.line = line
        track = node.cfg and self.recording
        before = self._fingerprint(self.cand if self.cand is not None else self.dev.running) if track else None
        res = node.handler(self, args)
        if inspect.isawaitable(res):
            res = await res
        close = False
        if isinstance(res, tuple):
            res, close = res
        # como no VRP8: entrar numa view que já existe ou repetir uma configuração igual não deixa nada
        # pendente de commit (o prompt continua [~...])
        if track and self.cand is not None and self._fingerprint(self.cand) != before:
            self.ops.append((snapshot, line.strip()))
        return (res or ""), close

    # ------------------------------------------------------------------ commit
    async def commit(self, label: str | None = None) -> str:
        if not self.ops:
            self.cand = None
            return ""
        base = copy.deepcopy(self.dev.running)
        saved_view, saved_level = self.view, self.level
        self.cand, self.recording, self.level = base, False, 3
        warnings = []
        try:
            for views, line in self.ops:
                self.view = list(views)
                try:
                    out, _ = await self.dispatch(line)
                    if out.startswith("Error") or "\nError" in out:
                        warnings.append(f"Warning: \"{line}\" was not applied: {out.splitlines()[-1]}")
                except CliError as e:
                    warnings.append(f"Warning: \"{line}\" was not applied: {e}")
        finally:
            self.view, self.recording, self.level = saved_view, True, saved_level
        self.dev.commit_config(base, self.login_user, label)
        self.cand, self.ops = None, []
        return "\n".join(warnings)

    def discard(self):
        self.cand, self.ops = None, []

    async def leave_to_user(self):
        if self.dirty:
            async def answer(a):
                if a.startswith("y"):
                    out = await self.commit()
                elif a.startswith("n"):
                    self.discard()
                    out = ""
                else:
                    return "", False
                self.view = [("user", None)]
                return out, False
            self.pending = answer
            return UNCOMMITTED_Q, False
        self.view = [("user", None)]
        self.discard()
        return "", False


def load_commands():
    from . import (cmd_aaa, cmd_acl, cmd_basic, cmd_bgp, cmd_iface, cmd_netstream, cmd_ping, cmd_pool, cmd_radius,
                   cmd_route, cmd_snmp, cmd_users)
    for mod in (cmd_basic, cmd_aaa, cmd_pool, cmd_radius, cmd_iface, cmd_acl, cmd_users, cmd_bgp, cmd_netstream,
                cmd_route, cmd_snmp, cmd_ping):
        mod.register(REGISTRY)
