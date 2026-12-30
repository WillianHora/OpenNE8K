"""ACL (aba Firewall do huaweibox): acl number, rule, undo rule, description, step e display acl."""
from __future__ import annotations

import ipaddress

from .engine import ALL_VIEWS, ERR_INCOMPLETE, ERR_WRONG_PARAM, CliError

PROTOCOLS = {"ip", "tcp", "udp", "icmp", "gre", "igmp", "ospf", "ipinip"}
PORT_NAMES = {"ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "www": 80, "pop3": 110, "ntp": 123,
              "snmp": 161, "bgp": 179, "https": 443, "syslog": 514}
PORT_OPS = {"eq", "gt", "lt", "neq", "range"}
FLAGS = {"logging", "fragment", "established", "none-first-fragment"}


def kind(number: int) -> str:
    if number < 3000:
        return "basic"
    if number < 4000:
        return "advance"
    if number < 5000:
        return "layer2"
    if number >= 6000:
        return "ucl"
    raise ValueError(number)


KIND_LABEL = {"basic": "Basic", "advance": "Advanced", "layer2": "Layer2", "ucl": "User"}


def _valid_number(n):
    try:
        kind(n)
        return True
    except ValueError:
        return False


def _ip(tok):
    ipaddress.IPv4Address(tok)


def _wildcard(tok):
    if tok == "0":
        return
    ipaddress.IPv4Address(tok)


def _port(tok):
    if tok in PORT_NAMES:
        return
    if not tok.isdigit() or not 0 <= int(tok) <= 65535:
        raise ValueError(tok)


def validate_rule(acl_kind: str, toks: list[str]) -> int | None:
    """Valida a parte da regra depois de permit/deny. Retorna o índice do token inválido (ou len = incompleto)."""
    i = 0
    if acl_kind in ("advance", "ucl"):
        if not toks:
            return 0
        p = toks[0].lower()
        if p not in PROTOCOLS and not (p.isdigit() and 1 <= int(p) <= 255):
            return 0
        i = 1
    proto = toks[0].lower() if toks and acl_kind in ("advance", "ucl") else "ip"
    allowed = {"source", "vpn-instance", "time-range"} | FLAGS
    if acl_kind in ("advance", "ucl"):
        allowed |= {"destination", "dscp", "tos", "precedence"}
        if proto in ("tcp", "udp"):
            allowed |= {"source-port", "destination-port"}
        if proto == "icmp":
            allowed.add("icmp-type")
    if acl_kind == "ucl":
        allowed |= {"user-group", "service-group"}
    if acl_kind == "layer2":
        allowed = {"source-mac", "destination-mac", "vlan-id", "8021p", "l2-protocol"}
    seen = set()
    while i < len(toks):
        k = toks[i].lower()
        if k not in allowed or (k in seen and k not in FLAGS):
            return i
        seen.add(k)
        i += 1
        if k in FLAGS:
            continue
        try:
            if k in ("source", "destination"):
                if i >= len(toks):
                    return i
                if toks[i].lower() == "any":
                    i += 1
                    continue
                _ip(toks[i])
                if i + 1 >= len(toks):
                    return i + 1
                _wildcard(toks[i + 1])
                i += 2
            elif k in ("source-port", "destination-port"):
                if i >= len(toks) or toks[i].lower() not in PORT_OPS:
                    return i
                n = 2 if toks[i].lower() == "range" else 1
                for j in range(1, n + 1):
                    if i + j >= len(toks):
                        return i + j
                    _port(toks[i + j].lower())
                i += n + 1
            elif k in ("dscp", "tos", "precedence", "vlan-id", "8021p"):
                if i >= len(toks) or not toks[i].isdigit():
                    return i
                i += 1
            else:   # vpn-instance, time-range, icmp-type, user-group, service-group, MACs, l2-protocol: um valor
                if i >= len(toks):
                    return i
                i += 1
        except ValueError:
            return i
    return None


# ------------------------------------------------------------------ comandos
def acl(c, a):
    n = a["num"]
    if not _valid_number(n):
        raise CliError(c.caret(c.line, len(c.line.split()) - 1, ERR_WRONG_PARAM))
    c.cfg().acls.setdefault(str(n), {"description": "", "step": 5, "rules": {}})
    c.enter("acl", str(n))


def undo_acl(c, a):
    acls = c.cfg().acls
    if a.get("all"):
        acls.clear()
        return
    if acls.pop(str(a["num"]), None) is None:
        raise CliError("Error: The ACL does not exist.")


def _acl(c):
    return c.cfg().acls[c.arg]


def rule(c, a):
    acl_ = _acl(c)
    spec = a.get("spec", "")
    toks = spec.split()
    bad = validate_rule(kind(int(c.arg)), toks)
    if bad is not None:
        start = len(c.line.split()) - len(toks)
        msg = ERR_INCOMPLETE if bad >= len(toks) else ERR_WRONG_PARAM
        raise CliError(c.caret(c.line, start + bad, msg))
    rules = acl_.setdefault("rules", {})
    if "id" in a:
        rid = a["id"]
    else:
        step = acl_.get("step", 5)
        top = max((int(r) for r in rules), default=0)
        rid = (top // step + 1) * step
    text = a["act"] + (" " + " ".join(toks) if toks else "")
    rules[str(rid)] = text


def undo_rule(c, a):
    if _acl(c).get("rules", {}).pop(str(a["id"]), None) is None:
        raise CliError("Error: The rule does not exist.")


def description(c, a):
    _acl(c)["description"] = a["text"][:127]


def undo_description(c, a):
    _acl(c)["description"] = ""


def step(c, a):
    _acl(c)["step"] = a["n"]


def _render(number, acl_):
    rules = acl_.get("rules", {})
    n = len(rules)
    out = [f"{KIND_LABEL[kind(int(number))]} ACL {number}, {n} rule{'s' if n != 1 else ''}"]
    if acl_.get("description"):
        out.append(f"Description: {acl_['description']}")
    out.append(f"Acl's step is {acl_.get('step', 5)}")
    for rid in sorted(rules, key=int):
        out.append(f" rule {rid} {rules[rid]} (0 times matched)")
    return out


def d_acl(c, a):
    acls = c.dev.running.acls
    if a.get("all"):
        if not acls:
            return "Info: No ACL is configured."
        out = [f"Total nonempty ACL number is {sum(1 for x in acls.values() if x.get('rules'))}", ""]
        for number in sorted(acls, key=int):
            out += _render(number, acls[number]) + [""]
        return "\n".join(out).rstrip()
    number = str(a["num"])
    if number not in acls:
        return "Error: The ACL does not exist."
    return "\n".join(_render(number, acls[number]))


def register(r):
    r.cmd("system", "acl [number] {num:ACLNUM}", acl, level=2, cfg=True)
    r.cmd("system", "undo acl [number] {num:ACLNUM}", undo_acl, level=2, cfg=True)
    r.cmd("system", "undo acl (all)=all", undo_acl, level=2, cfg=True)
    r.cmd("acl", "rule [{id:RULEID}] (permit|deny)=act [{spec:REST}]", rule, level=2, cfg=True)
    r.cmd("acl", "undo rule {id:RULEID}", undo_rule, level=2, cfg=True)
    r.cmd("acl", "description {text:REST}", description, level=2, cfg=True)
    r.cmd("acl", "undo description", undo_description, level=2, cfg=True)
    r.cmd("acl", "step {n:STEP}", step, level=2, cfg=True)
    r.cmd(ALL_VIEWS, "display acl {num:ACLNUM}", d_acl)
    r.cmd(ALL_VIEWS, "display acl (all)=all", d_acl)
