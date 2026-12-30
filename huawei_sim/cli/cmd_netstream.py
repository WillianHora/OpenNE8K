"""NetStream (NetFlow): exportação (versão, coletores, timeouts, amostragem), interfaces e displays."""
from __future__ import annotations

from ..state import DEFAULT_NETSTREAM
from .engine import ALL_VIEWS, TYPES, CliError, ParamType, _int_range

TYPES.update({
    "ACTIVE": ParamType("INTEGER<1-60>", _int_range(1, 60)),
    "INACTIVE": ParamType("INTEGER<5-600>", _int_range(5, 600)),
    "SAMPLE": ParamType("INTEGER<1-65535>", _int_range(1, 65535)),
})
MAX_HOSTS = 8


def _ns(c):
    return c.cfg().netstream


def version(c, a):
    ns = _ns(c)
    ns["version"] = a["ver"]
    if "asmode" in a:
        ns["as_mode"] = a["asmode"]


def undo_version(c, a):
    ns = _ns(c)
    ns["version"] = DEFAULT_NETSTREAM["version"]
    ns.pop("as_mode", None)


def host(c, a):
    hosts = _ns(c)["hosts"]
    entry = [a["ip"], a["port"]]
    if entry in hosts:
        return
    if len(hosts) >= MAX_HOSTS:
        raise CliError(f"Error: A maximum of {MAX_HOSTS} export hosts can be configured.")
    hosts.append(entry)


def undo_host(c, a):
    hosts = _ns(c)["hosts"]
    keep = [h for h in hosts if not (h[0] == a["ip"] and ("port" not in a or h[1] == a["port"]))]
    if len(keep) == len(hosts):
        raise CliError("Error: The export host does not exist.")
    hosts[:] = keep


def source(c, a):
    _ns(c)["source"] = a["ip"]


def undo_source(c, a):
    _ns(c)["source"] = ""


def timeout_active(c, a):
    _ns(c)["active_min"] = a["minutes"]


def timeout_inactive(c, a):
    _ns(c)["inactive_s"] = a["secs"]


def undo_timeout(c, a):
    key = "active_min" if a["kind"] == "active" else "inactive_s"
    _ns(c)[key] = DEFAULT_NETSTREAM[key]


def sampler(c, a):
    _ns(c)["sampler"] = a["rate"]


def undo_sampler(c, a):
    _ns(c)["sampler"] = 1


# ------------------------------------------------------------------ interface
def if_netstream(fam):
    def h(c, a):
        line = f"{fam} netstream {a['dir']}"
        lines = c.cfg().interfaces.setdefault(c.arg, [])
        if line not in lines:
            lines.append(line)
    return h


def undo_if_netstream(fam):
    def h(c, a):
        line = f"{fam} netstream {a['dir']}"
        lines = c.cfg().interfaces.setdefault(c.arg, [])
        lines[:] = [ln for ln in lines if ln.strip() != line]
    return h


# ------------------------------------------------------------------ displays
def _enabled_ifs(c):
    out = []
    for name, lines in c.dev.running.interfaces.items():
        flags = [ln for ln in lines if ln.split()[1:2] == ["netstream"]]
        if flags:
            out.append(f"{name} ({', '.join(flags)})")
    return out


def d_statistics(c, a):
    ns = c.dev.running.netstream
    exp = c.dev.netflow
    st = exp.stats if exp else {}
    ver = {"5": "5", "9": "9", "ipfix": "IPFIX (10)"}.get(str(ns["version"]), ns["version"])
    hosts = ", ".join(f"{h}:{p}" for h, p in ns["hosts"]) or "-"
    ifs = _enabled_ifs(c)
    out = [" NetStream export information:",
           f"  {'Export version':<28}: {ver} ({ns.get('as_mode', 'origin-as')})",
           f"  {'Export host(s)':<28}: {hosts}",
           f"  {'Export source address':<28}: {ns['source'] or '-'}",
           f"  {'Active timeout (min)':<28}: {ns['active_min']}",
           f"  {'Inactive timeout (s)':<28}: {ns['inactive_s']}",
           f"  {'Sampler (fix-packets)':<28}: {ns['sampler']}",
           f"  {'Enabled interfaces':<28}: {ifs[0] if ifs else '-'}"]
    out += [f"  {'':<28}  {i}" for i in ifs[1:]]
    out += [f"  {'Flows in cache':<28}: {len(exp.cache()) * 2 if exp else 0}",
            f"  {'Export packets':<28}: {st.get('packets', 0)}",
            f"  {'Exported flow records':<28}: {st.get('records', 0)}",
            f"  {'Exported bytes':<28}: {st.get('bytes', 0)}",
            f"  {'Last export':<28}: {st.get('last_export') or '-'}"]
    if not exp:
        out.append(" Info: The NetStream exporter is disabled (netflow.enabled=false in config.json).")
    elif not ns["hosts"]:
        out.append(" Info: No export host configured (ip netstream export host <ip> <port>).")
    elif not ifs:
        out.append(" Info: No interface with ip netstream inbound/outbound; no flow is exported.")
    return "\n".join(out)


def d_cache(c, a):
    exp = c.dev.netflow
    if not exp:
        return "Info: The NetStream exporter is disabled."
    convs = sorted(exp.cache(), key=lambda x: -(x.up_b + x.dn_b))
    out = [f" Total conversations in cache: {len(convs)} (2 flows each; showing up to 50)",
           f" {'Pro':<4}{'SubscriberIP':<40}{'SPort':>6}  {'ServerIP':<40}{'DPort':>6} {'DstAS':>7} {'UpBytes':>12} "
           f"{'DownBytes':>12}"]
    for cv in convs[:50]:
        pro = {6: "TCP", 17: "UDP"}.get(cv.proto, str(cv.proto))
        out.append(f" {pro:<4}{cv.sub_ip:<40}{cv.sub_port:>6}  {cv.srv_ip:<40}{cv.srv_port:>6} {cv.srv_as:>7} "
                   f"{cv.up_b:>12} {cv.dn_b:>12}")
    return "\n".join(out)


def register(r):
    r.cmd("system", "ip netstream export version (5|9|ipfix)=ver [(origin-as|peer-as)=asmode]", version, level=2,
          cfg=True)
    r.cmd("system", "undo ip netstream export version", undo_version, level=2, cfg=True)
    r.cmd("system", "ip netstream export host {ip:IPV4} {port:PORT}", host, level=2, cfg=True)
    r.cmd("system", "undo ip netstream export host {ip:IPV4} [{port:PORT}]", undo_host, level=2, cfg=True)
    r.cmd("system", "ip netstream export source {ip:IPV4}", source, level=2, cfg=True)
    r.cmd("system", "undo ip netstream export source", undo_source, level=2, cfg=True)
    r.cmd("system", "ip netstream timeout active {minutes:ACTIVE}", timeout_active, level=2, cfg=True)
    r.cmd("system", "ip netstream timeout inactive {secs:INACTIVE}", timeout_inactive, level=2, cfg=True)
    r.cmd("system", "undo ip netstream timeout (active|inactive)=kind", undo_timeout, level=2, cfg=True)
    r.cmd("system", "ip netstream sampler fix-packets {rate:SAMPLE} (inbound|outbound)=dir", sampler, level=2,
          cfg=True)
    r.cmd("system", "undo ip netstream sampler (inbound|outbound)=dir", undo_sampler, level=2, cfg=True)
    for fam in ("ip", "ipv6"):
        r.cmd(["interface", "subif"], f"{fam} netstream (inbound|outbound)=dir", if_netstream(fam), level=2, cfg=True)
        r.cmd(["interface", "subif"], f"undo {fam} netstream (inbound|outbound)=dir", undo_if_netstream(fam), level=2, cfg=True)
    r.cmd(ALL_VIEWS, "display ip netstream statistics", d_statistics)
    r.cmd(ALL_VIEWS, "display ip netstream cache", d_cache)
