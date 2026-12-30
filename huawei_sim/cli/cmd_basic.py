"""Comandos gerais: views, commit/rollback, save, display de sistema, ping, test-aaa."""
from __future__ import annotations

import asyncio
import random
import time

from .. import radius as R
from .engine import ALL_VIEWS, CONFIG_VIEWS, IF_VIEWS, CliError
from .fmt import SEP


# ------------------------------------------------------------------ navegação
def system_view(c, a):
    c.enter("system")
    return "Enter system view, return user view with return command."


async def quit_(c, a):
    v = c.view_name
    if v == "user":
        return "", True
    if v == "system":
        return await c.leave_to_user()
    c.view.pop()
    return ""


async def return_(c, a):
    return await c.leave_to_user()


async def commit(c, a):
    out = await c.commit(a.get("label"))
    if c.dev.trial:     # commit comum confirma o commit trial em andamento
        _end_trial(c.dev)
        c.dev.log("commit-trial-confirmed", user=c.login_user)
        out = (out + "\n" if out else "") + "Info: The trial configuration has been confirmed."
    return out


# ------------------------------------------------------------------ commit trial / abort trial
def _end_trial(dev):
    t = dev.trial
    dev.trial = None
    if t and t.get("task") and not t["task"].done():
        t["task"].cancel()
    return t


def _trial_rollback(dev, t, user, label):
    from ..state import Config
    dev.commit_config(Config.from_dict(t["snapshot"]), user, label)


async def _trial_timer(dev, secs):
    await asyncio.sleep(secs)
    t = dev.trial
    if t is None:
        return
    dev.trial = None
    _trial_rollback(dev, t, "system", "trial-timeout")
    dev.log("commit-trial-rollback", reason="timeout", user=t["user"], seconds=secs)


async def commit_trial(c, a):
    if c.dev.trial:
        raise CliError("Error: A trial commit is in progress. Confirm it with commit or cancel it with abort trial.")
    if not c.ops:
        raise CliError("Error: No configuration change to commit.")
    secs = a.get("secs", 600)
    snapshot = c.dev.running.to_dict()
    out = await c.commit("trial")
    c.dev.trial = {"snapshot": snapshot, "user": c.login_user, "seconds": secs, "until": time.time() + secs,
                   "task": asyncio.ensure_future(_trial_timer(c.dev, secs))}
    c.dev.log("commit-trial", user=c.login_user, seconds=secs)
    info = (f"Info: The configuration will be rolled back automatically in {secs} seconds "
            "if it is not confirmed with the commit command.")
    return (out + "\n" if out else "") + info


def abort_trial(c, a):
    t = _end_trial(c.dev)
    if not t:
        raise CliError("Error: No trial commit is in progress.")
    _trial_rollback(c.dev, t, c.login_user, "abort-trial")
    c.dev.log("commit-trial-rollback", reason="abort", user=c.login_user)
    return "Info: The trial configuration has been rolled back."


def d_trial(c, a):
    t = c.dev.trial
    if not t:
        return "Info: No trial commit is in progress."
    left = max(0, int(t["until"] - time.time()))
    return "\n".join([f"  Trial status        : running", f"  User                : {t['user']}",
                      f"  Trial time(s)       : {t['seconds']}", f"  Remaining time(s)   : {left}"])


def abort(c, a):
    c.discard()
    c.view = [("user", None)]
    return ""


def save(c, a):
    async def answer(x):
        if x.startswith("y"):
            c.dev.save()
            return ("Now saving the current configuration to the slot 1 .\n"
                    "Info: Save the configuration successfully."), False
        return "", False
    c.pending = answer
    return "Warning: The current configuration will be written to the device. Continue? [Y/N]:"


def screen_length(c, a):
    c.screen_length = a["n"]
    return "Info: The configuration takes effect on the current user terminal interface only."


def sysname(c, a):
    c.cfg().sysname = a["name"]


# ------------------------------------------------------------------ rollback
def _rollback_to(c, snap: dict, desc: str):
    from ..state import Config

    def answer_factory():
        async def answer(x):
            if not x.startswith("y"):
                return "", False
            c.dev.commit_config(Config.from_dict(snap), c.login_user, f"rollback:{desc}")
            return "Info: Rollback succeeded.", False
        return answer
    c.pending = answer_factory()
    return f"Warning: The system will roll back the configuration to {desc}. Continue? [Y/N]:"


def rollback_commit_id(c, a):
    cid = str(a["cid"])
    for cm in c.dev.commits:
        if cm["id"] == cid:
            return _rollback_to(c, cm["config"], f"commit-id {cid}")
    raise CliError(f"Error: The commit ID {cid} does not exist.")


def rollback_label(c, a):
    for cm in reversed(c.dev.commits):
        if cm["label"] == a["label"]:
            return _rollback_to(c, cm["config"], f"label {a['label']}")
    raise CliError(f"Error: The label {a['label']} does not exist.")


def rollback_last(c, a):
    n = a["n"]
    if n > len(c.dev.commits):
        raise CliError(f"Error: Only {len(c.dev.commits)} commit(s) can be rolled back.")
    idx = len(c.dev.commits) - n - 1
    snap = c.dev.commits[idx]["config"] if idx >= 0 else c.dev.baseline
    return _rollback_to(c, snap, f"the state before the last {n} commit(s)")


def d_commit_list(c, a):
    cms = list(reversed(c.dev.commits))
    out = [SEP, f"  {'No.':<5}{'CommitId':<13}{'Label':<20}{'User':<12}Date Time", SEP]
    for i, cm in enumerate(cms, 1):
        out.append(f"  {i:<5}{cm['id']:<13}{cm['label'][:19]:<20}{cm['user'][:11]:<12}{cm['time']}")
    out += [SEP, f"  Total : {len(cms)}"]
    return "\n".join(out)


def d_candidate(c, a):
    if a.get("chg"):
        if not c.ops:
            return "Info: No configuration changes."
        return "\n".join(["#"] + [f"{'  ' * (len(v) - 2)}{ln}" for v, ln in c.ops] + ["#"])
    return (c.cand or c.dev.running).render(phys=c.dev.physical_interfaces())


# ------------------------------------------------------------------ display de sistema
def d_version(c, a):
    up = int(time.time() - c.dev.started)
    model = c.dev.settings.get("model", "NetEngine 8000 M8")
    ver = c.dev.settings.get("software_version", "V800R021C10SPC600")
    return (
        "Huawei Versatile Routing Platform Software\n"
        f"VRP (R) software, Version 8.211 ({model} {ver})\n"
        "Copyright (C) 2012-2026 Huawei Technologies Co., Ltd.\n"
        f"HUAWEI {model} uptime is {up // 86400} days, {(up % 86400) // 3600} hours, {(up % 3600) // 60} minutes\n"
        "Patch Version: V800R021SPH120"
    )


def d_clock(c, a):
    return time.strftime("%Y-%m-%d %H:%M:%S") + "\n" + time.strftime("%A") + "\nTime Zone(UTC) : UTC"


def d_this(c, a):
    cfg = c.cand or c.dev.running
    v, arg = c.view[-1]
    lines = {
        "system": lambda: [f"sysname {cfg.sysname}"],
        "aaa": cfg.r_aaa,
        "domain": lambda: ["aaa"] + cfg.r_domain(arg) + ["#"],
        "authen": lambda: ["aaa"] + cfg.r_authen(arg) + ["#"],
        "acct": lambda: ["aaa"] + cfg.r_acct(arg) + ["#"],
        "pool": lambda: cfg.r_pool(arg),
        "radius": lambda: cfg.r_radius(arg),
        **{iv: (lambda: cfg.r_interface(arg)) for iv in IF_VIEWS},
        "uvlan": lambda: cfg.r_interface(arg[0]),
        "bas": lambda: cfg.r_interface(arg),
        "qos": lambda: cfg.r_qos(arg),
        "v6prefix": lambda: cfg.r_v6prefix(arg),
        "v6pool": lambda: cfg.r_v6pool(arg),
        "acl": lambda: cfg.r_acl(arg),
        "vty": cfg.r_vty,
        "bgp": cfg.r_bgp,
        "bgp-af4": lambda: [f"bgp {cfg.bgp['asn']}"] + cfg.r_bgp_af("ipv4") + ["#"],
        "bgp-af6": lambda: [f"bgp {cfg.bgp['asn']}"] + cfg.r_bgp_af("ipv6") + ["#"],
    }.get(v)
    if not lines:
        return "#\nreturn"
    body = lines()
    if body and body[-1] == "#":
        body = body[:-1]
    return "\n".join(["#"] + body + ["#", "return"])


def d_current(c, a):
    sec = a.get("sec")
    out = c.dev.running.render(sec, phys=c.dev.physical_interfaces())
    if sec is None and c.dev.commits:
        last = c.dev.commits[-1]
        tz = time.strftime("%z")
        out = out.replace("\n#\n", f"\n!Last configuration was updated at {last['time']}{tz[:3]}:{tz[3:]} "
                                    f"by {last['user']}\n#\n", 1)
    return out


def _load(c):
    """Carga simulada proporcional ao número de assinantes."""
    n = len(c.dev.sessions)
    cpu = min(95, 6 + n // 400 + random.randint(0, 3))
    mem = min(92, 28 + n // 1500)
    return cpu, mem


def d_cpu(c, a):
    cpu, _ = _load(c)
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    return "\n".join([
        f"CPU utilization statistics at {now} {random.randint(0, 999)} ms",
        "-------------------------------------------------------------------------------",
        f"System CPU Using Percentage :   {cpu}%",
        f"CPU utilization for five seconds: {cpu}%: one minute: {max(1, cpu - 1)}%: five minutes: {max(1, cpu - 1)}%",
        f"Max CPU Usage :                 {min(99, cpu + 15)}%",
        f"Max CPU Usage Stat. Time : {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(c.dev.started))}",
        "-------------------------------------------------------------------------------",
        "ServiceName  UseRate",
        "-------------------------------------------------------------------------------",
        f"BAS          {max(0, cpu - 4)}%",
        "SYSTEM       2%",
        "ARP          0%",
        "-------------------------------------------------------------------------------",
    ])


def d_memory(c, a):
    _, mem = _load(c)
    total = 16777216
    used = total * mem // 100
    return "\n".join([
        f" Memory utilization statistics at {time.strftime('%Y-%m-%d %H:%M:%S')} {random.randint(0, 999)} ms",
        f" System Total Memory Is: {total} Kbytes",
        f" Total Memory Used Is: {used} Kbytes",
        f" Memory Using Percentage Is: {mem}%",
    ])


def d_device(c, a):
    model = c.dev.settings.get("model", "NetEngine 8000 M8")
    boards = [("1", "CR5D00EEGF", "Present", "Registered", "Normal", "MMB", "1", "Master"),
              ("2", "CR5D00EEGF", "Present", "Registered", "Normal", "MMB", "1", "Slave"),
              ("3", "CR5D00E8XF", "Present", "Registered", "Normal", "LPU", "1", "NA"),
              ("PWR1", "PAC3KS54", "Present", "Registered", "Normal", "PWR", "1", "NA"),
              ("FAN1", "FAN", "Present", "Registered", "Normal", "FAN", "1", "NA")]
    out = [f"{model}'s Device status:",
           "-------------------------------------------------------------------------------",
           f"{'Slot':<6}{'Type':<13}{'Online':<9}{'Register':<12}{'Status':<8}{'Role':<6}{'LsId':<6}Primary",
           "-------------------------------------------------------------------------------"]
    out += [f"{b[0]:<6}{b[1]:<13}{b[2]:<9}{b[3]:<12}{b[4]:<8}{b[5]:<6}{b[6]:<6}{b[7]}" for b in boards]
    out.append("-------------------------------------------------------------------------------")
    return "\n".join(out)


def d_license(c, a):
    total = c.dev.settings.get("license_bas_users", 64000)
    used = len(c.dev.sessions)
    return "\n".join([
        "Active License     : flash:/LICENSE_NE8000_SIM.xml",
        "License state      : Normal",
        "Revoke ticket      : No ticket",
        "RD of Trial        : -",
        "",
        " Item name                      Item type  Value     Used      Description",
        "-------------------------------------------------------------------------------",
        f" LNE8KBAS01                     Resource   {total:<9} {used:<9} BAS Online Users",
        " LNE8KIPV601                    Function   YES       YES       IPv6 Access",
        "-------------------------------------------------------------------------------",
    ])


async def test_aaa(c, a):
    g = c.dev.running.radius_groups.get(a["group"])
    if not g:
        raise CliError(f"Error: The RADIUS server template {a['group']} does not exist.")
    if not g.auth_servers:
        raise CliError("Error: No authentication server is configured in the template.")
    code, attrs = await c.mgr.radius_auth(g, a["user"], a["password"], c.mgr._nas_attrs(mac="0000-0000-0000", group=g))
    if code is None:
        return "Info: Account test time out."
    if code == "bad-authenticator":
        return "Info: Account test failed. (shared-key mismatch)"
    if code != R.ACCESS_ACCEPT:
        msg = R.get(attrs, R.REPLY_MESSAGE)
        return "Info: Account test failed." + (f"\n  Reply-Message : {msg}" if msg else "")
    out = ["Info: Account test succeed.", "  Attributes received:"]
    names = {R.FRAMED_IP_ADDRESS: "Framed-IP-Address", R.FILTER_ID: "Filter-Id", R.SESSION_TIMEOUT: "Session-Timeout",
             R.IDLE_TIMEOUT: "Idle-Timeout", R.ACCT_INTERIM_INTERVAL: "Acct-Interim-Interval",
             R.FRAMED_POOL: "Framed-Pool", R.FRAMED_IPV6_PREFIX: "Framed-IPv6-Prefix",
             R.DELEGATED_IPV6_PREFIX: "Delegated-IPv6-Prefix", R.REPLY_MESSAGE: "Reply-Message"}
    vsa = {R.HW_INPUT_AVG_RATE: "Huawei-Input-Average-Rate", R.HW_OUTPUT_AVG_RATE: "Huawei-Output-Average-Rate",
           R.HW_INPUT_PEAK_RATE: "Huawei-Input-Peak-Rate", R.HW_OUTPUT_PEAK_RATE: "Huawei-Output-Peak-Rate",
           R.HW_QOS_PROFILE_NAME: "Huawei-Qos-Profile-Name", R.HW_DOMAIN_NAME: "Huawei-Domain-Name"}
    for t, v in attrs:
        if t == R.VSA:
            label = vsa.get(v[1], f"Vendor-{v[0]}-Attr-{v[1]}") if v[0] == R.HUAWEI else f"Vendor-{v[0]}-Attr-{v[1]}"
            out.append(f"    {label:<28}: {v[2]}")
        elif t in names:
            out.append(f"    {names[t]:<28}: {v}")
    return "\n".join(out)


def register(r):
    ALL, CFG = ALL_VIEWS, CONFIG_VIEWS
    r.cmd(ALL, "quit", quit_, level=0)
    r.cmd(ALL, "screen-length {n:LINES} temporary", screen_length, level=0)
    r.cmd(CFG, "return", return_, level=2)
    r.cmd(CFG, "commit [label {label:NAME}]", commit, level=2)
    r.cmd(CFG, "commit trial [{secs:TRIAL}]", commit_trial, level=2)
    r.cmd(ALL, "abort trial", abort_trial, level=2)
    r.cmd(ALL, "display configuration trial status", d_trial, level=2)
    r.cmd(CFG, "abort", abort, level=2)
    r.cmd("user", "system-view", system_view, level=2)
    r.cmd("user", "save", save, level=3)
    r.cmd("user", "rollback configuration to commit-id {cid:COMMIT}", rollback_commit_id, level=3)
    r.cmd("user", "rollback configuration to label {label:NAME}", rollback_label, level=3)
    r.cmd("user", "rollback configuration last {n:COUNT}", rollback_last, level=3)
    r.cmd("system", "sysname {name:NAME}", sysname, level=2, cfg=True)
    r.cmd(ALL, "test-aaa {user:USER} {password:PASS} (radius-template|radius-group)=kw {group:NAME} [pap]",
          test_aaa, level=2)

    r.cmd(ALL, "display version", d_version)
    r.cmd(ALL, "display clock", d_clock)
    r.cmd(ALL, "display this", d_this)
    r.cmd(ALL, "display current-configuration", d_current)
    r.cmd(ALL, "display current-configuration configuration "
               "(aaa|ip-pool|radius-server|qos-profile|ipv6|interface|acl|user-interface|bgp|netstream|static)=sec",
          d_current)
    r.cmd(ALL, "display cpu-usage", d_cpu)
    r.cmd(ALL, "display memory-usage", d_memory)
    r.cmd(ALL, "display device", d_device)
    r.cmd(ALL, "display license", d_license)
    r.cmd(CFG, "display configuration candidate [(changes)=chg]", d_candidate, level=2)
    r.cmd(ALL, "display configuration commit list", d_commit_list, level=2)
