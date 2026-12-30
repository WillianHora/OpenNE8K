"""Acesso à CLI: ssh user, stelnet/telnet server, user-interface vty, local-user state, display users e
free user-interface vty."""
from __future__ import annotations

import time

from ..state import LocalUser
from .engine import ALL_VIEWS, CliError
from .fmt import hms


# ------------------------------------------------------------------ servidores
def server_enable(c, a):
    c.cfg().servers[a["srv"]] = True


def server_disable(c, a):
    c.cfg().servers[a["srv"]] = False
    return (f"Warning: New {a['srv']} connections will be refused. "
            "Users already logged in are not disconnected.")


# ------------------------------------------------------------------ ssh user
def _ssh_user(c, name):
    return c.cfg().ssh_users.setdefault(name, {"auth": "password", "service": "stelnet"})


def ssh_user(c, a):
    _ssh_user(c, a["username"])


def ssh_user_auth(c, a):
    _ssh_user(c, a["username"])["auth"] = a["auth"]


def ssh_user_service(c, a):
    _ssh_user(c, a["username"])["service"] = a["svc"]


def undo_ssh_user(c, a):
    if c.cfg().ssh_users.pop(a["username"], None) is None:
        raise CliError(f"Error: The SSH user {a['username']} does not exist.")


# ------------------------------------------------------------------ user-interface vty
def vty(c, a):
    first, last = a["first"], a.get("last", a["first"])
    if last < first:
        raise CliError("Error: The end number must be greater than or equal to the start number.")
    c.enter("vty", f"{first}-{last}" if last != first else str(first))


def vty_auth(c, a):
    c.cfg().vty["auth_mode"] = a["mode"]
    if a["mode"] != "aaa":
        return ("Warning: Only authentication-mode aaa is simulated for logins. "
                "With strict_login, logins will be refused while this mode is configured.")


def vty_protocol(c, a):
    c.cfg().vty["protocol"] = a["proto"]


def vty_level(c, a):
    c.cfg().vty["level"] = a["level"]


def vty_idle(c, a):
    minutes = a["min"] + (1 if a.get("sec") else 0)
    c.cfg().vty["idle_timeout"] = minutes or None


def vty_undo_idle(c, a):
    c.cfg().vty["idle_timeout"] = None


# ------------------------------------------------------------------ local-user state
def lu_state(c, a):
    u = c.cfg().local_users.setdefault(a["username"], LocalUser(a["username"]))
    u.state = a["state"]


# ------------------------------------------------------------------ sessões
def d_users(c, a):
    now = time.time()
    out = ["  User-Intf    Delay    Type   Network Address     AuthenStatus    AuthorcmdFlag"]
    entries = sorted(c.dev.cli_sessions, key=lambda e: e["vty"])
    if not entries:      # sessão sem VTY (testes, ssh com comando): mostra só a atual
        entries = [{"vty": c.vty_no, "user": c.login_user, "peer": c.peer, "via": "SSH", "cli": c}]
    for e in entries:
        mark = "+" if e["cli"] is c else " "
        idle = hms(int(now - e["cli"].last_input))
        if len(idle) < 8:
            idle = "0" + idle
        out.append(f"{mark} {129 + e['vty']:<3} VTY {e['vty']:<3} {idle} {e['via']:<6} {e['peer']:<19} "
                   "pass            no")
        out.append(f"  Username : {e['user']}")
    return "\n".join(out)


def free_vty(c, a):
    for e in list(c.dev.cli_sessions):
        if e["vty"] == a["n"]:
            if e["cli"] is c:
                raise CliError("Error: The user interface is being used by the current user.")

            async def answer(x):
                if not x.startswith("y"):
                    return "", False
                c.dev.log("cli-session-freed", vty=e["vty"], user=e["user"], by=c.login_user)
                e["close"]()
                return f"[OK] VTY {e['vty']} has been freed.", False
            c.pending = answer
            return f"Warning: User interface vty{e['vty']} will be freed. Continue? [Y/N]:"
    raise CliError(f"Error: No user is logged in on vty{a['n']}.")


def d_ssh_users(c, a):
    users = c.dev.running.ssh_users
    if "username" in a:
        users = {k: v for k, v in users.items() if k == a["username"]}
        if not users:
            return "Error: The SSH user does not exist."
    if not users:
        return "Info: No SSH user is configured."
    out = []
    for name, su in users.items():
        out += ["  -------------------------------------------------------------",
                f"  User Name            : {name}",
                f"  Authentication-type  : {su.get('auth', 'password')}",
                "  User Public Key Name : -",
                f"  Service-type         : {su.get('service', 'stelnet')}",
                "  Authorization-cmd    : No"]
    out += ["  -------------------------------------------------------------", f"  Total {len(users)}, 1 printed."
            if len(users) == 1 else f"  Total {len(users)}, {len(users)} printed."]
    return "\n".join(out)


def d_ssh_status(c, a):
    srv = c.dev.running.servers
    port = c.dev.settings.get("ports", {}).get("ssh", 2222)

    def onoff(v):
        return "Enable" if v else "Disable"
    return "\n".join([
        f"  {'SSH Version':<43}: 2.0",
        f"  {'SSH authentication timeout (Seconds)':<43}: 60",
        f"  {'SSH authentication retries (Times)':<43}: 3",
        f"  {'SSH server key generating interval (Hours)':<43}: 0",
        f"  {'SSH version 1.x compatibility':<43}: Disable",
        f"  {'SFTP IPv4 server':<43}: Disable",
        f"  {'STELNET IPv4 server':<43}: {onoff(srv.get('stelnet', True))}",
        f"  {'SSH server port':<43}: {port}",
    ])


def d_telnet_status(c, a):
    srv = c.dev.running.servers
    port = c.dev.settings.get("ports", {}).get("telnet", 2323)
    return "\n".join([f"  {'TELNET IPv4 server':<26}: {'Enable' if srv.get('telnet', True) else 'Disable'}",
                      f"  {'TELNET server port':<26}: {port}"])


def register(r):
    ALL = ALL_VIEWS
    r.cmd("system", "(stelnet|telnet)=srv server enable", server_enable, level=3, cfg=True)
    r.cmd("system", "undo (stelnet|telnet)=srv server enable", server_disable, level=3, cfg=True)
    r.cmd("system", "ssh user {username:USER}", ssh_user, level=3, cfg=True)
    r.cmd("system", "ssh user {username:USER} authentication-type (password|rsa|ecc|all|password-rsa|password-ecc)=auth",
          ssh_user_auth, level=3, cfg=True)
    r.cmd("system", "ssh user {username:USER} service-type (stelnet|sftp|snetconf|all)=svc",
          ssh_user_service, level=3, cfg=True)
    r.cmd("system", "undo ssh user {username:USER}", undo_ssh_user, level=3, cfg=True)
    r.cmd("system", "user-interface vty {first:VTY} [{last:VTY}]", vty, level=3)
    r.cmd("vty", "authentication-mode (aaa|password|none)=mode", vty_auth, level=3, cfg=True)
    r.cmd("vty", "protocol inbound (ssh|telnet|all)=proto", vty_protocol, level=3, cfg=True)
    r.cmd("vty", "user privilege level {level:LEVEL}", vty_level, level=3, cfg=True)
    r.cmd("vty", "idle-timeout {min:MINUTES} [{sec:SECONDS}]", vty_idle, level=3, cfg=True)
    r.cmd("vty", "undo idle-timeout", vty_undo_idle, level=3, cfg=True)
    r.cmd("aaa", "local-user {username:USER} state (active|block)=state", lu_state, level=3, cfg=True)
    r.cmd("user", "free user-interface vty {n:VTY}", free_vty, level=3)
    r.cmd(ALL, "display users", d_users)
    r.cmd(ALL, "display ssh user-information [{username:USER}]", d_ssh_users, level=3)
    r.cmd(ALL, "display ssh server status", d_ssh_status)
    r.cmd(ALL, "display telnet server status", d_telnet_status)
