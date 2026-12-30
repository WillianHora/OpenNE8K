"""Acesso à CLI por Telnet (biblioteca padrão) e SSH (asyncssh, opcional).

Os dois usam o mesmo Terminal, que lê caractere a caractere e implementa o comportamento do VRP:
  ?        ajuda contextual (lista comandos/parâmetros possíveis e reimprime a linha)
  Tab      completa a palavra; Tab de novo alterna entre as opções
  setas    histórico de comandos (cima/baixo)
  Ctrl+U   apaga a linha; Ctrl+C cancela
  More     saídas maiores que screen-length são paginadas (espaço = página, Enter = linha, outra tecla = sai)
"""
from __future__ import annotations

import asyncio
import codecs
import os
import time

from .cli import CliSession

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, SGA = 1, 3
MORE = "  ---- More ----"
MAX_VTY = 21


def cli_user_info(dev, username: str):
    """(senha, nível) de um usuário da CLI, ou None. cli_users aceita "senha" ou {"password", "level"}."""
    u = dev.settings.get("cli_users", {}).get(username)
    if isinstance(u, str):
        return u, 3
    if isinstance(u, dict):
        return u.get("password", ""), int(u.get("level", 3))
    return None


def check_cli_login(dev, username: str, password: str, service: str):
    """Valida o login na CLI. Retorna (nível, None) ou (None, motivo).

    service: "ssh" ou "telnet". Com strict_login no config.json, exige também o que o NE8000 exige:
    servidor (stelnet/telnet server enable) ligado, protocolo permitido na user-interface vty e, para SSH,
    o 'ssh user' com service-type stelnet/all.
    """
    cfg = dev.running
    strict = dev.settings.get("strict_login", False)
    if strict:
        if not cfg.servers.get("stelnet" if service == "ssh" else "telnet", True):
            return None, f"{'stelnet' if service == 'ssh' else 'telnet'} server disabled"
        proto = cfg.vty.get("protocol", "all")
        if proto not in ("all", service):
            return None, f"user-interface vty allows only {proto}"
    info = cli_user_info(dev, username)
    if info:     # usuário do config.json (admin): sempre pode entrar, para não trancar o laboratório
        return (info[1], None) if info[0] == password else (None, "wrong password")
    u = cfg.local_users.get(username)
    if not u:
        return None, "user does not exist"
    if u.password != password:
        return None, "wrong password"
    if u.state == "block":
        return None, "user is blocked"
    if service not in u.service_types and "terminal" not in u.service_types:
        return None, f"service-type {service} is not configured for the user"
    if strict and service == "ssh":
        su = cfg.ssh_users.get(username)
        if not su:
            return None, "ssh user is not configured"
        if su.get("service", "stelnet") not in ("stelnet", "all"):
            return None, "ssh user service-type does not include stelnet"
        if su.get("auth", "password") not in ("password", "all", "password-rsa", "password-ecc"):
            return None, "ssh user authentication-type does not allow password"
    if strict and cfg.vty.get("auth_mode", "aaa") != "aaa":
        return None, f"user-interface vty authentication-mode is {cfg.vty.get('auth_mode')}"
    return u.level, None


def register_session(dev, cli, via: str, close):
    """Ocupa uma VTY. Retorna a entrada ou None se as 21 VTYs estiverem ocupadas."""
    if len(dev.cli_sessions) >= MAX_VTY:
        return None
    used = {e["vty"] for e in dev.cli_sessions}
    vty = next(i for i in range(MAX_VTY) if i not in used)
    entry = {"vty": vty, "user": cli.login_user, "peer": cli.peer, "via": via, "level": cli.level,
             "since": time.time(), "cli": cli, "close": close}
    dev.cli_sessions.append(entry)
    dev.vty = len(dev.cli_sessions)
    cli.vty_no = vty
    return entry


def unregister_session(dev, entry):
    if entry in dev.cli_sessions:
        dev.cli_sessions.remove(entry)
    dev.vty = len(dev.cli_sessions)


def _out(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\n", "\r\n")


class Terminal:
    def __init__(self, read_char, write, echo=True):
        self.read_char = read_char      # async () -> str | None
        self._write = write             # (str) -> None
        self.echo = echo
        self.history: list[str] = []
        self._skip_lf = False
        self._pushback: list[str] = []

    def write(self, text: str):
        self._write(_out(text))

    async def getc(self, idle: float | None = None):
        if self._pushback:
            return self._pushback.pop()
        if idle:
            try:
                return await asyncio.wait_for(self.read_char(), idle)
            except asyncio.TimeoutError:
                self.write("\nInfo: The connection was closed because the idle time expired.\n")
                return None
        return await self.read_char()

    async def readline(self, echo=True, cli: CliSession | None = None):
        """Lê uma linha. Com cli, ativa ?, Tab e histórico. Retorna None no fim da conexão."""
        buf = ""
        hist_idx = len(self.history)
        tab_state = None
        echo = echo and self.echo

        def redraw(new):
            nonlocal buf
            if echo:
                pad = max(0, len(buf) - len(new))
                self._write("\r" + (cli.prompt() if cli else "") + new + " " * pad + "\b" * pad)
            buf = new

        idle = None
        if cli is not None:
            minutes = cli.dev.running.vty.get("idle_timeout")
            idle = minutes * 60 if minutes else None
        while True:
            ch = await self.getc(idle)
            if ch is None:
                return None
            if self._skip_lf:
                self._skip_lf = False
                if ch in ("\n", "\x00"):
                    continue
            if ch != "\t":
                tab_state = None
            if ch in ("\r", "\n"):
                self._skip_lf = ch == "\r"
                if echo:
                    self._write("\r\n")
                if cli and buf.strip():
                    self.history.append(buf)
                    del self.history[:-50]
                return buf
            if ch in ("\x08", "\x7f"):
                if buf:
                    buf = buf[:-1]
                    if echo:
                        self._write("\b \b")
                continue
            if ch == "\x03":          # Ctrl+C
                if echo:
                    self._write("^C\r\n")
                return ""
            if ch == "\x15":          # Ctrl+U
                redraw("")
                continue
            if ch == "\x1b":          # sequência de escape (setas)
                c2 = await self.getc()
                if c2 in ("[", "O"):
                    c3 = await self.getc()
                    if cli and c3 == "A" and self.history:
                        hist_idx = max(0, hist_idx - 1)
                        redraw(self.history[hist_idx])
                    elif cli and c3 == "B":
                        hist_idx = min(len(self.history), hist_idx + 1)
                        redraw(self.history[hist_idx] if hist_idx < len(self.history) else "")
                continue
            if cli and not cli.pending and ch == "?":
                if echo:
                    self._write("?\r\n")
                self.write(cli.help(buf) + "\n")
                if echo:
                    self._write(cli.prompt() + buf)
                continue
            if cli and not cli.pending and ch == "\t":
                if tab_state is None:
                    prefix, words = cli.completions(buf)
                    if not words:
                        continue
                    tab_state = [prefix, words, -1]
                prefix, words, i = tab_state
                i = (i + 1) % len(words)
                tab_state[2] = i
                redraw(prefix + words[i] + (" " if len(words) == 1 else ""))
                continue
            if ch < " ":
                continue
            buf += ch
            if echo:
                self._write(ch)

    async def page(self, cli: CliSession, text: str):
        """Escreve a saída respeitando o screen-length (---- More ----)."""
        n = cli.screen_length
        lines = text.split("\n")
        if not n or len(lines) <= n:
            self.write(text + "\n")
            return
        i = 0
        self.write("\n".join(lines[:n]) + "\n")
        i = n
        while i < len(lines):
            self._write(MORE)
            ch = await self.getc()
            self._write("\r" + " " * len(MORE) + "\r")
            if ch is None:
                return
            if ch in ("\r", "\n"):
                self._skip_lf = ch == "\r"
                step = 1
            elif ch == " ":
                step = n
            else:                     # Ctrl+C, q ou qualquer outra tecla encerra a paginação
                return
            self.write("\n".join(lines[i:i + step]) + "\n")
            i += step

    async def session(self, cli: CliSession):
        self.write(cli.banner() + "\n")
        self._write(cli.prompt())
        while True:
            if cli.pending and getattr(cli.pending, "secret", False):
                line = await self.readline(echo=False)     # senha: sem eco e fora do histórico
                if line is not None:
                    self._write("\r\n")
            else:
                line = await self.readline(cli=cli)
            if line is None:
                return
            out, close = await cli.handle(line)
            if close:
                return
            if cli.pending:
                self.write(out)
            else:
                if out:
                    await self.page(cli, out)
                self._write(cli.prompt())


# --------------------------------------------------------------------------- Telnet
class TelnetConn:
    def __init__(self, dev, mgr, reader, writer):
        self.dev, self.mgr, self.r, self.w = dev, mgr, reader, writer
        self.peer = (writer.get_extra_info("peername") or ("-",))[0]
        self.dec = codecs.getincrementaldecoder("utf-8")(errors="replace")

    async def read_char(self):
        while True:
            b = await self.r.read(1)
            if not b:
                return None
            c = b[0]
            if c == IAC:
                cmd = await self.r.read(1)
                if not cmd:
                    return None
                if cmd[0] in (DO, DONT, WILL, WONT):
                    await self.r.read(1)
                elif cmd[0] == SB:
                    while True:
                        x = await self.r.read(1)
                        if not x:
                            return None
                        if x[0] == IAC and (await self.r.read(1))[:1] == bytes([SE]):
                            break
                elif cmd[0] == IAC:
                    return self.dec.decode(bytes([IAC]))
                continue
            s = self.dec.decode(b)
            if s:
                return s

    def write(self, text: str):
        self.w.write(text.encode("utf-8", errors="replace"))

    async def run(self):
        term = Terminal(self.read_char, self.write, echo=True)
        counted = False
        try:
            self.w.write(bytes([IAC, WILL, ECHO, IAC, WILL, SGA]))
            level = None
            for _ in range(3):
                term.write("\nUsername:")
                user = await term.readline()
                if user is None:
                    return
                term.write("Password:")
                pw = await term.readline(echo=False)
                if pw is None:
                    return
                level, reason = check_cli_login(self.dev, user.strip(), pw, "telnet")
                if level is not None:
                    break
                term.write("Error: Failed to authenticate.\n")
                self.dev.log("cli-login-failed", user=user.strip(), peer=self.peer, via="telnet", reason=reason)
            else:
                return
            cli = CliSession(self.dev, self.mgr, user.strip(), self.peer, level=level, interactive=True)
            entry = register_session(self.dev, cli, "TEL", self.w.close)
            if entry is None:
                term.write("Error: The number of VTY users reaches the upper limit.\n")
                self.dev.log("cli-login-failed", user=user.strip(), peer=self.peer, via="telnet", reason="vty full")
                return
            counted = entry
            self.dev.log("cli-login", user=user.strip(), peer=self.peer, via="telnet", level=level, vty=entry["vty"])
            await term.session(cli)
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            if counted:
                unregister_session(self.dev, counted)
            self.w.close()


async def start_telnet(dev, mgr, host, port):
    async def handler(r, w):
        await TelnetConn(dev, mgr, r, w).run()
    return await asyncio.start_server(handler, host, port)


# --------------------------------------------------------------------------- SSH
async def start_ssh(dev, mgr, host, port, key_file):
    try:
        import asyncssh
    except ImportError:
        print("[ssh] asyncssh nao instalado (pip install asyncssh) - SSH desativado, use Telnet.")
        return None

    if not os.path.exists(key_file):
        asyncssh.generate_private_key("ssh-rsa", key_size=2048).write_private_key(key_file)

    levels: dict = {}

    class Server(asyncssh.SSHServer):
        def connection_made(self, conn):
            self._conn = conn
            self._peer = conn.get_extra_info("peername")[0]

        def begin_auth(self, username):
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            lvl, reason = check_cli_login(dev, username, password, "ssh")
            if lvl is None:
                dev.log("cli-login-failed", user=username, peer=self._peer, via="ssh", reason=reason)
            else:
                dev.log("cli-login", user=username, peer=self._peer, via="ssh", level=lvl)
                levels[id(self._conn)] = lvl
            return lvl is not None

    async def handle(process):
        conn = process.channel.get_connection()
        peer = process.get_extra_info("peername")[0]
        user = process.get_extra_info("username")
        level = levels.pop(id(conn), 3)
        try:
            if process.command:   # ssh host "display version"
                cli = CliSession(dev, mgr, user, peer, level=level)
                for cmd in process.command.split(";"):
                    out, _ = await cli.handle(cmd)
                    process.stdout.write(_out(out) + "\r\n")
                process.exit(0)
                return
            interactive = process.get_terminal_type() is not None

            async def read_char():
                while True:
                    try:
                        data = await process.stdin.read(1)
                    except asyncssh.TerminalSizeChanged:
                        continue
                    return data or None

            cli = CliSession(dev, mgr, user, peer, level=level, interactive=interactive)
            term = Terminal(read_char, process.stdout.write, echo=interactive)
            entry = register_session(dev, cli, "SSH", process.channel.close)
            if entry is None:
                process.stdout.write("Error: The number of VTY users reaches the upper limit.\r\n")
                dev.log("cli-login-failed", user=user, peer=peer, via="ssh", reason="vty full")
                process.exit(1)
                return
            try:
                await term.session(cli)
            finally:
                unregister_session(dev, entry)
        except (asyncssh.BreakReceived, asyncssh.SignalReceived, asyncssh.misc.ConnectionLost,
                BrokenPipeError, ConnectionError):
            pass
        process.exit(0)

    return await asyncssh.create_server(Server, host, port, server_host_keys=[key_file],
                                        process_factory=handle, encoding="utf-8", line_editor=False)
