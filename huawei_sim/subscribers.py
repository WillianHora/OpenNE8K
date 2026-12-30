"""Ciclo de vida dos assinantes simulados.

Login PPPoE (local/RADIUS), accounting (Start/Interim/Stop/On/Off), CoA/DM, tráfego por perfil,
rotatividade (churn), cenários de falha e failover entre servidores RADIUS.
"""
from __future__ import annotations

import asyncio
import hashlib
import random
import time
from collections import deque

from . import radius as R
from .state import OFFLINE_REASON, Domain, Session, interim_seconds, weight

DEFAULT_TRAFFIC = {
    "light": {"weight": 60, "down": [0.02, 0.15], "up": [0.01, 0.05]},
    "heavy": {"weight": 25, "down": [0.30, 0.80], "up": [0.05, 0.30]},
    "idle": {"weight": 15, "down": [0, 0], "up": [0, 0]},
}


def _password_ok(stored: str, password: str | None, chap=None) -> bool:
    """PAP compara a senha; CHAP-MD5 (RFC 1994) confere MD5(id + senha + desafio) == resposta."""
    if chap:
        cid, challenge, response = chap
        return hashlib.md5(bytes([cid]) + stored.encode() + challenge).digest() == response
    return stored == password


class SubscriberManager:
    def __init__(self, device):
        self.dev = device
        self.st = device.settings
        self.credentials: dict[str, dict] = {}     # username -> dados para reconectar
        self.server_state: dict[tuple, dict] = {}  # (ip, port) -> {"state", "dead_until"}
        self._acct_chain: dict[int, asyncio.Task] = {}
        self._bg: set = set()
        self.logout_hooks: list = []               # fn(sessão, causa): chamado a cada logout (ex.: PPPoE)
        cache = self.st.get("acct_cache", {})
        self.cache_cfg = {"enabled": bool(cache.get("enabled", True)), "max": int(cache.get("max", 10000)),
                          "retry_s": float(cache.get("retry_s", 30)),
                          "status": [x.lower() for x in cache.get("status", ["start", "stop"])]}
        self.acct_cache: dict[str, deque] = {}     # grupo -> pacotes de accounting aguardando o RADIUS voltar
        self._flush_locks: dict[str, asyncio.Lock] = {}
        churn = self.st.get("churn", {})
        self.churn = {"enabled": bool(churn.get("enabled", False)),
                      "drops_per_minute": float(churn.get("drops_per_minute", 2)),
                      "reconnect_delay_s": list(churn.get("reconnect_delay_s", [5, 60])),
                      "causes": list(churn.get("causes", ["lost-carrier", "user-request", "port-error"]))}

    # ------------------------------------------------------------------ util
    def spawn(self, coro):
        t = asyncio.ensure_future(coro)
        self._bg.add(t)
        t.add_done_callback(self._bg.discard)
        return t

    async def drain(self, timeout=5.0):
        """Espera as tarefas em segundo plano (accounting etc.). Útil em testes e no desligamento."""
        end = time.time() + timeout
        while self._bg and time.time() < end:
            await asyncio.sleep(0.01)

    def _nas_ip(self, group=None) -> str:
        """NAS-IP-Address: IP de origem do grupo (source interface/ip-address) ou nas_ip do config.json."""
        if group is not None:
            ip = self.dev.running.group_source_ip(group.name)
            if ip:
                return ip
        ip = self.st.get("nas_ip")
        if ip and ip != "auto":
            return ip
        # "auto"/null: IP da interface de gerência (fixo ou aprendido por DHCP)
        mgmt = self.st.get("mgmt_interface", "GigabitEthernet0/0/0")
        ip = self.dev.running.interface_ip(mgmt)
        if not ip and self.dev.host_addrs.get(mgmt):
            ip = self.dev.host_addrs[mgmt][0].split("/")[0]
        return ip or "127.0.0.1"

    def _nas_attrs(self, s: Session | None = None, mac: str = "", interface: str = "", vlan=None, group=None):
        attrs = [(R.NAS_IP_ADDRESS, self._nas_ip(group)),
                 (R.NAS_IDENTIFIER, self.dev.running.sysname),
                 (R.NAS_PORT_TYPE, 15),  # Ethernet
                 (R.SERVICE_TYPE, 2), (R.FRAMED_PROTOCOL, 1)]
        mac = s.mac if s else mac
        interface = s.interface if s else interface
        vlan = s.vlan if s else vlan
        if mac:
            attrs.append((R.CALLING_STATION_ID, mac))
        port = interface.split("/")[-1].split(".")[0] if interface else 0
        attrs.append((R.NAS_PORT_ID, f"slot=1;subslot=0;port={port};vlanid={vlan or 0};"))
        return attrs

    def _radius_group(self, domain: Domain):
        return self.dev.running.radius_groups.get(domain.radius_group)

    @staticmethod
    def _kbps(v):
        return int(v) // 1000 if isinstance(v, int) and v else None

    def _rates_from(self, attrs):
        return {"up_cir_kbps": self._kbps(R.get_vsa(attrs, R.HUAWEI, R.HW_INPUT_AVG_RATE)),
                "down_cir_kbps": self._kbps(R.get_vsa(attrs, R.HUAWEI, R.HW_OUTPUT_AVG_RATE)),
                "up_pir_kbps": self._kbps(R.get_vsa(attrs, R.HUAWEI, R.HW_INPUT_PEAK_RATE)),
                "down_pir_kbps": self._kbps(R.get_vsa(attrs, R.HUAWEI, R.HW_OUTPUT_PEAK_RATE))}

    def _pick_profile(self) -> str:
        profiles = self.st.get("traffic_profiles", DEFAULT_TRAFFIC)
        names = list(profiles)
        return random.choices(names, weights=[profiles[n].get("weight", 1) for n in names])[0]

    # ------------------------------------------------------------------ servidores RADIUS (failover)
    def server_status(self, ip, port) -> str:
        return self.server_state.get((ip, int(port)), {}).get("state", "up")

    def _ordered(self, group, servers):
        """Ordem de tentativa: servidores vivos primeiro (master-backup = maior peso primeiro;
        loading-share = sorteio proporcional ao peso), depois os marcados como down."""
        now = time.time()
        up = [s for s in servers if self.server_state.get((s[0], int(s[1])), {}).get("dead_until", 0) <= now]
        down = [s for s in servers if s not in up]
        if getattr(group, "algorithm", "master-backup") == "loading-share" and len(up) > 1:
            first = random.choices(up, weights=[weight(s) or 1 for s in up])[0]
            up = [first] + [s for s in up if s is not first]
        else:
            up = sorted(up, key=lambda s: -weight(s))     # sorted é estável: empate mantém a ordem configurada
        return up + down

    def _mark(self, srv, ok: bool, group: str):
        key = (srv[0], int(srv[1]))
        st = self.server_state.setdefault(key, {"state": "up", "dead_until": 0})
        if ok:
            if st["state"] == "down":
                self.dev.log("radius-server-up", server=f"{key[0]}:{key[1]}", group=group)
            st.update(state="up", dead_until=0)
        else:
            if st["state"] == "up":
                self.dev.log("radius-server-down", server=f"{key[0]}:{key[1]}", group=group)
            st.update(state="down", dead_until=time.time() + self.st.get("radius_dead_time", 60))

    def _rkw(self, group=None):
        timeout = self.st.get("radius_timeout", 3)
        retries = self.st.get("radius_retries", 2)
        source = self.st.get("radius_source_ip")
        if group is not None:
            if group.timeout is not None:
                timeout = group.timeout
            if group.retransmit is not None:
                retries = group.retransmit
            source = self.dev.running.group_source_ip(group.name) or source
        return {"timeout": timeout, "retries": retries, "source_ip": source}

    async def radius_auth(self, group, username, password, extra, chap=None):
        """Autentica no grupo com failover. Retorna (código, atributos)."""
        code, attrs = None, []
        for srv in self._ordered(group, group.auth_servers):
            self.dev.rstat(group.name, "access_request")
            if self.dev.faults.get("radius_down"):
                await asyncio.sleep(0)
                code = None
            else:
                code, attrs = await R.access_request((srv[0], int(srv[1])), group.shared_key, username, password,
                                                     extra, chap=chap, **self._rkw(group))
            if code is None:
                self.dev.rstat(group.name, "access_timeout")
                self._mark(srv, False, group.name)
                continue
            self._mark(srv, True, group.name)
            if code == R.ACCESS_ACCEPT:
                self.dev.rstat(group.name, "access_accept")
            elif code == R.ACCESS_REJECT:
                self.dev.rstat(group.name, "access_reject")
            else:
                self.dev.rstat(group.name, "bad_authenticator")
            return code, attrs
        return None, []

    async def _acct_send(self, group, attrs, username="-", status=None, created=None):
        created = created or time.time()
        for srv in self._ordered(group, group.acct_servers):
            self.dev.rstat(group.name, "accounting_request")
            if self.dev.faults.get("radius_down"):
                await asyncio.sleep(0)
                ok = False
            else:
                # Event-Timestamp = quando o evento aconteceu; Acct-Delay-Time = há quanto tempo está pendente
                pkt = attrs + [(R.EVENT_TIMESTAMP, int(created)),
                               (R.ACCT_DELAY_TIME, max(0, int(time.time() - created)))]
                ok = await R.accounting_request((srv[0], int(srv[1])), group.shared_key, pkt, **self._rkw(group))
            if ok:
                self.dev.rstat(group.name, "accounting_response")
                self._mark(srv, True, group.name)
                return True
            self.dev.rstat(group.name, "accounting_timeout")
            self._mark(srv, False, group.name)
        self.dev.log("acct-timeout", username=username, status=status, group=group.name)
        return False

    # ------------------------------------------------------------------ login
    async def login(self, username: str, password: str | None, mac: str | None = None,
                    interface: str | None = None, vlan: int | None = None, chap=None, real: bool = False) -> dict:
        """Assinante discando PPPoE. Retorna {'ok': bool, 'reason'/'session'}.
        chap=(id, challenge, resposta MD5) para CHAP (sem senha); real=True para um cliente PPPoE de verdade
        (servidor PPPoE nas placas): sem tráfego simulado e sem reconexão automática."""
        cfg = self.dev.running
        mac = mac or "00e0-fc%02x-%04x" % (random.randint(0, 255), random.randint(0, 0xFFFF))
        interface = interface or self.st.get("default_access_interface", "GigabitEthernet0/0/2.100")
        if vlan is None and not real:            # sessão simulada sem VLAN informada; PPPoE real sem tag fica sem VLAN
            vlan = self.st.get("default_vlan", 100)
        ctx = {"mac": mac, "interface": interface, "vlan": vlan}

        # sem @: vale o default-domain da interface de acesso (como no NE8000); senão o default_domain do config
        dom_name = (username.split("@", 1)[1] if "@" in username
                    else cfg.default_domain_of(interface) or self.st.get("default_domain", "default0"))
        domain = cfg.domains.get(dom_name)
        if not domain:
            return self._fail(username, dom_name, "domain-not-exist", f"O dominio {dom_name} nao existe", ctx)

        limit = self.st.get("max_sessions_per_user", 1)
        if limit and len(self.dev.find_sessions(username=username)) >= limit:
            return self._fail(username, dom_name, "user-limit", "Usuario ja online (limite de sessoes)", ctx)

        if self.dev.faults.get("force_auth_reject"):
            return self._fail(username, dom_name, "auth-reject", "Rejeicao forcada (falha simulada)", ctx)

        modes = cfg.auth_schemes.get(domain.authentication_scheme, ["local"])
        reply, used_mode = [], None
        for mode in modes:
            if mode == "none":
                used_mode = "none"
                break
            if mode == "local":
                u = cfg.local_users.get(username)
                if u and _password_ok(u.password, password, chap) and (not u.service_types or "ppp" in u.service_types):
                    used_mode = "local"
                    break
                if u:  # usuário existe e senha errada: rejeita (não cai para o próximo modo)
                    return self._fail(username, dom_name, "auth-reject", "Senha incorreta (local)", ctx)
                continue
            if mode == "radius":
                g = self._radius_group(domain)
                if not g or not g.auth_servers:
                    return self._fail(username, dom_name, "radius-not-configured",
                                      "Grupo RADIUS nao configurado no dominio", ctx)
                code, reply = await self.radius_auth(g, username, password,
                                                     self._nas_attrs(mac=mac, interface=interface, vlan=vlan,
                                                                     group=g), chap=chap)
                if code is None:
                    continue   # todos os servidores fora: tenta o próximo modo (ex.: "radius local")
                if code == "bad-authenticator":
                    return self._fail(username, dom_name, "radius-bad-secret",
                                      "Shared-key RADIUS diferente do servidor", ctx)
                if code == R.ACCESS_ACCEPT:
                    used_mode = "radius"
                    break
                msg = R.get(reply, R.REPLY_MESSAGE, "Access-Reject")
                return self._fail(username, dom_name, "auth-reject", f"RADIUS: {msg}", ctx)
        if used_mode is None:
            if "radius" in modes:
                return self._fail(username, dom_name, "radius-timeout", "Servidor RADIUS nao respondeu", ctx)
            return self._fail(username, dom_name, "auth-reject", "Usuario nao encontrado", ctx)

        # Huawei-Domain-Name: o RADIUS pode mover o usuário para outro domínio (ex.: "bloqueado")
        hw_dom = R.get_vsa(reply, R.HUAWEI, R.HW_DOMAIN_NAME)
        if hw_dom and hw_dom in cfg.domains:
            dom_name, domain = hw_dom, cfg.domains[hw_dom]

        # IPv4
        ip = R.get(reply, R.FRAMED_IP_ADDRESS)
        if ip:
            if ip in self.dev.used_v4:
                return self._fail(username, dom_name, "ip-conflict", f"Framed-IP {ip} ja em uso", ctx)
            pool_name = self.dev.pool_of(ip)
        else:
            framed_pool = R.get(reply, R.FRAMED_POOL)
            pool_name = framed_pool if framed_pool in cfg.pools else domain.ip_pool
            ip = self.dev.allocate_ip(pool_name) if pool_name else None
        if not ip:
            return self._fail(username, dom_name, "no-ip", "Pool sem enderecos livres ou nao configurado", ctx)

        # IPv6 (dual-stack): RADIUS tem prioridade, depois os ipv6-pool do domínio
        v6_nd = R.get(reply, R.FRAMED_IPV6_PREFIX)
        v6_pd = R.get(reply, R.DELEGATED_IPV6_PREFIX)
        pools6 = list(domain.ipv6_pools)
        fp6 = R.get(reply, R.FRAMED_IPV6_POOL)
        if fp6 in cfg.ipv6_pools:
            pools6.insert(0, fp6)
        for pname in pools6:
            p6 = cfg.ipv6_pools.get(pname)
            if not p6:
                continue
            if p6.kind == "local" and not v6_nd:
                v6_nd = self.dev.allocate_v6(p6.prefix)
            elif p6.kind == "delegation" and not v6_pd:
                v6_pd = self.dev.allocate_v6(p6.prefix)

        # banda: atributos de taxa do RADIUS > qos-profile; sem nenhum dos dois o NE8000 não limita
        rates = {k: v for k, v in self._rates_from(reply).items() if v}
        qname = R.get_vsa(reply, R.HUAWEI, R.HW_QOS_PROFILE_NAME)
        q = cfg.qos_profiles.get(qname) if qname else None
        s = Session(
            user_id=self.dev.new_uid(), username=username, domain=dom_name, ip=ip, mac=mac,
            interface=interface, vlan=vlan, acct_session_id=self.dev.new_acct_session_id(),
            auth_mode=used_mode, pool=pool_name, ipv6_prefix=v6_nd, ipv6_pd=v6_pd,
            up_cir_kbps=rates.get("up_cir_kbps") or (q and q.up_cir_kbps) or None,
            down_cir_kbps=rates.get("down_cir_kbps") or (q and q.down_cir_kbps) or None,
            up_pir_kbps=rates.get("up_pir_kbps") or (q and q.up_pir_kbps) or None,
            down_pir_kbps=rates.get("down_pir_kbps") or (q and q.down_pir_kbps) or None,
            qos_profile=qname if q else None,
            filter_id=R.get(reply, R.FILTER_ID),
            radius_class=[v.hex() if isinstance(v, bytes) else str(v).encode().hex()
                          for t, v in reply if t == R.CLASS],
            session_timeout=R.get(reply, R.SESSION_TIMEOUT),
            idle_timeout=R.get(reply, R.IDLE_TIMEOUT),
            interim_interval=R.get(reply, R.ACCT_INTERIM_INTERVAL) or self._scheme_interim(domain),
            traffic_profile=self._pick_profile(), real=real,
        )
        if qname and not q:
            self.dev.log("qos-profile-not-found", username=username, qos_profile=qname)
        self.dev.add_session(s)
        self.credentials[username] = {"password": password, "real": real, **ctx}
        self.dev.log("login", username=username, ip=ip, ipv6_pd=v6_pd or "-", mode=used_mode, user_id=s.user_id)
        self._acct(s, R.ACCT_START)
        return {"ok": True, "session": s.to_dict()}

    def _fail(self, username, domain, code, reason, ctx):
        self.dev.fail_records.append({"username": username, "domain": domain, "code": code, "reason": reason,
                                      "time": time.strftime("%Y-%m-%d %H:%M:%S"), **ctx})
        self.dev.log("login-failed", username=username, code=code, reason=reason)
        return {"ok": False, "code": code, "reason": reason}

    # ------------------------------------------------------------------ logout
    async def logout(self, s: Session, cause="user-request", by="system"):
        if s.user_id not in self.dev.sessions:
            return
        self.dev.remove_session(s)
        self.dev.offline_records.append({
            "username": s.username, "domain": s.domain, "user_id": s.user_id, "ip": s.ip, "mac": s.mac,
            "interface": s.interface, "vlan": s.vlan, "ipv6_pd": s.ipv6_pd,
            "login_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.start)),
            "logout_time": time.strftime("%Y-%m-%d %H:%M:%S"), "cause": cause,
            "reason": OFFLINE_REASON.get(cause, cause)})
        self.dev.log("logout", username=s.username, cause=cause, by=by, user_id=s.user_id)
        self._acct(s, R.ACCT_STOP, cause=cause)
        for hook in list(self.logout_hooks):      # ex.: servidor PPPoE derruba o cliente real (PADT)
            try:
                hook(s, cause)
            except Exception as e:  # noqa: BLE001
                self.dev.log("logout-hook-error", username=s.username, error=str(e))

    # ------------------------------------------------------------------ accounting
    def _acct_group(self, domain_name):
        cfg = self.dev.running
        domain = cfg.domains.get(domain_name)
        if not domain or cfg.acct_schemes.get(domain.accounting_scheme, "none") != "radius":
            return None
        g = self._radius_group(domain)
        return g if g and g.acct_servers else None

    def _acct(self, s: Session, status: int, cause: str | None = None):
        """Monta o pacote agora (valores do momento) e envia em segundo plano, em ordem por sessão."""
        g = self._acct_group(s.domain)
        if not g:
            return None
        attrs = [(R.ACCT_STATUS_TYPE, status), (R.USER_NAME, s.username),
                 (R.ACCT_SESSION_ID, s.acct_session_id), (R.FRAMED_IP_ADDRESS, s.ip)]
        if s.ipv6_prefix:
            attrs.append((R.FRAMED_IPV6_PREFIX, s.ipv6_prefix))
        if s.ipv6_pd:
            attrs.append((R.DELEGATED_IPV6_PREFIX, s.ipv6_pd))
        attrs += self._nas_attrs(s, group=g)
        attrs += [(R.CLASS, bytes.fromhex(c)) for c in s.radius_class]   # RFC 2865: o NAS devolve o Class
        if status != R.ACCT_START:
            attrs += [(R.ACCT_SESSION_TIME, s.online_seconds()),
                      (R.ACCT_INPUT_OCTETS, s.up_bytes & 0xFFFFFFFF), (R.ACCT_INPUT_GIGAWORDS, s.up_bytes >> 32),
                      (R.ACCT_OUTPUT_OCTETS, s.down_bytes & 0xFFFFFFFF),
                      (R.ACCT_OUTPUT_GIGAWORDS, s.down_bytes >> 32),
                      (R.ACCT_INPUT_PACKETS, s.up_packets & 0xFFFFFFFF),
                      (R.ACCT_OUTPUT_PACKETS, s.down_packets & 0xFFFFFFFF)]
        if status == R.ACCT_STOP:
            attrs.append((R.ACCT_TERMINATE_CAUSE, R.TERM_CAUSE.get(cause, 6)))
        prev = self._acct_chain.get(s.user_id)
        created = time.time()

        async def run():
            if prev is not None:
                try:
                    await prev
                except Exception:  # noqa: BLE001
                    pass
            await self._acct_deliver(g, attrs, s.username, status, created)
            if status == R.ACCT_STOP and self._acct_chain.get(s.user_id) is task:
                del self._acct_chain[s.user_id]

        task = self.spawn(run())
        self._acct_chain[s.user_id] = task
        return task

    def _scheme_interim(self, domain):
        v = self.dev.running.acct_interim.get(domain.accounting_scheme)
        return interim_seconds(v) if v is not None else None

    # ------------------------------------------------------------------ fila de accounting (RADIUS fora do ar)
    STATUS_NAME = {R.ACCT_START: "start", R.ACCT_STOP: "stop", R.ACCT_INTERIM: "interim"}

    def _cacheable(self, status) -> bool:
        return self.cache_cfg["enabled"] and self.STATUS_NAME.get(status) in self.cache_cfg["status"]

    def _enqueue(self, group, attrs, username, status, created):
        q = self.acct_cache.setdefault(group.name, deque())
        if len(q) >= self.cache_cfg["max"]:
            old = q.popleft()
            self.dev.rstat(group.name, "accounting_cache_dropped")
            self.dev.log("acct-cache-full", group=group.name, dropped=old["username"])
        q.append({"attrs": attrs, "username": username, "status": status, "created": created})
        self.dev.rstat(group.name, "accounting_cached")
        self.dev.log("acct-cached", username=username, status=self.STATUS_NAME.get(status, status),
                     group=group.name, queued=len(q))

    async def _acct_deliver(self, group, attrs, username, status, created):
        q = self.acct_cache.get(group.name)
        if q and self._cacheable(status):
            # já há pacotes pendentes: entra na fila para não chegar antes deles (Start antes do Stop)
            self._enqueue(group, attrs, username, status, created)
            self.spawn(self.flush_acct_cache(group.name))
            return False
        ok = await self._acct_send(group, attrs, username, status, created)
        if not ok and self._cacheable(status):
            self._enqueue(group, attrs, username, status, created)
        return ok

    async def flush_acct_cache(self, group_name: str | None = None) -> int:
        """Reenvia em ordem os pacotes guardados. Para no primeiro que falhar. Retorna quantos foram enviados."""
        sent = 0
        for name in ([group_name] if group_name else list(self.acct_cache)):
            q = self.acct_cache.get(name)
            g = self.dev.running.radius_groups.get(name)
            if not q or not g:
                continue
            lock = self._flush_locks.setdefault(name, asyncio.Lock())
            async with lock:
                while q:
                    e = q[0]
                    if not await self._acct_send(g, e["attrs"], e["username"], e["status"], e["created"]):
                        break
                    q.popleft()
                    sent += 1
                    self.dev.rstat(name, "accounting_cache_sent")
            if sent:
                self.dev.log("acct-cache-flushed", group=name, sent=sent, remaining=len(q))
        return sent

    def cache_size(self, group_name: str | None = None) -> int:
        if group_name:
            return len(self.acct_cache.get(group_name, ()))
        return sum(len(q) for q in self.acct_cache.values())

    async def acct_cache_loop(self):
        while True:
            await asyncio.sleep(self.cache_cfg["retry_s"])
            if any(self.acct_cache.values()):
                await self.flush_acct_cache()

    def _acct_groups_in_use(self):
        cfg = self.dev.running
        names = {d.name for d in cfg.domains.values()}
        groups = {}
        for n in names:
            g = self._acct_group(n)
            if g:
                groups[g.name] = g
        return list(groups.values())

    async def accounting_onoff(self, status: int):
        """Accounting-On (status 7) ao iniciar / Accounting-Off (8) ao desligar."""
        name = "on" if status == R.ACCT_ON else "off"
        groups = self._acct_groups_in_use()

        def attrs_for(g):
            a = [(R.ACCT_STATUS_TYPE, status), (R.NAS_IP_ADDRESS, self._nas_ip(g)),
                 (R.NAS_IDENTIFIER, self.dev.running.sysname),
                 (R.ACCT_SESSION_ID, f"{self.dev.running.sysname[:8]}-{name}-{int(time.time())}")]
            if status == R.ACCT_OFF:
                a.append((R.ACCT_TERMINATE_CAUSE, R.TERM_CAUSE["nas-reboot"]))
            return a
        res = await asyncio.gather(*(self._acct_send(g, attrs_for(g), "-", status) for g in groups))
        self.dev.log(f"accounting-{name}", groups=",".join(g.name for g in groups) or "-",
                     ok=all(res) if res else True)
        return dict(zip([g.name for g in groups], res))

    # ------------------------------------------------------------------ CoA / DM
    async def dyn_auth(self, code, attrs, addr, auth=None):
        if self.dev.faults.get("coa_nak"):
            self.dev.log("coa-nak-forced", client=addr[0])
            return False, 506  # Resources Unavailable
        keys = {"username": R.get(attrs, R.USER_NAME), "acct_session_id": R.get(attrs, R.ACCT_SESSION_ID),
                "ip": R.get(attrs, R.FRAMED_IP_ADDRESS), "mac": R.get(attrs, R.CALLING_STATION_ID)}
        keys = {k: v for k, v in keys.items() if v}
        targets = self.dev.find_sessions(**keys) if keys else []
        group = (auth or {}).get("group")
        if group:   # 'radius-server authorization ... server-group G': só vale para usuários de domínio com o grupo G
            doms = self.dev.running.domains
            targets = [s for s in targets if doms.get(s.domain) and doms[s.domain].radius_group == group]
        if not targets:
            self.dev.log("coa-session-not-found", client=addr[0], code=code)
            return False, 503  # Session Context Not Found
        if code == R.DISCONNECT_REQUEST:
            for s in targets:
                await self.logout(s, cause="radius-dm", by=f"dm:{addr[0]}")
            return True, None
        cfg = self.dev.running
        qname = R.get_vsa(attrs, R.HUAWEI, R.HW_QOS_PROFILE_NAME)
        q = cfg.qos_profiles.get(qname) if qname else None
        if qname and not q:
            self.dev.log("coa-qos-profile-not-found", qos_profile=qname, client=addr[0])
            return False, 407  # Invalid Attribute Value
        rates = self._rates_from(attrs)
        for s in targets:
            if q:
                s.qos_profile = q.name
                for k in ("up_cir_kbps", "down_cir_kbps", "up_pir_kbps", "down_pir_kbps"):
                    setattr(s, k, getattr(q, k) or getattr(s, k))
            for k, v in rates.items():
                if v:
                    setattr(s, k, v)
            for attr, field_ in ((R.FILTER_ID, "filter_id"), (R.SESSION_TIMEOUT, "session_timeout"),
                                 (R.IDLE_TIMEOUT, "idle_timeout"), (R.ACCT_INTERIM_INTERVAL, "interim_interval")):
                v = R.get(attrs, attr)
                if v is not None:
                    setattr(s, field_, v)
            self.dev.log("coa-applied", username=s.username, up_kbps=s.up_cir_kbps, down_kbps=s.down_cir_kbps,
                         qos_profile=s.qos_profile or "-", filter_id=s.filter_id, client=addr[0])
        return True, None

    # ------------------------------------------------------------------ reconexão, churn e cenários
    async def reconnect_later(self, username: str, delay: float):
        await asyncio.sleep(delay)
        cred = self.credentials.get(username)
        if not cred or cred.get("real") or self.dev.find_sessions(username=username):
            return                  # cliente PPPoE real redisca sozinho
        res = await self.login(username, cred["password"], cred.get("mac"), cred.get("interface"), cred.get("vlan"))
        self.dev.log("reconnect", username=username, ok=res["ok"])

    async def _churn_tick(self, tick):
        c = self.churn
        if not c["enabled"] or not self.dev.sessions:
            return
        expected = c["drops_per_minute"] * tick / 60.0
        n = int(expected) + (1 if random.random() < expected - int(expected) else 0)
        victims = random.sample(list(self.dev.sessions.values()), min(n, len(self.dev.sessions)))
        lo, hi = (c["reconnect_delay_s"] + [60])[:2]
        for s in victims:
            await self.logout(s, cause=random.choice(c["causes"]), by="churn")
            self.spawn(self.reconnect_later(s.username, random.uniform(lo, hi)))

    async def scenario_olt_outage(self, count=None, percent=None, interface=None, cause="lost-carrier",
                                  reconnect=True, reconnect_over_s=60):
        pool = self.dev.find_sessions(interface=interface) if interface else list(self.dev.sessions.values())
        if percent is not None:
            count = round(len(pool) * float(percent) / 100)
        count = len(pool) if count is None else min(int(count), len(pool))
        victims = random.sample(pool, count)
        self.dev.log("scenario-olt-outage", dropped=len(victims), interface=interface or "*")
        for s in victims:
            await self.logout(s, cause=cause, by="scenario:olt-outage")
            if reconnect:
                self.spawn(self.reconnect_later(s.username, random.uniform(1, max(1.0, float(reconnect_over_s)))))
        return {"dropped": len(victims), "reconnect": bool(reconnect), "reconnect_over_s": reconnect_over_s}

    async def scenario_radius_outage(self, seconds: float):
        self.dev.faults["radius_down"] = True
        self.dev.log("scenario-radius-outage", seconds=seconds)

        async def restore():
            await asyncio.sleep(float(seconds))
            self.dev.faults["radius_down"] = False
            self.dev.log("scenario-radius-restored")
        self.spawn(restore())
        return {"radius_down": True, "seconds": seconds}

    # ------------------------------------------------------------------ tráfego e interim
    async def traffic_loop(self):
        tick = self.st.get("traffic_tick_seconds", 5)
        while True:
            await asyncio.sleep(tick)
            await self.tick(tick)

    async def tick(self, tick):
        now = time.time()
        profiles = self.st.get("traffic_profiles", DEFAULT_TRAFFIC)
        default_interim = self.st.get("interim_interval", 600)
        for s in list(self.dev.sessions.values()):
            if s.real:              # tráfego de verdade: contado pelo servidor PPPoE
                await self._timers(s, now, default_interim)
                continue
            prof = profiles.get(s.traffic_profile) or DEFAULT_TRAFFIC["light"]
            down_kbps = s.down_cir_kbps or 10000
            up_kbps = s.up_cir_kbps or 5000
            db = int(down_kbps * 1000 / 8 * tick * random.uniform(*prof.get("down", [0.02, 0.15])))
            ub = int(up_kbps * 1000 / 8 * tick * random.uniform(*prof.get("up", [0.01, 0.05])))
            if db or ub:
                dp, up = (max(1, db // 1200) if db else 0), (max(1, ub // 600) if ub else 0)
                s.last_activity = now
                s.down_bytes += db
                s.up_bytes += ub
                s.down_packets += dp
                s.up_packets += up
                self.dev.add_traffic(s, db, ub, dp, up)
            await self._timers(s, now, default_interim)
        await self._churn_tick(tick)

    async def _timers(self, s, now, default_interim):
        """Session-Timeout, Idle-Timeout e Interim-Update de uma sessão."""
        if s.session_timeout and s.online_seconds() >= s.session_timeout:
            await self.logout(s, cause="session-timeout", by="timer")
            return
        if s.idle_timeout and now - s.last_activity >= s.idle_timeout:
            await self.logout(s, cause="idle-timeout", by="timer")
            return
        interim = s.interim_interval or default_interim
        if interim and now - s.last_interim >= interim:
            s.last_interim = now
            self._acct(s, R.ACCT_INTERIM)
