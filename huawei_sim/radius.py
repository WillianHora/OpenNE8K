"""RADIUS mínimo (RFC 2865/2866/3162/4818/5176) só com a biblioteca padrão.

- Cliente: Access-Request (PAP) e Accounting-Request (Start/Stop/Interim/On/Off), como um BRAS faria.
- Servidor: Disconnect-Request (DM) e CoA-Request na porta 3799, como o ERP usa.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import os
import struct

# códigos
ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT = 1, 2, 3
ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE = 4, 5
DISCONNECT_REQUEST, DISCONNECT_ACK, DISCONNECT_NAK = 40, 41, 42
COA_REQUEST, COA_ACK, COA_NAK = 43, 44, 45

# atributos
USER_NAME, USER_PASSWORD, CHAP_PASSWORD, NAS_IP_ADDRESS, NAS_PORT, SERVICE_TYPE, FRAMED_PROTOCOL = 1, 2, 3, 4, 5, 6, 7
CHAP_CHALLENGE = 60
FRAMED_IP_ADDRESS, FILTER_ID, REPLY_MESSAGE, CLASS, VSA, SESSION_TIMEOUT, IDLE_TIMEOUT = 8, 11, 18, 25, 26, 27, 28
CALLING_STATION_ID, NAS_IDENTIFIER = 31, 32
ACCT_STATUS_TYPE, ACCT_DELAY_TIME, ACCT_INPUT_OCTETS, ACCT_OUTPUT_OCTETS, ACCT_SESSION_ID = 40, 41, 42, 43, 44
ACCT_SESSION_TIME, ACCT_INPUT_PACKETS, ACCT_OUTPUT_PACKETS, ACCT_TERMINATE_CAUSE = 46, 47, 48, 49
ACCT_MULTI_SESSION_ID, ACCT_INPUT_GIGAWORDS, ACCT_OUTPUT_GIGAWORDS, EVENT_TIMESTAMP = 50, 52, 53, 55
NAS_PORT_TYPE, NAS_PORT_ID = 61, 87
MESSAGE_AUTHENTICATOR, ACCT_INTERIM_INTERVAL, FRAMED_POOL = 80, 85, 88
FRAMED_IPV6_PREFIX, FRAMED_IPV6_POOL, ERROR_CAUSE, DELEGATED_IPV6_PREFIX = 97, 100, 101, 123

# VSA Huawei (vendor 2011)
HUAWEI = 2011
HW_INPUT_BURST, HW_INPUT_AVG_RATE, HW_INPUT_PEAK_RATE = 1, 2, 3     # bps, upstream (assinante -> rede)
HW_OUTPUT_BURST, HW_OUTPUT_AVG_RATE, HW_OUTPUT_PEAK_RATE = 4, 5, 6  # bps, downstream
HW_QOS_PROFILE_NAME, HW_DOMAIN_NAME = 31, 138
HUAWEI_INT_SUBS = {HW_INPUT_BURST, HW_INPUT_AVG_RATE, HW_INPUT_PEAK_RATE,
                   HW_OUTPUT_BURST, HW_OUTPUT_AVG_RATE, HW_OUTPUT_PEAK_RATE}
HUAWEI_STR_SUBS = {HW_QOS_PROFILE_NAME, HW_DOMAIN_NAME}

ACCT_START, ACCT_STOP, ACCT_INTERIM, ACCT_ON, ACCT_OFF = 1, 2, 3, 7, 8
TERM_CAUSE = {"user-request": 1, "lost-carrier": 2, "lost-service": 3, "idle-timeout": 4,
              "session-timeout": 5, "admin-reset": 6, "radius-dm": 6, "port-error": 8,
              "nas-request": 10, "nas-reboot": 11}

INT_ATTRS = {NAS_PORT, SERVICE_TYPE, FRAMED_PROTOCOL, SESSION_TIMEOUT, IDLE_TIMEOUT, ACCT_STATUS_TYPE,
             ACCT_INPUT_OCTETS, ACCT_OUTPUT_OCTETS, ACCT_SESSION_TIME, ACCT_INPUT_PACKETS, ACCT_OUTPUT_PACKETS,
             ACCT_TERMINATE_CAUSE, ACCT_INPUT_GIGAWORDS, ACCT_OUTPUT_GIGAWORDS, NAS_PORT_TYPE, ERROR_CAUSE,
             ACCT_INTERIM_INTERVAL, ACCT_DELAY_TIME, EVENT_TIMESTAMP}
IP_ATTRS = {NAS_IP_ADDRESS, FRAMED_IP_ADDRESS}
IPV6_PREFIX_ATTRS = {FRAMED_IPV6_PREFIX, DELEGATED_IPV6_PREFIX}


# --------------------------------------------------------------------------- codificação
def _enc_v6prefix(v: str) -> bytes:
    net = ipaddress.IPv6Network(v, strict=False)
    nbytes = (net.prefixlen + 7) // 8
    return struct.pack("!BB", 0, net.prefixlen) + net.network_address.packed[:nbytes]


def _dec_v6prefix(val: bytes) -> str:
    plen = val[1]
    addr = val[2:].ljust(16, b"\x00")[:16]
    return f"{ipaddress.IPv6Address(addr)}/{plen}"


def enc_value(t, v) -> bytes:
    if isinstance(v, bytes):
        return v
    if t in INT_ATTRS:
        return struct.pack("!I", int(v))
    if t in IP_ATTRS:
        return ipaddress.IPv4Address(v).packed
    if t in IPV6_PREFIX_ATTRS:
        return _enc_v6prefix(v)
    return str(v).encode()


def encode_attrs(attrs: list) -> bytes:
    """attrs: lista de (tipo, valor) ou (26, (vendor, subtipo, valor))."""
    out = b""
    for t, v in attrs:
        if t == VSA:
            vendor, sub, val = v
            if isinstance(val, int):
                data = struct.pack("!I", val)
            else:
                data = val if isinstance(val, bytes) else str(val).encode()
            inner = struct.pack("!BB", sub, len(data) + 2) + data
            body = struct.pack("!I", vendor) + inner
        else:
            body = enc_value(t, v)
        out += struct.pack("!BB", t, len(body) + 2) + body
    return out


def _dec_vsa_value(vendor, sub, sv: bytes):
    if vendor == HUAWEI:
        if sub in HUAWEI_INT_SUBS and len(sv) == 4:
            return struct.unpack("!I", sv)[0]
        if sub in HUAWEI_STR_SUBS:
            return sv.decode(errors="replace")
    if len(sv) == 4:
        return struct.unpack("!I", sv)[0]
    return sv.decode(errors="replace")


def decode_attrs(data: bytes) -> list:
    attrs, i = [], 0
    while i + 2 <= len(data):
        t, ln = data[i], data[i + 1]
        if ln < 2:
            break
        val = data[i + 2:i + ln]
        if t == VSA and len(val) >= 6:
            vendor = struct.unpack("!I", val[:4])[0]
            j = 4
            while j + 2 <= len(val):
                st, sl = val[j], val[j + 1]
                sv = val[j + 2:j + sl]
                attrs.append((VSA, (vendor, st, _dec_vsa_value(vendor, st, sv))))
                j += max(sl, 2)
        elif t in INT_ATTRS and len(val) == 4:
            attrs.append((t, struct.unpack("!I", val)[0]))
        elif t in IP_ATTRS and len(val) == 4:
            attrs.append((t, str(ipaddress.IPv4Address(val))))
        elif t in IPV6_PREFIX_ATTRS and len(val) >= 2:
            attrs.append((t, _dec_v6prefix(val)))
        elif t in (MESSAGE_AUTHENTICATOR, USER_PASSWORD, CLASS):
            attrs.append((t, val))
        else:
            attrs.append((t, val.decode(errors="replace")))
        i += ln
    return attrs


def get(attrs, t, default=None):
    for k, v in attrs:
        if k == t:
            return v
    return default


def get_vsa(attrs, vendor, sub, default=None):
    for k, v in attrs:
        if k == VSA and v[0] == vendor and v[1] == sub:
            return v[2]
    return default


def pap_encrypt(password: str, secret: bytes, authenticator: bytes) -> bytes:
    p = password.encode()
    pad = 16 if not p else (-len(p)) % 16
    p += b"\x00" * pad
    out, last = b"", authenticator
    for i in range(0, len(p), 16):
        b = hashlib.md5(secret + last).digest()
        c = bytes(x ^ y for x, y in zip(p[i:i + 16], b))
        out += c
        last = c
    return out


def pap_decrypt(enc: bytes, secret: bytes, authenticator: bytes) -> str:
    plain, last = b"", authenticator
    for i in range(0, len(enc), 16):
        b = hashlib.md5(secret + last).digest()
        plain += bytes(x ^ y for x, y in zip(enc[i:i + 16], b))
        last = enc[i:i + 16]
    return plain.rstrip(b"\x00").decode(errors="replace")


def build(code, ident, authenticator, attrs_bytes) -> bytes:
    return struct.pack("!BBH", code, ident, 20 + len(attrs_bytes)) + authenticator + attrs_bytes


def add_message_authenticator(pkt: bytes, secret: bytes) -> bytes:
    """Acrescenta Message-Authenticator (exigido pelo FreeRADIUS recente / BlastRADIUS)."""
    ma_attr = struct.pack("!BB", MESSAGE_AUTHENTICATOR, 18) + b"\x00" * 16
    pkt = pkt + ma_attr
    pkt = pkt[:2] + struct.pack("!H", len(pkt)) + pkt[4:]
    digest = hmac.new(secret, pkt, hashlib.md5).digest()
    return pkt[:-16] + digest


def _find_ma(pkt: bytes):
    """Posição do valor do Message-Authenticator no pacote, ou None."""
    i, length = 20, struct.unpack("!H", pkt[2:4])[0]
    while i + 2 <= length:
        t, ln = pkt[i], pkt[i + 1]
        if ln < 2:
            return None
        if t == MESSAGE_AUTHENTICATOR and ln == 18:
            return i + 2
        i += ln
    return None


def verify_message_authenticator(pkt: bytes, secret: bytes) -> bool | None:
    """None = pacote sem Message-Authenticator; True/False = válido/inválido.

    Para CoA/DM (RFC 5176) o cálculo usa o Request Authenticator zerado; por tolerância também
    aceitamos o cálculo com o authenticator recebido.
    """
    pos = _find_ma(pkt)
    if pos is None:
        return None
    got = pkt[pos:pos + 16]
    zeroed_ma = pkt[:pos] + b"\x00" * 16 + pkt[pos + 16:]
    for auth in (b"\x00" * 16, pkt[4:20]):
        candidate = zeroed_ma[:4] + auth + zeroed_ma[20:]
        if hmac.compare_digest(hmac.new(secret, candidate, hashlib.md5).digest(), got):
            return True
    return False


def request_authenticator(code, ident, attrs_bytes, secret: bytes) -> bytes:
    """Authenticator para Accounting/CoA/DM: MD5(code+id+len+16x0+attrs+secret)."""
    hdr = struct.pack("!BBH", code, ident, 20 + len(attrs_bytes))
    return hashlib.md5(hdr + b"\x00" * 16 + attrs_bytes + secret).digest()


def response_authenticator(code, ident, req_auth, attrs_bytes, secret: bytes) -> bytes:
    hdr = struct.pack("!BBH", code, ident, 20 + len(attrs_bytes))
    return hashlib.md5(hdr + req_auth + attrs_bytes + secret).digest()


# --------------------------------------------------------------------------- cliente
class _ClientProto(asyncio.DatagramProtocol):
    def __init__(self, fut):
        self.fut = fut

    def datagram_received(self, data, addr):
        if not self.fut.done():
            self.fut.set_result(data)

    def error_received(self, exc):
        if not self.fut.done():
            self.fut.set_exception(exc)


_ident = 0


def next_ident() -> int:
    global _ident
    _ident = (_ident + 1) % 256
    return _ident


async def send(server: tuple, pkt: bytes, timeout=3.0, retries=2, source_ip: str | None = None):
    loop = asyncio.get_running_loop()
    for _ in range(retries + 1):
        fut = loop.create_future()
        kw = {"local_addr": (source_ip, 0)} if source_ip else {}
        try:
            try:
                transport, _p = await loop.create_datagram_endpoint(lambda: _ClientProto(fut), remote_addr=server,
                                                                    **kw)
            except OSError:
                if not kw:
                    raise
                # IP de origem não existe nesta máquina (comum no laboratório): envia sem fixar a origem
                transport, _p = await loop.create_datagram_endpoint(lambda: _ClientProto(fut), remote_addr=server)
        except OSError:
            await asyncio.sleep(min(timeout, 0.2))
            continue
        try:
            transport.sendto(pkt)
            return await asyncio.wait_for(fut, timeout)
        except (asyncio.TimeoutError, OSError):
            continue
        finally:
            transport.close()
    return None


async def access_request(server, secret: str, username: str, password: str, extra: list, chap=None, **kw):
    """Retorna (código, atributos). Código None = timeout; 'bad-authenticator' = secret diferente.
    chap=(id, challenge, resposta) manda CHAP-Password/CHAP-Challenge (RFC 2865 5.3) no lugar da senha PAP."""
    s = secret.encode()
    ident, auth = next_ident(), os.urandom(16)
    if chap:
        cid, challenge, response = chap
        attrs = [(USER_NAME, username), (CHAP_PASSWORD, bytes([cid]) + response),
                 (CHAP_CHALLENGE, challenge)] + extra
    else:
        attrs = [(USER_NAME, username), (USER_PASSWORD, pap_encrypt(password, s, auth))] + extra
    pkt = add_message_authenticator(build(ACCESS_REQUEST, ident, auth, encode_attrs(attrs)), s)
    resp = await send(server, pkt, **kw)
    if resp is None:
        return None, []
    code = resp[0]
    exp = hashlib.md5(resp[:4] + auth + resp[20:] + s).digest()
    if exp != resp[4:20]:
        return "bad-authenticator", []
    return code, decode_attrs(resp[20:])


async def accounting_request(server, secret: str, attrs: list, **kw):
    s = secret.encode()
    ident = next_ident()
    ab = encode_attrs(attrs)
    pkt = build(ACCOUNTING_REQUEST, ident, request_authenticator(ACCOUNTING_REQUEST, ident, ab, s), ab)
    resp = await send(server, pkt, **kw)
    return resp is not None and resp[0] == ACCOUNTING_RESPONSE


# --------------------------------------------------------------------------- servidor CoA/DM
class DynAuthServer(asyncio.DatagramProtocol):
    """Recebe Disconnect-Request e CoA-Request (RFC 5176). handler(code, attrs, addr[, auth]) -> (ok, error_cause).

    secret: texto fixo ou função(ip_do_cliente, porta_local) -> secret | dict | None.
      None = cliente não autorizado: o pacote é descartado sem resposta (como no NE8000).
      False = descartado sem resposta e já contabilizado por quem recusou (ex.: destination-port diferente).
      dict = entrada do 'radius-server authorization' ({"key", "group", ...}); vai para o handler como auth.
    """

    def __init__(self, secret, handler, log, stats=None):
        self.secret_for = secret if callable(secret) else (lambda _ip, _port, _s=secret: _s)
        self.handler = handler
        self.log = log
        self.stats = stats if stats is not None else {}
        self.transport = None
        self.local_port = None

    def connection_made(self, transport):
        self.transport = transport
        try:
            self.local_port = transport.get_extra_info("sockname")[1]
        except (TypeError, IndexError):
            self.local_port = None

    def datagram_received(self, data, addr):
        asyncio.ensure_future(self._process(data, addr))

    def _count(self, key):
        self.stats[key] = self.stats.get(key, 0) + 1

    async def _process(self, data, addr):
        if len(data) < 20:
            return
        code, ident, length = struct.unpack("!BBH", data[:4])
        if length > len(data) or length < 20:
            return
        data = data[:length]
        req_auth = data[4:20]
        attrs_b = data[20:length]
        if code not in (DISCONNECT_REQUEST, COA_REQUEST):
            return
        self._count("dm_recv" if code == DISCONNECT_REQUEST else "coa_recv")
        secret = self.secret_for(addr[0], self.local_port)
        if secret is False:            # cliente conhecido, mas recusado por quem decide (ex.: porta errada)
            return
        if secret is None:
            self._count("unknown_client")
            self.log("coa-unknown-client", client=addr[0], port=self.local_port)
            return
        auth = secret if isinstance(secret, dict) else None
        secret = (auth["key"] if auth else secret).encode()
        if request_authenticator(code, ident, attrs_b, secret) != req_auth:
            self._count("bad_secret")
            self.log("coa-bad-secret", client=addr[0])
            return  # RFC: descarta silenciosamente
        if verify_message_authenticator(data, secret) is False:
            self._count("bad_message_authenticator")
            self.log("coa-bad-message-authenticator", client=addr[0])
            return
        attrs = decode_attrs(attrs_b)
        ok, cause = await (self.handler(code, attrs, addr, auth) if auth else self.handler(code, attrs, addr))
        if code == DISCONNECT_REQUEST:
            rcode = DISCONNECT_ACK if ok else DISCONNECT_NAK
            self._count("dm_ack" if ok else "dm_nak")
        else:
            rcode = COA_ACK if ok else COA_NAK
            self._count("coa_ack" if ok else "coa_nak")
        rattrs = encode_attrs([] if ok else [(ERROR_CAUSE, cause or 503)])
        resp = build(rcode, ident, response_authenticator(rcode, ident, req_auth, rattrs, secret), rattrs)
        self.transport.sendto(resp, addr)
