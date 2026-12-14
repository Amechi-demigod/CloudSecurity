"""A minimal DNS client (UDP with TCP fallback) for TXT / MX / NS / CNAME / AAAA records, so no DNS library is needed.
Address (A) lookups use the system resolver through `guard`. Uses the resolvers of /etc/resolv.conf (fallback 1.1.1.1,
9.9.9.9). Tests replace `query` with a fake."""
from __future__ import annotations

import random
import socket
import struct
from concurrent.futures import ThreadPoolExecutor

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
_NAMES = {v: k for k, v in TYPES.items()}


def resolvers() -> list[str]:
    out: list[str] = []
    try:
        with open("/etc/resolv.conf") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2 and p[0] == "nameserver" and ":" not in p[1]:
                    out.append(p[1])
    except OSError:
        pass
    return out[:3] + ["1.1.1.1", "9.9.9.9"]


def _encode(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna")
        if not 0 < len(raw) < 64:
            raise ValueError("bad DNS label")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def _read_name(msg: bytes, pos: int) -> tuple[str, int]:
    labels: list[str] = []
    end = None
    hops = 0
    while True:
        n = msg[pos]
        if n == 0:
            pos += 1
            break
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | msg[pos + 1]
            if end is None:
                end = pos + 2
            pos = ptr
            hops += 1
            if hops > 20:
                raise ValueError("DNS compression loop")
            continue
        labels.append(msg[pos + 1:pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    return ".".join(labels), (end if end is not None else pos)


def parse(msg: bytes) -> list[tuple[str, str]]:
    """[(type, value)] of the answer section."""
    _id, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", msg[:12])
    pos = 12
    for _ in range(qd):
        _, pos = _read_name(msg, pos)
        pos += 4
    out: list[tuple[str, str]] = []
    for _ in range(an):
        _, pos = _read_name(msg, pos)
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", msg[pos:pos + 10])
        pos += 10
        rd = msg[pos:pos + rdlen]
        t = _NAMES.get(rtype)
        if t == "TXT":
            i, parts = 0, []
            while i < len(rd):
                ln = rd[i]
                parts.append(rd[i + 1:i + 1 + ln].decode("utf-8", "replace"))
                i += 1 + ln
            out.append((t, "".join(parts)))
        elif t in ("NS", "CNAME"):
            out.append((t, _read_name(msg, pos)[0]))
        elif t == "MX":
            out.append((t, _read_name(msg, pos + 2)[0]))
        elif t == "A" and rdlen == 4:
            out.append((t, socket.inet_ntoa(rd)))
        elif t == "AAAA" and rdlen == 16:
            out.append((t, socket.inet_ntop(socket.AF_INET6, rd)))
        pos += rdlen
    return out


PUBLIC = ("1.1.1.1", "9.9.9.9")
UDP_SIZE = 4096  # the EDNS0 payload size we advertise (and the buffer we read)


def _opt_record() -> bytes:
    """EDNS0 OPT pseudo-record: root name, type 41, class = UDP payload size, ext-rcode/flags 0, no options."""
    return b"\0" + struct.pack(">HHIH", 41, UDP_SIZE, 0, 0)


def build_query(name: str, rtype: str, qid: int, recurse: bool = True) -> bytes:
    flags = 0x0100 if recurse else 0x0000
    return (struct.pack(">HHHHHH", qid, flags, 1, 0, 0, 1) + _encode(name) + struct.pack(">HH", TYPES[rtype], 1)
            + _opt_record())


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise OSError("connection closed before the full DNS answer arrived")
        data += chunk
    return data


def _exchange(server: str, pkt: bytes, qid: int, timeout: float) -> bytes:
    """One question to one server: UDP, then TCP when the answer is truncated. Raises OSError/ValueError."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(pkt, (server, 53))
        data, _ = s.recvfrom(UDP_SIZE + 512)
    if len(data) < 12 or struct.unpack(">H", data[:2])[0] != qid:
        raise ValueError("unexpected DNS answer")
    if data[2] & 0x02:  # truncated: retry over TCP
        with socket.create_connection((server, 53), timeout=timeout) as t:
            t.settimeout(timeout)
            t.sendall(struct.pack(">H", len(pkt)) + pkt)
            ln = struct.unpack(">H", _recv_exact(t, 2))[0]
            data = _recv_exact(t, ln)
        if len(data) < 12 or struct.unpack(">H", data[:2])[0] != qid:
            raise ValueError("unexpected DNS answer")
    return data


def query_server(server: str, name: str, rtype: str, timeout: float = 3.0, recurse: bool = True) -> list[str] | None:
    """Values of `rtype` records from ONE server; None when the server failed (timeout, SERVFAIL, garbage), [] when
    it answered with no such records. `recurse=False` asks an authoritative server without recursion."""
    qid = random.randrange(65536)
    try:
        data = _exchange(server, build_query(name, rtype, qid, recurse), qid, timeout)
        if data[3] & 0x0F not in (0, 3):  # NOERROR / NXDOMAIN only
            return None
        return [v for t_, v in parse(data) if t_ == rtype]
    except (OSError, ValueError, struct.error, IndexError):
        return None


def query(name: str, rtype: str, timeout: float = 3.0) -> list[str]:
    """Values of the records of `rtype` (empty on NXDOMAIN / no data / failure). The first local resolver that answers
    wins, except for TXT: local stub resolvers can drop records from large TXT sets, so the public resolvers are asked
    too (in parallel, bounded by `timeout`) and the answers are unioned."""
    pool = None
    futures = []
    if rtype == "TXT":
        pool = ThreadPoolExecutor(max_workers=len(PUBLIC))
        futures = [pool.submit(query_server, r, name, rtype, timeout) for r in PUBLIC]
    out: list[str] = []
    try:
        for server in resolvers():
            got = query_server(server, name, rtype, timeout)
            if got is not None:
                out = got
                break
        for f in futures:
            try:
                out = out + [v for v in (f.result(timeout=timeout + 0.5) or []) if v not in out]
            except Exception:  # a slow or failed public resolver adds nothing
                out = list(out)
    finally:
        if pool:
            pool.shutdown(wait=False, cancel_futures=True)
    return out
