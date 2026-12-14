"""Client fingerprints: HASSH (SSH) and JA3 (TLS). Pure parsing, no side effects.
Fingerprints identify a client *implementation*, they do not prove identity: clients can spoof them."""
import hashlib
import socket
import struct
import time


def _grease(v):
    return (v & 0x0F0F) == 0x0A0A


# ---------- HASSH ----------
def parse_kexinit(payload):
    """payload: SSH_MSG_KEXINIT bytes, with or without the leading message-type byte."""
    if payload and payload[0] == 20:
        payload = payload[1:]
    off, lists = 16, []  # skip 16-byte cookie
    for _ in range(10):
        n = struct.unpack(">I", payload[off:off + 4])[0]
        off += 4
        lists.append(payload[off:off + n].decode(errors="replace"))
        off += n
    return lists  # kex, hostkey, enc_c2s, enc_s2c, mac_c2s, mac_s2c, comp_c2s, comp_s2c, ...


def hassh(payload):
    k = parse_kexinit(payload)
    s = ";".join([k[0], k[2], k[4], k[6]])  # kex;enc_c2s;mac_c2s;comp_c2s
    return hashlib.md5(s.encode()).hexdigest(), s


# ---------- JA3 ----------
def peek_client_hello(sock, max_wait=5.0):
    """Read the first TLS record WITHOUT consuming it, so ssl can still do the handshake."""
    deadline = time.time() + max_wait
    data = b""
    while time.time() < deadline:
        data = sock.recv(16384, socket.MSG_PEEK)
        if not data:
            break
        if len(data) >= 5:
            if data[0] != 0x16:
                return data
            need = 5 + struct.unpack(">H", data[3:5])[0]
            if len(data) >= need:
                return data[:need]
        time.sleep(0.02)
    return data


def ja3(record):
    """Returns (md5, ja3_string) or None if not a parsable ClientHello."""
    try:
        if len(record) < 44 or record[0] != 0x16 or record[5] != 0x01:
            return None
        p = 9  # record hdr (5) + handshake hdr (4)
        version = struct.unpack(">H", record[p:p + 2])[0]
        p += 2 + 32
        p += 1 + record[p]                                   # session id
        n = struct.unpack(">H", record[p:p + 2])[0]; p += 2
        ciphers = [struct.unpack(">H", record[p + i:p + i + 2])[0] for i in range(0, n, 2)]
        p += n
        p += 1 + record[p]                                   # compression
        ext_total = struct.unpack(">H", record[p:p + 2])[0]; p += 2
        end = min(p + ext_total, len(record))
        exts, curves, fmts = [], [], []
        while p + 4 <= end:
            et, el = struct.unpack(">HH", record[p:p + 4]); p += 4
            body = record[p:p + el]; p += el
            if _grease(et):
                continue
            exts.append(et)
            if et == 10 and len(body) >= 2:
                curves = [c for c in struct.unpack(f">{(len(body) - 2) // 2}H", body[2:2 + ((len(body) - 2) // 2) * 2])
                          if not _grease(c)]
            elif et == 11 and body:
                fmts = list(body[1:1 + body[0]])
        s = ",".join([str(version), "-".join(str(c) for c in ciphers if not _grease(c)),
                      "-".join(map(str, exts)), "-".join(map(str, curves)), "-".join(map(str, fmts))])
        return hashlib.md5(s.encode()).hexdigest(), s
    except (struct.error, IndexError):
        return None
