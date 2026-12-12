"""SSH evidence via raw SSH_MSG_KEXINIT parsing (RFC 4253). Reads what the server *offers*."""
import socket
import struct
import subprocess

FIELDS = ["kex", "host_key", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c",
          "comp_c2s", "comp_s2c", "lang_c2s", "lang_s2c"]


def _read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf += chunk
    return buf


def kexinit(host, port, timeout=5):
    with socket.create_connection((host, port), timeout=timeout) as s:
        banner = b""
        while not banner.endswith(b"\n"):
            banner += _read_exact(s, 1)
            if len(banner) > 512:
                raise ValueError("no SSH banner")
        s.sendall(b"SSH-2.0-pqc-purple-scan\r\n")
        plen = struct.unpack(">I", _read_exact(s, 4))[0]
        pkt = _read_exact(s, plen)
        payload = pkt[1:plen - pkt[0]]
        if payload[0] != 20:
            raise ValueError("expected SSH_MSG_KEXINIT")
        off, lists = 17, {}  # 1 byte type + 16 cookie
        for name in FIELDS:
            n = struct.unpack(">I", payload[off:off + 4])[0]
            off += 4
            lists[name] = payload[off:off + n].decode().split(",") if n else []
            off += n
        return banner.decode(errors="replace").strip(), lists


def rsa_host_key_bits(host, port):
    """Best effort: fetch the RSA host key and ask ssh-keygen for its size."""
    try:
        scan = subprocess.run(["ssh-keyscan", "-t", "rsa", "-p", str(port), host],
                              capture_output=True, timeout=10).stdout
        if not scan.strip():
            return None
        out = subprocess.run(["ssh-keygen", "-lf", "-"], input=scan,
                             capture_output=True, timeout=10).stdout.decode()
        return int(out.split()[0])
    except (OSError, ValueError, IndexError, subprocess.TimeoutExpired):
        return None


def scan_ssh(host, port, timeout=5):
    banner, offered = kexinit(host, port, timeout)
    return {"host": host, "port": port, "banner": banner, "offered": offered,
            "rsa_host_key_bits": rsa_host_key_bits(host, port)}
