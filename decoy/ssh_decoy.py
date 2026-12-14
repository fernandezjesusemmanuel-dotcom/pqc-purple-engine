"""Low-interaction SSH decoy (paramiko). Logs credentials, client fingerprint (HASSH), commands.
Everything the attacker types goes to FakeShell, which never executes anything."""
import socket
import threading
import time

import paramiko

from .fakeshell import FakeFS, FakeShell
from .fingerprints import hassh


def _apply(opts, attr, wanted):
    """Mimic the real server's algorithm list, restricted to what paramiko can actually do."""
    ok = []
    for alg in wanted or []:
        try:
            setattr(opts, attr, (alg,))
            ok.append(alg)
        except ValueError:
            pass
    if ok:
        setattr(opts, attr, tuple(ok))
    return ok


class _Transport(paramiko.Transport):
    """paramiko wipes remote_kex_init once keys are activated, so grab the client's KEXINIT when it arrives."""
    captured_kex_init = None

    def _parse_kex_init(self, m):
        super()._parse_kex_init(m)
        if self.captured_kex_init is None:
            self.captured_kex_init = self.remote_kex_init


class _Iface(paramiko.ServerInterface):
    def __init__(self, decoy, addr):
        self.d, self.addr = decoy, addr
        self.user = None
        self.reqs, self._lk = {}, threading.Lock()

    def req(self, chan):
        """Per-channel request state: a connection may open several channels (shell, then exec, ...)."""
        with self._lk:
            return self.reqs.setdefault(chan.get_id(), {"ev": threading.Event(), "exec": None})

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        d = self.d
        time.sleep(d.cfg["tarpit_seconds"])
        with d.lock:
            d.attempts[self.addr[0]] = d.attempts.get(self.addr[0], 0) + 1
            ok = d.attempts[self.addr[0]] > d.cfg["accept_after_attempts"]
        d.log.emit("ssh", "auth_attempt", self.addr, severity="medium" if ok else "low",
                   method="password", username=username, password=password, success=ok)
        if ok:
            self.user = username
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.d.log.emit("ssh", "auth_attempt", self.addr, method="publickey", username=username,
                        key_type=key.get_name(), key_fingerprint=key.get_fingerprint().hex(), success=False)
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_shell_request(self, channel):
        self.req(channel)["ev"].set()
        return True

    def check_channel_exec_request(self, channel, command):
        r = self.req(channel)
        r["exec"] = command
        r["ev"].set()
        return True


class SSHDecoy:
    def __init__(self, profile, log, port, bind="0.0.0.0"):
        self.cfg, self.log = profile["ssh"], log
        self.limits = profile["limits"]
        self.hostkey = paramiko.RSAKey.generate(self.cfg.get("rsa_bits", 3072))
        self.fs = FakeFS(profile["seed"], profile["hostname"], profile["fake_users"])
        self.sem = threading.BoundedSemaphore(self.limits["max_sessions"])
        self.lock = threading.Lock()
        self.attempts = {}
        self.stop = threading.Event()
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((bind, port))
        self.sock.listen(32)
        self.sock.settimeout(1)
        self.port = self.sock.getsockname()[1]
        self.offered_applied = {}

    def serve_forever(self):
        while not self.stop.is_set():
            try:
                conn, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def shutdown(self):
        self.stop.set()
        self.sock.close()

    def _emit(self, addr):
        return lambda ev, severity="medium", **d: self.log.emit("ssh", ev, addr, severity=severity, **d)

    def _handle(self, sock, addr):
        if not self.sem.acquire(blocking=False):
            self.log.emit("ssh", "connection_dropped", addr, reason="max_sessions")
            sock.close()
            return
        t = None
        try:
            self.log.emit("ssh", "connect", addr)
            t = _Transport(sock)
            t.local_version = self.cfg["banner"]
            o, offered = t.get_security_options(), self.cfg.get("offered", {})
            self.offered_applied = {
                "kex": _apply(o, "kex", offered.get("kex")), "ciphers": _apply(o, "ciphers", offered.get("enc")),
                "digests": _apply(o, "digests", offered.get("mac"))}
            t.add_server_key(self.hostkey)
            iface, ev = _Iface(self, addr), threading.Event()
            t.start_server(event=ev, server=iface)
            if not ev.wait(15) or not t.is_active():
                self.log.emit("ssh", "negotiation_failed", addr)
                return
            hh = hassh(t.captured_kex_init) if t.captured_kex_init else None
            self.log.emit("ssh", "client_fingerprint", addr, client_banner=t.remote_version,
                          hassh=hh[0] if hh else None, hassh_string=hh[1] if hh else None)
            deadline = time.time() + self.limits["session_seconds"]
            while t.is_active() and time.time() < deadline:
                chan = t.accept(timeout=2)
                if chan is not None:
                    self._serve_channel(chan, iface, addr, deadline)
        except (paramiko.SSHException, EOFError, OSError, ValueError) as exc:
            self.log.emit("ssh", "session_error", addr, error=f"{type(exc).__name__}: {exc}")
        finally:
            if t is not None:
                t.close()
            sock.close()
            self.sem.release()
            self.log.emit("ssh", "disconnect", addr)

    def _serve_channel(self, chan, iface, addr, deadline):
        emit = self._emit(addr)
        shell = FakeShell(self.fs, iface.user or "root", emit, delay=self.cfg["command_delay"], sleep=time.sleep)
        r = iface.req(chan)
        if not r["ev"].wait(10):
            chan.close()
            return
        if r["exec"] is not None:
            cmd = r["exec"].decode(errors="replace") if isinstance(r["exec"], bytes) else r["exec"]
            emit("command", exec=True, raw=cmd)
            chan.sendall(shell.run_line(cmd).encode())
            chan.send_exit_status(0)
            chan.close()
            return
        chan.settimeout(5)
        chan.sendall(f"Linux {self.fs.hostname} 6.12.0-amd64\r\n".encode() + shell.prompt.encode())
        buf, ncmd = "", 0
        while not shell.done and time.time() < deadline and ncmd < self.limits["max_commands"]:
            try:
                data = chan.recv(1024)
            except socket.timeout:
                continue
            if not data:
                break
            for ch in data.decode(errors="ignore"):
                if ch in "\r\n":
                    chan.sendall(b"\r\n")
                    line, buf = buf.strip(), ""
                    if line:
                        ncmd += 1
                        emit("command", raw=line)
                        chan.sendall(shell.run_line(line).replace("\n", "\r\n").encode())
                    if shell.done:
                        break
                    chan.sendall(shell.prompt.encode())
                elif ch in ("\x7f", "\b"):
                    if buf:
                        buf = buf[:-1]
                        chan.sendall(b"\b \b")
                elif ch == "\x03":
                    buf = ""
                    chan.sendall(b"^C\r\n" + shell.prompt.encode())
                elif ch == "\x04":
                    shell.done = True
                elif ch.isprintable() and len(buf) < 1024:
                    buf += ch
                    chan.sendall(ch.encode())
        chan.close()
