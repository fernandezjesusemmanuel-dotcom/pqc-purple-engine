"""A fake shell. SAFETY INVARIANT: nothing here ever executes a command, opens a host path or touches
the network. Every response is a string built in Python from a static, per-instance fake filesystem."""
import hashlib
import hmac
import posixpath
import random
import re

SENSITIVE = ("/root/.aws/credentials", "/root/.ssh/id_rsa", "/home/admin/backup.sql", "/var/www/.env",
             "/etc/shadow")


class FakeFS:
    def __init__(self, seed, hostname, users):
        rnd = random.Random(seed)
        up = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
        self.secret = hashlib.sha256(f"canary-{seed}".encode()).digest()
        akid = "AKIA" + "".join(rnd.choice(up) for _ in range(16))
        sk = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+") for _ in range(40))
        pw = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(12))
        self.hostname = hostname
        self.files = {
            "/etc/hostname": hostname + "\n",
            "/etc/os-release": 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\n',
            "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n" +
                           "".join(f"{u}:x:{1000 + i}:{1000 + i}::/home/{u}:/bin/bash\n" for i, u in enumerate(users)),
            "/etc/shadow": f"root:$6$salt${hashlib.sha512(pw.encode()).hexdigest()[:86]}:19900:0:99999:7:::\n",
            "/root/.aws/credentials": f"[default]\naws_access_key_id = {akid}\naws_secret_access_key = {sk}\n",
            "/root/.ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\n(redacted)\n-----END OPENSSH PRIVATE KEY-----\n",
            "/home/admin/backup.sql": f"-- MySQL dump\n-- Host: {hostname}\nINSERT INTO users VALUES (1,'admin','{pw}');\n",
            "/var/www/.env": f"DB_HOST=db.internal\nDB_USER=app\nDB_PASSWORD={pw}\n",
        }
        self.dirs = {"/": ["bin", "etc", "home", "root", "tmp", "var"], "/etc": ["hostname", "os-release", "passwd", "shadow"],
                     "/root": [".aws", ".ssh"], "/root/.aws": ["credentials"], "/root/.ssh": ["id_rsa"],
                     "/home": ["admin"], "/home/admin": ["backup.sql"], "/var": ["www"], "/var/www": [".env"], "/tmp": []}

    def token(self, path):
        return hmac.new(self.secret, path.encode(), hashlib.sha256).hexdigest()[:10]


class FakeShell:
    def __init__(self, fs, user, emit, delay=0.0, sleep=None):
        self.fs, self.user, self.emit, self.delay = fs, user, emit, delay
        self.cwd = "/root" if user == "root" else f"/home/{user}"
        self._sleep = sleep or (lambda s: None)
        self.done = False

    @property
    def prompt(self):
        return f"{self.user}@{self.fs.hostname}:{'~' if self.cwd in ('/root', '/home/' + self.user) else self.cwd}{'#' if self.user == 'root' else '$'} "

    def _abs(self, p):
        return posixpath.normpath(p if p.startswith("/") else posixpath.join(self.cwd, p))

    def run_line(self, line):
        """Runs ';' / '&&' separated commands; ignores pipes/redirections beyond the first command."""
        out = []
        for part in re.split(r";|&&|\|\|", line):
            part = part.split("|")[0].split(">")[0].strip()
            if part:
                self._sleep(self.delay)
                out.append(self.run(part))
        return "".join(o for o in out if o)

    def _touch(self, path):
        if path in SENSITIVE:
            self.emit("canary_access", severity="high", path=path, token=self.fs.token(path))

    def run(self, cmd):
        a = cmd.split()
        c, args = a[0], a[1:]
        fs = self.fs
        if c == "whoami": return self.user + "\n"
        if c == "id":
            u = 0 if self.user == "root" else 1000
            return f"uid={u}({self.user}) gid={u}({self.user}) groups={u}({self.user})\n"
        if c == "pwd": return self.cwd + "\n"
        if c == "hostname": return fs.hostname + "\n"
        if c == "uname": return ("Linux %s 6.12.0-amd64 #1 SMP Debian 6.12.9-1 x86_64 GNU/Linux\n" % fs.hostname) if "-a" in args else "Linux\n"
        if c == "uptime": return " 10:42:11 up 23 days,  4:07,  1 user,  load average: 0.08, 0.03, 0.01\n"
        if c in ("w", "who"): return f"{self.user}  pts/0  10.0.0.5  10:40\n"
        if c == "ps": return "  PID TTY          TIME CMD\n  412 pts/0    00:00:00 bash\n  655 pts/0    00:00:00 ps\n"
        if c in ("ifconfig", "ip"): return "eth0: inet 10.20.0.14  netmask 255.255.255.0  broadcast 10.20.0.255\n"
        if c == "env": return f"USER={self.user}\nHOME={self.cwd}\nSHELL=/bin/bash\n"
        if c == "history": return ""
        if c == "echo": return " ".join(args) + "\n"
        if c in ("exit", "logout"):
            self.done = True
            return ""
        if c == "cd":
            t = self._abs(args[0]) if args else ("/root" if self.user == "root" else f"/home/{self.user}")
            if t in fs.dirs or t in ("/", "/root", f"/home/{self.user}"):
                self.cwd = t
                return ""
            return f"bash: cd: {args[0] if args else t}: No such file or directory\n"
        if c == "ls":
            paths = [x for x in args if not x.startswith("-")] or [self.cwd]
            res = []
            for p in paths:
                t = self._abs(p)
                if t in fs.dirs:
                    names = [n for n in fs.dirs[t] if "a" in "".join(x for x in args if x.startswith("-")) or not n.startswith(".")]
                    res.append("  ".join(sorted(names)) + "\n" if names else "")
                elif t in fs.files:
                    res.append(p + "\n")
                else:
                    res.append(f"ls: cannot access '{p}': No such file or directory\n")
            return "".join(res)
        if c in ("cat", "head", "tail", "less", "more"):
            res = []
            for p in [x for x in args if not x.startswith("-")]:
                t = self._abs(p)
                if t in fs.files:
                    self._touch(t)
                    res.append(fs.files[t])
                else:
                    res.append(f"{c}: {p}: No such file or directory\n")
            return "".join(res)
        if c in ("wget", "curl", "tftp", "ftpget"):
            urls = [x for x in args if re.match(r"^(https?|ftp)://", x)]
            self.emit("download_attempt", severity="high", tool=c, urls=urls, raw=cmd)
            return f"{c}: unable to resolve host address\n"
        if c in ("nc", "ncat", "ssh", "scp", "python", "python3", "perl", "bash", "sh", "chmod", "chown", "mkdir", "rm", "touch", "kill", "nohup"):
            self.emit("suspicious_command", severity="high", tool=c, raw=cmd)
            return "" if c in ("chmod", "chown", "mkdir", "rm", "touch", "kill", "nohup") else f"bash: {c}: Permission denied\n"
        if c == "sudo": return "sudo: a password is required\n"
        if c in ("df", "free", "top"): return "(output unavailable)\n"
        return f"bash: {c}: command not found\n"
