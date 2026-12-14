"""Only place that talks to Docker. Builds the hardened `docker run` command for a decoy."""
import os
import shlex
import subprocess

IMAGE = "pqc-decoy:latest"
LABEL = "pqc.decoy=1"


def build_cmd(image=IMAGE):
    return ["docker", "build", "-f", "decoy/Dockerfile", "-t", image, "."]


def run_args(profile, profile_path, log_dir, network, image=IMAGE, uid=None, gid=None):
    uid = os.getuid() if uid is None else uid
    gid = os.getgid() if gid is None else gid
    if uid == 0:                      # never run a decoy as root, even if the orchestrator is run with sudo
        uid, gid = 10001, 10001
    return [
        "docker", "run", "-d", "--name", f"pqc-decoy-{profile['decoy_id']}", "--label", LABEL,
        "--hostname", profile["hostname"], "--network", network,
        "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",           # immutable rootfs
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",           # no privileges, none to gain
        "--pids-limit", "128", "--memory", "128m", "--memory-swap", "128m", "--cpus", "0.5",
        "--user", f"{uid}:{gid}",                                             # not root; logs owned by you
        "--sysctl", "net.ipv4.ip_unprivileged_port_start=0",                  # bind 22/443 without NET_BIND_SERVICE
        "-v", f"{profile_path}:/etc/decoy/profile.json:ro",
        "-v", f"{log_dir}:/var/log/decoy",                                    # the ONLY writable host path
        "--restart", "no", image,
    ]


def run(cmd, dry_run=False):
    if dry_run:
        print("[dry-run]", shlex.join(cmd))
        return ""
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()


def list_decoys():
    out = subprocess.run(["docker", "ps", "-a", "--filter", f"label={LABEL}", "--format", "{{.Names}}"],
                         capture_output=True, text=True).stdout
    return [n for n in out.split() if n]


def remove(names, dry_run=False):
    if names:
        run(["docker", "rm", "-f", *names], dry_run)
