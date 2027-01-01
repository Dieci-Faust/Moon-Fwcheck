"""Offline, disposable Docker check for a non-root Linux lab account."""

import io
import os
import secrets
import signal
import subprocess
import sys
import tarfile


def docker(*args, data=b""):
    result = subprocess.run(
        ["/usr/bin/docker", "--host=unix:///var/run/docker.sock", *args],
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        input=data, stdout=subprocess.PIPE, timeout=30, check=True,
    )
    return result.stdout.decode().strip()


def rootfs():
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive, open("/usr/bin/busybox", "rb") as src:
        entry = tarfile.TarInfo("busybox")
        entry.mode = 0o755
        entry.size = os.fstat(src.fileno()).st_size
        archive.addfile(entry, src)
    return data.getvalue()


def terminate(signum, frame):
    raise SystemExit(128 + signum)


def main():
    if sys.platform != "linux" or len(sys.argv) != 1 or not os.getuid() or not os.geteuid():
        raise SystemExit("Run as an ordinary Linux user without arguments")
    print("Docker", docker("version", "--format", "{{.Server.Version}}"))
    print("Compose", docker("compose", "version", "--short"))
    token = secrets.token_hex(16)
    name = "moon-lab-" + token
    image = "moon-lab-busybox:" + token
    label = "moon.lab.run=" + token
    images = ("image", "ls", "-aq", "--no-trunc", "--filter", "reference=" + image)
    containers = ("container", "ls", "-aq", "--no-trunc", "--filter", f"name=^/{name}$")
    if docker(*images) or docker(*containers):
        raise SystemExit("Unexpected Docker name collision")
    signal.signal(signal.SIGTERM, terminate)
    try:
        docker("image", "import", "--change", "LABEL " + label, "-", image, data=rootfs())
        interfaces = docker(
            "run", "--pull=never", "--name", name, "--label", label,
            "--network=none", "--read-only", "--user=65534:65534",
            "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--memory=32m", "--pids-limit=16", "--cpus=0.5",
            image, "/busybox", "ls", "-1A", "/sys/class/net",
        )
        if interfaces != "lo":
            raise SystemExit("Expected only loopback in the container")
    finally:
        # Recover even when the Docker client timed out after creating the resource.
        # Only remove a matching run label and exact name; never prune the daemon.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            cid = docker(*containers, "--filter", "label=" + label)
            if cid:
                docker("container", "rm", "--force", cid)
        finally:
            if docker(*images, "--filter", "label=" + label):
                docker("image", "rm", image)
        if docker(*containers) or docker(*images):
            raise SystemExit("Disposable Docker resources still present")
    print("PASS Docker offline container: only lo, container and image removed")


if __name__ == "__main__":
    main()
