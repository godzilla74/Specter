"""One-click control of the mitmdump capture proxy as a child process.

Beginners shouldn't have to juggle a second terminal. The server can start,
stop, and report the proxy. Output is tee'd to a log file for troubleshooting.
"""
from __future__ import annotations

import shutil
import socket
import subprocess
from pathlib import Path

from . import ca, config

_proc: subprocess.Popen | None = None
LOG = config.DATA_DIR / "proxy.log"


def _port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex((host, port)) == 0


def status() -> dict:
    global _proc
    managed = _proc is not None and _proc.poll() is None
    listening = _port_open(config.PROXY_HOST, config.PROXY_PORT)
    return {
        "managed": managed,            # started by us this process
        "listening": listening,        # something is on the proxy port
        "running": managed or listening,
        "host": config.PROXY_HOST,
        "port": config.PROXY_PORT,
    }


def start() -> dict:
    global _proc
    st = status()
    if st["running"]:
        return {"ok": True, "already": True, **st}
    mitmdump = shutil.which("mitmdump")
    if not mitmdump:
        return {"ok": False, "error": "mitmdump not found on PATH. Install with "
                "`pip install mitmproxy` in the active environment."}
    ca.ensure()
    # run from the project root so 'specter/capture.py' resolves
    root = Path(__file__).resolve().parent.parent
    cmd = [mitmdump, "-s", "specter/capture.py", "--set", f"confdir={ca.CA_DIR}",
           "--listen-host", config.PROXY_HOST, "-p", str(config.PROXY_PORT)]
    logfh = open(LOG, "a")
    _proc = subprocess.Popen(cmd, cwd=str(root), stdout=logfh, stderr=subprocess.STDOUT)
    return {"ok": True, "started": True, "pid": _proc.pid, **status()}


def stop() -> dict:
    global _proc
    if _proc is not None and _proc.poll() is None:
        _proc.terminate()
        try:
            _proc.wait(timeout=5)
        except Exception:
            _proc.kill()
    _proc = None
    return {"ok": True, **status()}
