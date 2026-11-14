"""Run Specter's UI in a native desktop window (pywebview), not a browser tab.

Starts the FastAPI server on a background thread and opens a native window
pointed at it. Falls back (returns False) if pywebview isn't installed.
"""
from __future__ import annotations

import socket
import threading
import time


def _wait_port(host: str, port: int, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            if s.connect_ex((host, port)) == 0:
                return True
        time.sleep(0.2)
    return False


def run(host: str = "127.0.0.1", port: int = 8777) -> bool:
    try:
        import webview  # pywebview
    except ImportError:
        return False

    import uvicorn
    from .server import app

    def serve() -> None:
        uvicorn.run(app, host=host, port=port, log_level="warning")

    threading.Thread(target=serve, daemon=True).start()
    _wait_port(host, port)
    webview.create_window("Specter", f"http://{host}:{port}",
                          width=1320, height=860, min_size=(900, 600))
    webview.start()   # blocks on the main thread until the window is closed
    return True
