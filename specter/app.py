"""Specter entry point / dispatcher.

  specter             native desktop window (falls back to browser)
  specter --web       headless server, open the URL yourself
  specter --cli       terminal chat
  --debug             verbose logging (model calls, tool dispatch, ReAct parse)
"""
from __future__ import annotations

import sys


def _arg(flag: str, default: str) -> str:
    if flag in sys.argv:
        i = sys.argv.index(flag)
        if i + 1 < len(sys.argv):
            return sys.argv[i + 1]
    return default


def main() -> None:
    from specter.dbg import setup as _dbg_setup
    _dbg_setup("--debug" in sys.argv)
    if "--cli" in sys.argv:
        from specter.cli import main as cli_main
        cli_main()
        return

    host = _arg("--host", "127.0.0.1")
    port = int(_arg("--port", "8777"))

    if "--web" in sys.argv:
        from specter.server import serve
        print(f"Specter UI (browser) -> http://{host}:{port}", flush=True)
        serve(host, port)
        return

    # default: native desktop window
    from specter.desktop import run
    if not run(host, port):
        print("Native window needs pywebview:  pip install -r requirements-desktop.txt", flush=True)
        print(f"Serving in your browser instead -> http://{host}:{port}", flush=True)
        from specter.server import serve
        serve(host, port)


if __name__ == "__main__":
    main()
