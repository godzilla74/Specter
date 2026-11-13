#!/usr/bin/env python3
"""Specter entrypoint.

  python specter.py          # web UI (default)
  python specter.py --cli    # terminal chat
"""
import sys


def main() -> None:
    if "--cli" in sys.argv:
        from specter.cli import main as cli_main
        cli_main()
    else:
        from specter.server import serve
        host = "127.0.0.1"
        port = 8777
        for i, a in enumerate(sys.argv):
            if a == "--port" and i + 1 < len(sys.argv):
                port = int(sys.argv[i + 1])
            if a == "--host" and i + 1 < len(sys.argv):
                host = sys.argv[i + 1]
        print(f"Specter UI -> http://{host}:{port}")
        serve(host, port)


if __name__ == "__main__":
    main()
