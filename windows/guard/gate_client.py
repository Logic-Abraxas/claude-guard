"""Python fallback gate client (mirrors native gate-client.exe)."""

from __future__ import annotations

import json
import socket
import sys

from .gate import NAMES, empty, format_report, format_status_line, gate_port, summary


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    mode = sys.argv[1] if len(sys.argv) > 1 else "status"
    cmd_map = {
        "status": "client-status\n",
        "submit": "client-submit\n",
        "report": "client-report\n",
    }
    wire = cmd_map.get(mode, "client-status\n")

    try:
        with socket.create_connection(("127.0.0.1", gate_port()), 1.0) as sock:
            sock.settimeout(40.0)
            sock.sendall(wire.encode("ascii"))
            raw = sock.makefile("rb").readline(65536)
            payload = json.loads(raw.decode("utf-8", "ignore"))
            out = str(payload.get("stdout") or "")
            err = str(payload.get("stderr") or "")
            rc = int(payload.get("exit_code", 2))
            if out:
                print(out)
            if err:
                print(err, file=sys.stderr)
            sys.exit(rc)
    except Exception:
        items = empty("检测服务不可用")
        if mode == "status":
            print(format_status_line(items, {}))
            sys.exit(0)
        if mode == "report":
            print(format_report(items, {}))
            sys.exit(2)
        print(summary(items), file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
