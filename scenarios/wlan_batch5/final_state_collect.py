# -*- coding: utf-8 -*-
"""终态四连只读采集（场景包脚本：display ap/radio/vap/station all）。

只读白名单（display）——证据直投制，落盘 reports/wp_wlan/{stamp}/。
用法：python scenarios/wlan_batch5/final_state_collect.py [--port 2002]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for p in (str(ROOT), str(ROOT / "lab6_tools")):
    if p not in sys.path:
        sys.path.insert(0, p)

from core.device_manager import collect_console  # noqa: E402

CMDS = [
    ("ap", "display ap all"),
    ("radio", "display radio all"),
    ("vap", "display vap all"),
    ("station", "display station all"),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=2002)
    ap.add_argument("--ip", default="127.0.0.1")
    ap.add_argument("--name", default="AC1")
    args = ap.parse_args()

    out_dir = ROOT / "reports" / "wp_wlan" / \
        datetime.now(timezone.utc).astimezone().strftime("%Y%m%d-%H%M%S")
    out_dir.mkdir(parents=True, exist_ok=True)

    conn = {"name": args.name, "ip": args.ip, "port": args.port,
            "protocol": "telnet"}
    log = {"run_time": datetime.now(timezone.utc).isoformat(),
           "device": args.name, "port": args.port}
    for key, cmd in CMDS:
        text, error = collect_console(conn, [cmd],
                                      reports_root=str(out_dir),
                                      timeout=30.0)
        if error:
            log[key] = {"cmd": cmd, "error": error}
            print("=== %s === ERROR: %s" % (key, error))
            continue
        log[key] = {"cmd": cmd, "echo": text}
        print("=== %s === (%d chars)" % (key, len(text)))
        print(text[-400:])

    target = out_dir / "final_state_4in1.json"
    target.write_text(json.dumps(log, ensure_ascii=False, indent=2,
                                 default=str), encoding="utf-8")
    print("\nEVIDENCE:", target)
    return 0


if __name__ == "__main__":
    sys.exit(main())
