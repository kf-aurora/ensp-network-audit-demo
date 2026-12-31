# -*- coding: utf-8 -*-
"""eNSP 本地 Console Telnet 快速验证（单文件，不参与 unittest 收集）。

用法：
  python tests/telnet_probe.py --port 2001
  python tests/telnet_probe.py --port 2001 --save R1.txt
  python tests/telnet_probe.py --port 2001 --preview 40

说明：
  - 只读：只发送 screen-length 0 temporary 和 display current-configuration；
  - 不保存到设备，不修改任何配置；
  - 退出码：0 成功，1 连接/抓取失败，2 参数错误。
"""
import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.device_manager import collect_telnet


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="eNSP 本地 Telnet Console 连通性测试")
    parser.add_argument("--host", default="127.0.0.1", help="默认 127.0.0.1")
    parser.add_argument("--port", type=int, required=True, help="eNSP 控制台端口，例如 2001")
    parser.add_argument("--username", default="", help="默认空（eNSP 控制台通常无需登录）")
    parser.add_argument("--password", default="", help="默认空")
    parser.add_argument("--timeout", type=int, default=20, help="连接超时秒数，默认 20")
    parser.add_argument("--preview", type=int, default=10, help="打印配置前 N 行，默认 10")
    parser.add_argument("--save", help="把抓到的配置保存到指定文件")
    parser.add_argument("--quiet", action="store_true", help="只打印结果摘要")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    conn = {
        "ip": args.host,
        "port": args.port,
        "protocol": "telnet",
        "username": args.username,
        "password": args.password,
        "timeout": args.timeout,
    }

    started = time.perf_counter()
    text, error = collect_telnet({"name": "probe", "conn": conn})
    elapsed = time.perf_counter() - started

    if error:
        print("[FAIL] %s" % error)
        print("提示：确认 eNSP 设备已启动，端口 %d 在监听（netstat -ano | findstr :%d）"
              % (args.port, args.port))
        return 1

    lines = text.splitlines()
    print("[OK] %s:%d 抓取 %d 字符 / %d 行，用时 %.1f 秒"
          % (args.host, args.port, len(text), len(lines), elapsed))
    if not args.quiet:
        print("-" * 60)
        for line in lines[:max(0, args.preview)]:
            print(line)
        if len(lines) > args.preview:
            print("...（其余 %d 行省略）" % (len(lines) - args.preview))
        print("-" * 60)

    if args.save:
        target = Path(args.save)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        print("已保存：%s" % target.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
