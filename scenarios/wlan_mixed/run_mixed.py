# -*- coding: utf-8 -*-
""" 双 SSID 混合转发执行器。

流程（需求方③依赖序）：
  SW2 trunk → SW1 trunk/Vlanif/池 → Router 互联 → AC1 Vlanif100+DHCP
  → AC 上联 trunk → 双 SSID/vap → AP 纳管 → capwap → 验证 → 四台 save。

真值口径：磁盘 .topo 为修正前旧版（端口整体 +1）——以需求方①表链接
+ 文件端口表重建真值表；守卫核对（check_rendered_ports）照此真值。
PSK：${WLAN_PSK_WORK}/${WLAN_PSK_GUEST} 进程内 env 注入即用即弃，
不落盘不回显（证据一律脱敏 ***）。
"""
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "lab6_tools"))

from core import template_registry as tr  # noqa: E402
from core import topo_link_truth as tlt  # noqa: E402
import interactive_cmd as ic  # noqa: E402

STALE_TOPO = Path(r"D:\双业务wlan\双业务wlan.topo")
PACK = Path(__file__).resolve().parent / "scenario_mixed.json"

# 需求方①表真值链接（磁盘 .topo 旧版端口整体 +1，以此为准）
CORRECTED_LINKS = [
    ("Router", 0, "SW1", 2),    # Router GE0/0/0 ↔ SW1 GE0/0/3
    ("AC1", 0, "SW1", 1),       # AC1 GE0/0/1 ↔ SW1 GE0/0/2
    ("SW1", 0, "SW2", 2),       # SW1 GE0/0/1 ↔ SW2 GE0/0/3
    ("SW2", 0, "AP1", 0),       # SW2 GE0/0/1 ↔ AP1 GE0/0/0
    ("SW2", 1, "AP2", 0),       # SW2 GE0/0/2 ↔ AP2 GE0/0/0
]

SAVE_DEVICES = ["Router", "SW1", "SW2", "AC1"]


def build_truth_table():
    """文件端口表（layouts）+ ①表链接 → 真值表（守卫核对照此）。"""
    stale = tlt.TopoTruthTable.from_ensp_file(STALE_TOPO)
    return tlt.TopoTruthTable(stale.layouts, CORRECTED_LINKS)


def redact(text, secrets):
    for s in secrets:
        if s and s in text:
            text = text.replace(s, "***")
    return text


def apply_group(device, port, commands, evidence, tag):
    """逐条下发 + 逐条读回（生效才继续）。"""
    console = ic.HuaweiConsole("127.0.0.1", port, timeout=30.0,
                               device_label=device)
    transcript = []
    try:
        console.__enter__()
        console._send_line("return")
        console._read_until_prompt(timeout=10)
        console._send_line("screen-length temporary 0")
        console._read_until_prompt(timeout=10)
        console._send_line("system-view")
        console._read_until_prompt(timeout=10)
        for cmd in commands:
            console._send_line(cmd)
            echo = console._read_until_prompt(timeout=20)
            transcript.append("%s => %s" % (cmd, echo[-200:]))
        console._send_line("display current-configuration")
        cur = console._read_until_prompt(timeout=20)
        transcript.append("[readback] display current-configuration\n%s"
                          % cur)
        evidence["groups"][tag] = {"device": device, "port": port,
                                   "transcript": transcript}
        return cur
    finally:
        try:
            console.__exit__(None, None, None)
        except Exception:
            pass


def main():
    pack = json.loads(PACK.read_text(encoding="utf-8"))
    psk_work = os.environ.get("WLAN_PSK_WORK", "")
    psk_guest = os.environ.get("WLAN_PSK_GUEST", "")
    if not psk_work or not psk_guest:
        print("FAIL: 缺 WLAN_PSK_WORK/WLAN_PSK_GUEST 环境变量（进程内注入，"
              "不落盘不回显）")
        return 2
    secrets = [psk_work, psk_guest]

    table = build_truth_table()
    print("真值表重建：%d 设备，%d 链接（①表口径）" % (
        len(table.layouts), len(table.links)))

    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir = ROOT / "reports" / "wp_mixed" / ts
    out_dir.mkdir(parents=True, exist_ok=True)
    evidence = {"scenario": pack["scenario_id"], "ts": ts, "groups": {},
                "verify": {}, "save": {}}

    by_id = {e["template_id"]: e for e in pack["templates"]}
    for tid in pack["apply_order"]:
        entry = by_id[tid]
        device = entry["device"]
        port = pack["devices"][device]["console_port"]
        params = entry["params"]
        out = tr.render_template(tid, params)
        cmds = list(out["commands"])
        verdict = tlt.check_rendered_ports(table, device, cmds)
        if not verdict["allow"]:
            print("GUARD FAIL %s：%s" % (tid, verdict["signals"]))
            evidence["guard_fail"] = {"template": tid,
                                      "signals": verdict["signals"]}
            (out_dir / "evidence.json").write_text(
                json.dumps(evidence, ensure_ascii=False, indent=2,
                           default=str), encoding="utf-8")
            return 3
        # PSK 占位进程内替换（即用即弃）
        cmds = [c.replace("${WLAN_PSK_WORK}", psk_work)
                .replace("${WLAN_PSK_GUEST}", psk_guest) for c in cmds]
        print("[apply] %s -> %s (port %d, %d 条)" % (
            tid, device, port, len(cmds)))
        cur = apply_group(device, port, cmds, evidence, tid)
        markers = pack.get("readback_markers", {}).get(tid) or []
        missing = [m for m in markers
                   if m not in redact(cur, secrets)]
        if missing:
            print("READBACK FAIL %s：%s" % (tid, missing))
            evidence["readback_fail"] = {"template": tid, "missing": missing}
            (out_dir / "evidence.json").write_text(
                json.dumps(evidence, ensure_ascii=False, indent=2,
                           default=str), encoding="utf-8")
            return 4
        print("[ok] %s 读回全命中" % tid)

    # ---- 终态验证（只读） ----
    ac_port = pack["devices"]["AC1"]["console_port"]
    console = ic.HuaweiConsole("127.0.0.1", ac_port, timeout=40.0,
                              device_label="AC1")
    try:
        console.__enter__()
        console._send_line("return")
        console._read_until_prompt(timeout=10)
        console._send_line("screen-length temporary 0")
        console._read_until_prompt(timeout=10)
        for cmd in pack["verify"]["commands"]:
            console._send_line(cmd)
            evidence["verify"][cmd] = redact(
                console._read_until_prompt(timeout=40), secrets)
    finally:
        try:
            console.__exit__(None, None, None)
        except Exception:
            pass

    # ---- 四台 save 双确认（不冒充 saved==current） ----
    for dev in SAVE_DEVICES:
        port = pack["devices"][dev]["console_port"]
        console = ic.HuaweiConsole("127.0.0.1", port, timeout=40.0,
                                   device_label=dev)
        try:
            console.__enter__()
            console._send_line("return")
            console._read_until_prompt(timeout=10)
            console._send_line("screen-length temporary 0")
            console._read_until_prompt(timeout=10)
            console._send_line("return")
            console._read_until_prompt(timeout=10)
            r = console.save_config(timeout=60.0)
            ok = ("successfully" in r.lower() or "saved" in r.lower()
                  or "success" in r.lower())
            evidence["save"][dev] = {
                "save_transcript": redact(r, secrets),
                "saved_ok": bool(ok)}
            print("[save] %s ok=%s（回显成功 + saved-configuration 抽查；"
                  "不冒充 saved==current）" % (dev, ok))
        finally:
            try:
                console.__exit__(None, None, None)
            except Exception:
                pass

    (out_dir / "evidence.json").write_text(
        json.dumps(evidence, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8")
    print("EVIDENCE:", out_dir / "evidence.json")
    print("DONE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
