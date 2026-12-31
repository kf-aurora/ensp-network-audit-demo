# -*- coding: utf-8 -*-
""" F：命令形态穷举 + 成功案例库（1-3/1-4）。

- `?` 帮助表有命令 → 禁单形态判"不支持"（十月报告教训：G1/G2 系
  命令形态错误，非模拟器裁剪）；
- 十月成功命令形态结构化入库（秘密 `***`，PDF 不入库）；
- 出方案前先 match_known_forms 历史成功形态。
"""
from __future__ import annotations

import re

# 成功案例库（十月报告 + 批 5 实测成功形态；秘密一律 ***）
KNOWN_FORMS = {
    "ssid": [
        "ssid-profile name wlan-ssid-test",
        "ssid WLAN-TEST",
    ],
    "security": [
        # 十月成功形态：带 name 关键字 + pass-phrase + aes（G1 改判）
        "security-profile name wlan-sec-test",
        "security wpa2 psk pass-phrase *** aes",
    ],
    "vap": [
        "vap-profile name wlan-vap-test",
        "forward-mode tunnel",
        "forward-mode direct-forward",
        "service-vlan vlan-id 200",
        "service-vlan vlan-id 101",
        "service-vlan vlan-id 102",
        "ssid-profile wlan-ssid-test",
        "security-profile wlan-sec-test",
    ],
    "radio_channel": [
        # G2 改判：radio 视图 channel 20mhz {1,6,11}（非 radio-2g-profile）
        "radio 0",
        "radio 1",
        "channel 20mhz 1",
        "channel 20mhz 6",
        "channel 20mhz 11",
        "channel 20mhz 36",
        "channel 20mhz 40",
    ],
    "ap_auth": [
        "ap auth-mode mac-auth",
        "ap-id 1 type-id 56 ap-mac 00-E0-FC-9A-21-A0",
    ],
    "dhcp_select": [
        "dhcp enable",
        "dhcp select global",
        "dhcp select interface",
        "ip pool ap-pool",
        "network 192.168.100.0 mask 255.255.255.0",
        "gateway-list 192.168.100.1",
        #  实测：AC6605 option 43 只认 hex（ascii 被拒）
        "option 43 hex C0A864FE",
    ],
    "subif": [
        "interface G0/0/2.100",
        "dot1q termination vid 100",
        "ip address 192.168.100.1 255.255.255.0",
        "undo shutdown",
    ],
    "vlanif": [
        "interface Vlanif200",
        "ip address 192.168.200.1 255.255.255.0",
    ],
    "route": [
        "ip route-static 192.168.1.0 255.255.255.0 192.168.100.1",
        #  实测：STA 双网段回程静态路由（Router → SW1）
        "ip route-static 192.168.101.0 255.255.255.0 192.168.200.1",
        "ip route-static 192.168.102.0 255.255.255.0 192.168.200.1",
    ],
    "sysname": [
        #  包 B golden：全量重放须按拓扑角色下发 sysname
        # （否则提示符停留默认 <Huawei>/<AC6605>，易误判设备身份）
        "sysname Router",
        "sysname SW1",
        "sysname SW2",
        "sysname AC1",
    ],
    "radio_bind": [
        #  per_ap_radio_binds 逐 AP 绑定黄金形态（分频段：
        # work wlan 1 radio 0 ch1 / guest wlan 2 radio 1 ch36）；
        # AP2 guest 关联限制见 限制台账 #11
        "vap-profile vap-work wlan 1",
        "vap-profile vap-guest wlan 2",
    ],
}

# `?` 帮助表家族 → 已知形态键（帮助表有命令即禁单形态判不支持）
HELP_FAMILY_FORMS = {
    "channel": "radio_channel",
    "security": "security",
    "ssid": "ssid",
    "dhcp": "dhcp_select",
}

# 实测失败样例库（ /  包 B；命中 → 返回
# {reason, golden} 回退建议；match：exact=原文 / normalized=压缩空白 /
# regex=正则 / substring=子串 / none=限制类事实仅作文档不参与匹配）
FAILURE_FORMS = {
    "option43_ascii_rejected": {
        "form": "option 43 ascii 192.168.100.254",
        "match": "normalized",
        "reason": "AC6605 回显 only supports hex type（ascii 被拒，"
                  "AP 无法发现 AC）",
        "golden": "option 43 hex C0A864FE",
    },
    "quit_leading_space_breaks_view": {
        "form": " quit",
        "match": "exact",
        "reason": "该构建 quit 带前导空格解析失败（视图不退出、"
                  "后续 vap 绑定全乱）",
        "golden": "quit",
    },
    "save_trailing_newline_default_n": {
        "form": r"save\r\n",
        "match": "regex",
        "reason": "(y/n)[n] 问答把尾随换行当默认 n 否决保存",
        "golden": "save 纯 \\r 终结 + 单字符 y\\r 应答",
    },
    "compare_echo_busy_not_diff_empty": {
        "form": "System is busy",
        "match": "substring",
        "reason": "compare 回显 busy/not exist/Failed to read "
                  "不得误判 diff 空",
        "golden": "The current configuration is the same as the "
                  "next startup configuration file",
    },
    "ap2_guest_channel_fallback_invalid": {
        "form": "channel 20mhz 40（AP2 guest 错开信道回退）",
        "match": "none",
        "reason": "eNSP AC6605/AP6050DN 第二台 AP guest 关联不可用："
                  "ch40 错开仍 STA=0、独占 2.4G 后 AP 进 fault、"
                  "ap-id 对调无效（限制类事实，不参与命令匹配）",
        "golden": "黄金 ch1/ch36 分频段（work wlan 1 radio 0 ch1 / "
                  "guest wlan 2 radio 1 ch36）",
    },
}


def failure_hint(cmd):
    """实测失败样例预警（命中 → {reason, golden}；未命中 None）。

    cmd: 候选命令原文（exact/regex 按原文，normalized 压缩空白后比对，
    substring 子串）；match=none 的条目为限制类事实，仅作文档不参与匹配。
    """
    if not isinstance(cmd, str):
        return None
    for item in FAILURE_FORMS.values():
        if item.get("match") == "none":
            continue
        mode = item.get("match", "exact")
        form = item["form"]
        if mode == "exact" and cmd == form:
            return item
        if mode == "normalized" and " ".join(cmd.split()) == \
                " ".join(form.split()):
            return item
        if mode == "regex" and re.search(form, cmd):
            return item
        if mode == "substring" and form in cmd:
            return item
    return None


def match_known_forms(commands, context=None):
    """出方案前先匹配历史成功形态。

    commands: 候选命令列表；
    context: 限定形态键（None = 全库匹配）。
    返回 {"matched": [(cmd, form_key)], "unmatched": [cmd],
          "suggestions": [历史成功形态]}。
    """
    matched = []
    unmatched = []
    for cmd in commands:
        hit = None
        for form_key, forms in KNOWN_FORMS.items():
            if context and form_key != context:
                continue
            for form in forms:
                if _form_hits(cmd, form):
                    hit = (form_key, form)
                    break
            if hit:
                break
        if hit:
            matched.append((cmd, hit[0]))
        else:
            unmatched.append(cmd)
    suggestions = []
    for form_key, forms in KNOWN_FORMS.items():
        if context and form_key != context:
            continue
        suggestions.extend(forms)
    return {"matched": matched, "unmatched": unmatched,
            "suggestions": suggestions}


def _form_hits(cmd, form):
    """命令命中成功形态（*** 占位按通配匹配——秘密不入库）。"""
    if "***" in form:
        pattern = "^" + re.escape(form).replace(re.escape("***"),
                                                ".*") + "$"
        return re.match(pattern, cmd.strip()) is not None
    return cmd.strip() == form


def check_help_table_not_single_form(help_text, command_family):
    """`?` 帮助表有命令 → 禁单形态判"不支持"。

    help_text: `?` 帮助回显；command_family: 命令家族键。
    帮助表命中家族 → 返回 True（须穷举全部形态再判）；
    帮助表无该家族 → False（可判不支持，但记档）。
    """
    key = HELP_FAMILY_FORMS.get(command_family)
    if not key:
        return False
    forms = KNOWN_FORMS.get(key, [])
    family_words = {"channel": ("channel",), "security": ("security",),
                    "ssid": ("ssid",), "dhcp": ("dhcp",)}
    words = family_words.get(command_family, (command_family,))
    return any(word in help_text for word in words)
