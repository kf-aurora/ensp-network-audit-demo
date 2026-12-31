# 已知限制台账样例：eNSP 模拟器差异

> 样例说明：脱敏自 eNSP 实验环境，如实记档限制与差异，不冒充完美；设备名/IP/路径均已脱敏。

## 限制 1：LSW1 save 命令不回显确认

- 【现象】eNSP Console 的 save `(y/n)` 问询为限时窗口（数百毫秒内自动关闭，默认 n）。平台侧多种脚本机制（快答、burst、expect_string 捕获、裸 socket 直写等）均失败：`y` 到达时问询已关闭，返回 `Error: Unrecognized command`。
- 【影响】save 交互类限时问询脚本不可达；自动化 save 在 eNSP Console 上不可靠。
- 【规避/判据】人在回路（控制台/GUI）为准；平台脚本负责配置下发与只读验证，不抢交互窗口。手动 save 成功后以 `display saved-configuration` 运行态核验为准。
- 【状态：是否影响验收】不影响——save 是实验操作，验收以运行态核验为准，不依赖 save 回显。

## 限制 2：AC1 源 IP 怪癖与 PSK 掩码哈希不可比

- 【现象】华为 PSK 掩码（`display this` 输出中的掩码哈希）每次注入都变，带随机盐，哈希不能反推/比较 PSK 值。eNSP AC Console 源 IP 行为与真机 VTY 存在差异。
- 【影响】无法用掩码哈希判断 PSK 是否被改；离线快照无运行态证据。
- 【规避/判据】不要用掩码哈希判断密码内容；以客户端实测（STA 连接/ping）为准。PSK 通过进程内 env 注入，证据一律 `***MASKED***`。
- 【状态：是否影响验收】不影响——PSK 验证以客户端实测为准，掩码哈希仅作参考。

## 限制 3：tracert 楔死控制台会话

- 【现象】eNSP 中执行 `tracert` 后，控制台 TCP 连接成功但回显 0 字节，`return`/`system-view` 全空，会话挂死。
- 【影响】tracert 后会话不可用，需重启设备或重启 eNSP 恢复；tracert 在 eNSP 中不稳定。
- 【规避/判据】tracert 后若回显为空，判定会话楔死；巡检链路以 ping 为主验证手段，tracert 仅作辅助诊断，失败不阻塞巡检结论。
- 【状态：是否影响验收】不影响——tracert 非验收必需命令，ping 可替代。

---

已知限制与模拟器差异如实记档，不冒充完美；验收时按状态标注。
双SSID实践另记 AP guest 限制、save busy 重试与2项模拟器差异；VLAN202复跑另记5项配置根因、5项执行异常。
