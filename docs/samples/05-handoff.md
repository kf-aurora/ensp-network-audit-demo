# 脱敏交接文档样例：VLAN202 复跑 + 双 SSID 混合转发

> 样例说明：脱敏自 eNSP 实验环境，仅展示结构与判据，非生产环境；设备名/IP/路径/凭据均已脱敏。

## 交接范围与环境

- 实验环境：eNSP 模拟器（AC1 + SW1 + SW2 + Router + AP1 + AP2）
- 交接范围：① VLAN202 参数化同构复跑（22 项验证清单）② 双 SSID 混合转发（work tunnel + guest direct-forward）
- 真值源：需求方连接表（非磁盘 .topo 文件）；端口 2000–2005

## 已完成项

### VLAN202 复跑
- dry-run：8 模板 89 条 + 6 fix 34 条 + 2 池 15 条渲染全绿（PSK dry-run 掩码 `***MASKED***`）
- 22 项核对：1–14/20/21 全绿；15–19 用户直投全通
- 5 项配置问题根因修复：AR1 互联口口位错、同网段双 L3、对称路由缺失、AC1 路由视图错误、SW1 trunk 端口未配
- 5 项执行异常记录：端口错口漏检、陈旧缓冲骗提示符、save 尾换行当默认 n、compare busy 误判、AP2 guest 信道回退

### 双 SSID 混合转发
- option43 hex 修复（ascii 被拒）、分频段 radio 绑定（work wlan1 radio0 ch1 / guest wlan2 radio1 ch36）
- direct-forward + 双池 DHCP + AP nor×2 + 4 vap ON WPA2-PSK
- 数据面实测：work STA 192.168.101.x / guest STA 192.168.102.x → ping Router 5/5 0% 丢包

## 未闭合项/已知限制

- AP2 guest 关联不可用（eNSP AC6605/AP6050DN 第二台 AP guest/direct-forward 限制），场景包保持黄金 ch1/ch36
- save busy 重试：AC6605 save/compare 持续返回 `System is busy`，如实标注未持久化确认
- 模拟器差异：tracert 楔死控制台会话、PSK 掩码哈希不可比、save 限时窗口脚本不可达

## 证据索引

| 类型 | 角色 | 路径 |
| --- | --- | --- |
| 问题台账 | 配置问题根因与判据 | docs/samples/01-issue-ledger.md |
| 证据记录 | 命令/回显/验证结果 | docs/samples/02-evidence-record.md |
| 巡检报告 | verdict 统计与异常清单 | docs/samples/03-inspection-report.md |
| 限制台账 | 模拟器差异与状态 | docs/samples/04-known-limit.md |
| 交接文档 | 本文件 | docs/samples/05-handoff.md |
| 测试记录 | 全量回归 1200+ 项 | tests/ |
| 场景包 | VLAN202 + 双 SSID 参数 | scenarios/wlan_batch5/ + scenarios/wlan_mixed/ |

## 复现步骤

1. 确认六端口有回显
2. VLAN202 复跑：dry-run → 配置修复（5 项根因）→ 22 项核对
3. 双 SSID 重放：黄金重放脚本（env 注入两个 PSK=***MASKED***）→ 终态验证
4. STA 实测：work 连 2.4G、guest 连 5G，各自 ping 0% 丢包

## 凭据处理说明

- PSK→`***MASKED***`，明文不入库
- 秘密只通过进程内 env 注入，证据一律脱敏
- 不凭掩码哈希判断 PSK；不凭提示符判断视图；不靠大命令读回判断配置

## 接手人核对清单

- [ ] 六端口有回显
- [ ] VLAN202 dry-run 全绿 + 22 项核对通过
- [ ] 双 SSID 重放成功：AC1 display ap all（nor×2）/ display vap all（4 vap ON）
- [ ] STA 实测 work/guest 各自 ping 0% 丢包
- [ ] 全量回归测试通过
- [ ] 证据已脱敏，无明文秘密入库
