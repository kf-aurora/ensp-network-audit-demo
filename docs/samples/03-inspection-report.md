# 巡检报告样例：batch-20261226-s（只读巡检）

> 样例说明：脱敏自 eNSP 实验环境，仅展示结构与判据，非生产环境；设备名/IP/路径/凭据均已脱敏。

## 报告头

| 字段 | 值 |
| --- | --- |
| batch_id | batch-20261226-s |
| 批次时间 | 2026-12-26T13:07:18Z |
| 触发方式 | manual |
| 设备范围 | AR1、AR2 |
| 命令集 | display current-configuration、display vlan |
| 只读声明 | 本报告为只读产物，不含任何下发动作 |

## verdict 统计表

| verdict | 计数 | 说明 |
| --- | --- | --- |
| PASS | 1 | 通过 |
| FAIL | 1 | 异常 |
| UNIMPLEMENTED | 0 | 待复核 |
| BLOCKED | 0 | 阻断 |
| ERROR | 0 | 错误 |
| UNFROZEN | 0 | 未冻结 |
| 合计 | 2 | |

## 异常清单

### 1. [FAIL] AR2 / ACC-002

| 字段 | 值 |
| --- | --- |
| 编号 | 1 |
| 设备 | AR2 |
| 现象 | 矩阵条目 ACC-002 判定 FAIL |
| 证据命令 | display vlan |
| 采集时间 | 2026-12-26T13:07:18Z |
| 证据哈希 | 1b52485ff235d05ba24fd5b20a878072979cdde6a424f4b87e8a7e8674082e59 |
| stale | 否 |
| 回显片段 | `vlan 10` |
| 建议 | 人工核对；不自动生成 CLI |

### 2. [FAIL] AR1 / drift:config_line_added

| 字段 | 值 |
| --- | --- |
| 编号 | 2 |
| 设备 | AR1 |
| 现象 | 配置行 config_line_added：None -> vlan 20 added |
| 证据命令 | display current-configuration |
| 采集时间 | 2026-12-26T13:07:18Z |
| 证据哈希 | cebe423a7cd7d12385b68b4d7956dc1108289c28a80e300f3349128bf5820058 |
| stale | 否 |
| 回显片段 | `None -> vlan 20 added` |
| 建议 | 检测到相对冻结基线的变化；建议人工评估是否需要新建提案 |

## 审计引用/报告字段说明

- batch_id：batch-20261226-s
- triggered_by：manual
- 证据目录与报告路径由批次记录（inspection_batches）指向
- MCP 批量只读策略：deny（批量链路不 import 任何 MCP 工具）
- 配置哈希口径：文本规范化哈希，不保证语义等价（undo 与默认值不归一）

## 结论

只读巡检不下发配置；异常项带证据哈希与 stale 标注；
漂移 verdict：DRIFT（检测到基线变化）；
证据缺失/解析失败落 BLOCKED/ERROR，禁止"解析不到当没问题"。
