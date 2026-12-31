# 证据记录样例：AC1 路由修复（失败→验证→闭环）

> 样例说明：脱敏自 eNSP 实验环境，仅展示结构与判据，非生产环境；设备名/IP/路径/凭据均已脱敏。

## 基本信息

| 字段 | 值 |
| --- | --- |
| collected_at | 2026-12-29T10:23:07Z |
| task/scene | phase3_exec / AC1 路由修复 |
| device | AC1 |
| status | 修复未生效（待重执行） |

## 采集命令与回显摘要

### 命令 1：ip route-static 192.168.12.0 255.255.255.0 192.168.100.1

```text
ip route-static 192.168.12.0 255.255.255.0 192.168.100.1
     ^
Error: Unrecognized command found at '^' position.
<AC1>
```

- 结果：失败（ok=false）
- 原因：命令视图错误（在用户视图执行系统视图命令）

### 命令 2：save

- 结果：成功（status=saved_ok）——但修复未生效，save 成功不代表修复成功

### 命令 3：ping 验证（AR1 → STA）

```text
ping -c 3 192.168.202.24
  PING 192.168.202.24: 56 data bytes, press CTRL_C to break
    Request time out
    Request time out
    Request time out

  --- 192.168.202.24 ping statistics ---
    3 packet(s) transmitted
    0 packet(s) received
    100.00% packet loss
<AR1>
```

- 结果：100% 丢包（修复未生效）

## 快照/Diff 摘要

| 字段 | 值 |
| --- | --- |
| config_hash | 见 evidence.json 原始记录 |
| stale | 否 |
| diff | 路由命令失败，配置未变更 |

## 验证结果

| 验证项 | 结果 | 判据 |
| --- | --- | --- |
| 路由命令回显 | Unrecognized command | 失败即拦截 |
| save 状态 | saved_ok | 不等于修复成功 |
| ping STA | 100% 丢包 | 修复未生效 |

## 脱敏说明

- PSK：`***MASKED***`（进程内 env 注入，不落盘）
- IP：`192.168.x.x`（脱敏后格式）
- 路径：相对路径，不含绝对路径

## 结论

证据**不支持**"修复成功"——save 成功但 ping 100% 丢包，修复未生效。
证据链必须包含验证结果（ping/display），不能只记 save 成功。
问题状态：待复核 → 修复后需重新执行并验证。
