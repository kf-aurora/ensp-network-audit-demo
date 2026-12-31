# 四类样例机检轨迹（expected_transcript.md）

> 由 tests/test_request_orchestrator.py 直接断言四段用户视角轨迹。

## 样例 1：READ_QUERY
输入：「帮我巡检一下今天网络，出日常记录」
预期：status=DONE, intent=READ_QUERY, success=true
轨迹：check_model_capability → run_batch → DONE + 日常记录路径

## 样例 2：DIAGNOSE
输入：「PC2 访问 PC3 不通，帮我查清楚原因并给报告」
预期：status=DONE, intent=DIAGNOSE, success=true
轨迹：load_truth → check_model_capability → collect_to_whitelist
→ read_only_display 对账 → fault_signature_matcher.match
→ (NO_SIGNATURE_MATCH → rag_fallback.retrieve)
→ fault_report.build_report(provider=None) → DONE + 8 节报告

## 样例 3：CHANGE_PLAN
输入：「PC2 访问 PC3 要经 AR3，给我最小修改方案」
预期：status=AWAIT_SINGLE_APPROVAL, intent=CHANGE_PLAN
轨迹：先走 DIAGNOSE 全部步骤 → 对账适配器 → plan_candidates
→ AWAIT_SINGLE_APPROVAL（approval_id + plan_hash + payload_hash）
→ 无提案、无 token、无 executor 调用

## 样例 4：DIAGNOSE_THEN_CHANGE
输入：「PC2 访问 PC3 要经 AR3，帮我查清楚并修好」
预期：status=AWAIT_SINGLE_APPROVAL, intent=DIAGNOSE_THEN_CHANGE
轨迹：先走 DIAGNOSE 全部步骤（组合意图不跳过诊断）
→ 对账适配器 → plan_candidates → AWAIT_SINGLE_APPROVAL

## 确认路径（样例 3/4 后）
confirm=True + approval_id + payload_hash（匹配）
→ create_proposal → submit_for_approval → approve → exec_token.issue
→ executor.execute(confirm=None, exec_token_plain=<token>) → DONE

## 负向轨迹
- 纯文本模型收图 → CAPABILITY_UNSUPPORTED（不进入意图分支）
- 回滚 → UNSUPPORTED（planned，不误当 CHANGE_PLAN）
- 注入（;/\n/|/system-view/save/undo）→ 结构化拒绝
- payload 哈希不匹配 → TRUTH_MISMATCH 拒绝
- 重复确认 → 一次性消费幂等拒绝
