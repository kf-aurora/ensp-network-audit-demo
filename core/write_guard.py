# -*- coding: utf-8 -*-
""" C：写入幂等守卫（治"重复写同一文件死循环"）。

写文件前 stat + 哈希比对：目标存在且内容一致即跳过并记档——
禁止重复重写、禁止循环写。返回 {"written": bool, "skipped": bool,
"path": str, "reason": str}。
"""
from __future__ import annotations

import hashlib
from pathlib import Path


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def write_if_changed(path, content, evidence_dir=None):
    """幂等写：内容一致即跳过（记档），不一致/不存在才写。

    path：目标文件（str/Path）；
    content：待写文本（str；bytes 亦接受——按字节哈希）；
    evidence_dir：跳过/写入记档落盘目录（可选）。
    """
    target = Path(path)
    data = content.encode("utf-8") if isinstance(content, str) \
        else bytes(content)
    digest = hashlib.sha256(data).hexdigest()

    if target.is_file():
        try:
            existing = target.read_bytes()
        except OSError:
            existing = None
        if existing == data:
            record = {"action": "skipped", "path": str(target),
                      "sha256": digest,
                      "reason": "内容一致，跳过重写（幂等守卫）"}
            if evidence_dir:
                _record(evidence_dir, record)
            return {"written": False, "skipped": True,
                    "path": str(target), "reason": record["reason"]}

    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    record = {"action": "written", "path": str(target),
              "sha256": digest, "reason": "内容变更或新建，正常写入"}
    if evidence_dir:
        _record(evidence_dir, record)
    return {"written": True, "skipped": False,
            "path": str(target), "reason": record["reason"]}


def _record(evidence_dir, record):
    try:
        d = Path(evidence_dir)
        d.mkdir(parents=True, exist_ok=True)
        stem = hashlib.sha256(
            record["path"].encode("utf-8")).hexdigest()[:12]
        target = d / ("write_guard_%s.json" % stem)
        # 幂等守卫自身也走幂等写（防守卫记录重复膨胀）
        write_if_changed(target, repr(record) + "\n", evidence_dir=None)
    except OSError:
        pass


def assert_no_rewrite_loop(path, content, max_writes=1):
    """循环写守卫：连续两次幂等写，第二次必须 skipped。"""
    first = write_if_changed(path, content)
    second = write_if_changed(path, content)
    assert first["written"] or not Path(path).is_file()
    assert second["skipped"], "幂等守卫失效：%s" % second
    return second
