"""monitor_ui 任务详情完整 prompt 展示与旧记录回退测试。"""

from __future__ import annotations

from agy_mcp_bridge.monitor_ui import format_task_detail_text


def test_monitor_detail_shows_full_prompt_not_truncated() -> None:
    """新任务记录存在 prompt 字段时，详情应以 === prompt === 完整展示原文而非截断预览。"""
    long_prompt = "完整指令前缀-" + ("X" * 350) + "-完整指令结尾"
    rec = {
        "task_id": "agy_123456",
        "status": "completed",
        "workspace": r"D:\projects\demo",
        "prompt": long_prompt,
        "prompt_preview": long_prompt[:200],
        "response": "OK",
    }
    detail = format_task_detail_text(rec)
    assert "=== prompt ===" in detail
    assert "=== prompt_preview ===" not in detail
    assert long_prompt in detail


def test_monitor_detail_falls_back_to_prompt_preview_for_legacy_records() -> None:
    """旧任务记录缺少 prompt 字段时，详情应回退展示 prompt_preview 且标题仍为 === prompt ===。"""
    legacy_rec = {
        "task_id": "agy_legacy_001",
        "status": "completed",
        "workspace": r"D:\projects\demo",
        "prompt_preview": "旧版任务仅保存的前200字摘要",
        "response": "OK",
    }
    detail = format_task_detail_text(legacy_rec)
    assert "=== prompt ===" in detail
    assert "旧版任务仅保存的前200字摘要" in detail
