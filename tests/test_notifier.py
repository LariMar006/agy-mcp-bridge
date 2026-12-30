"""Windows 原生 Toast 通知状态机、脱敏、异步发送器与 MonitorWebAPI 集成单元测试（纯离线）。"""

from __future__ import annotations

import threading
import xml.etree.ElementTree as ET
from typing import Any

import pytest

from agy_mcp_bridge import monitor_ui
from agy_mcp_bridge.config import BridgeConfig
from agy_mcp_bridge.monitor_ui import MonitorWebAPI
from agy_mcp_bridge.notifier import (
    MonitorNotificationTracker,
    NotificationEvent,
    WindowsToastDispatcher,
    build_toast_xml,
    sanitize_notification_text,
)


def test_cold_start_baseline_suppresses_historical_tasks() -> None:
    """冷启动首次拉取任务列表只记录快照，绝不弹出任何历史任务通知。"""
    tracker = MonitorNotificationTracker()
    initial_tasks = [
        {"task_id": "agy_old_done", "status": "completed", "elapsed_sec": 5.2, "prompt_preview": "历史完成"},
        {"task_id": "agy_old_fail", "status": "failed", "elapsed_sec": 12.0, "prompt_preview": "历史失败"},
        {"task_id": "agy_running_1", "status": "running", "prompt_preview": "进行中"},
    ]
    assert tracker.observe_tasks(initial_tasks) == []

    # 第二次状态不变，仍不应弹窗
    assert tracker.observe_tasks(initial_tasks) == []


def test_terminal_transition_triggers_once_and_ignores_cancelled() -> None:
    """仅非终态跃迁到 completed/failed/timeout/interrupted 时触发通知，cancelled 静默且防重复。"""
    tracker = MonitorNotificationTracker()
    tracker.observe_tasks(
        [
            {"task_id": "agy_t1", "status": "queued", "prompt_preview": "整理文档"},
            {"task_id": "codex_t2", "backend": "codex", "status": "running", "prompt_preview": "重构模块"},
            {"task_id": "agy_t3", "status": "running", "prompt_preview": "长任务"},
            {"task_id": "agy_t4", "status": "running", "prompt_preview": "中断任务"},
            {"task_id": "agy_t5", "status": "running", "prompt_preview": "手动取消任务"},
        ]
    )

    events = tracker.observe_tasks(
        [
            {"task_id": "agy_t1", "status": "completed", "elapsed_sec": 8.5, "prompt_preview": "整理文档"},
            {"task_id": "codex_t2", "backend": "codex", "status": "failed", "elapsed_sec": 65.0, "prompt_preview": "重构模块"},
            {"task_id": "agy_t3", "status": "timeout", "elapsed_sec": 600.0, "prompt_preview": "长任务"},
            {"task_id": "agy_t4", "status": "interrupted", "elapsed_sec": 3.0, "prompt_preview": "中断任务"},
            {"task_id": "agy_t5", "status": "cancelled", "elapsed_sec": 1.2, "prompt_preview": "手动取消任务"},
            # 未见过非终态直接出现的历史终态任务，不应触发
            {"task_id": "agy_brand_new_done", "status": "completed", "elapsed_sec": 1.0, "prompt_preview": "跳过"},
        ]
    )

    assert len(events) == 4
    by_key = {e.dedupe_key: e for e in events}
    assert "task:agy_t1:completed" in by_key
    assert by_key["task:agy_t1:completed"].is_alert is False
    assert "AGY 任务已完成" in by_key["task:agy_t1:completed"].title
    assert "8.5s" in by_key["task:agy_t1:completed"].body

    assert "task:codex_t2:failed" in by_key
    assert by_key["task:codex_t2:failed"].is_alert is True
    assert "Codex 任务执行失败" in by_key["task:codex_t2:failed"].title
    assert "1m05s" in by_key["task:codex_t2:failed"].body

    assert "task:agy_t3:timeout" in by_key
    assert by_key["task:agy_t3:timeout"].is_alert is True
    assert "task:agy_t4:interrupted" in by_key
    assert by_key["task:agy_t4:interrupted"].is_alert is True

    # 防重复：即使同一任务状态异常回到 running 再回到同一终态，也不重复弹窗
    assert tracker.observe_tasks([{"task_id": "agy_t1", "status": "running"}]) == []
    assert tracker.observe_tasks([{"task_id": "agy_t1", "status": "completed", "elapsed_sec": 8.5}]) == []


def test_health_debounce_and_recovery_alert() -> None:
    """/health 连续失败达到 3 次才告警一次，失联期间不轰炸，恢复在线后弹一次已恢复。"""
    tracker = MonitorNotificationTracker(offline_threshold=3)

    # 初始在线不弹恢复通知
    assert tracker.observe_health(True, "在线") == []

    # 连续失败 2 次后恢复 -> 单次/偶发抖动不误报
    assert tracker.observe_health(False, "离线") == []
    assert tracker.observe_health(False, "离线") == []
    assert tracker.observe_health(True, "在线") == []

    # 连续失败 3 次 -> 第 3 次弹一次失联告警
    assert tracker.observe_health(False, "未监听") == []
    assert tracker.observe_health(False, "未监听") == []
    offline_events = tracker.observe_health(False, "未监听")
    assert len(offline_events) == 1
    assert offline_events[0].kind == "daemon_offline"
    assert offline_events[0].is_alert is True
    assert "3 次" in offline_events[0].body

    # 失联期间继续失败不重复轰炸
    assert tracker.observe_health(False, "未监听") == []
    assert tracker.observe_health(False, "未监听") == []

    # 恢复在线后仅弹一次已恢复
    recovered_events = tracker.observe_health(True, "在线")
    assert len(recovered_events) == 1
    assert recovered_events[0].kind == "daemon_recovered"
    assert "守护进程已恢复" in recovered_events[0].title

    # 持续在线不再重复弹窗
    assert tracker.observe_health(True, "在线") == []


def test_notification_modes_and_mute_preferences() -> None:
    """验证通知模式（all/alerts_only/off）过滤与静音偏好同步及非法值兜底。"""
    tracker = MonitorNotificationTracker(mode="alerts_only", muted=True)
    assert tracker.get_preferences() == {"mode": "alerts_only", "muted": True}

    # 非法模式值应被忽略
    prefs = tracker.set_preferences(mode="invalid_mode")
    assert prefs["mode"] == "alerts_only"

    tracker.observe_tasks(
        [
            {"task_id": "agy_ok", "status": "running", "prompt_preview": "正常任务"},
            {"task_id": "agy_err", "status": "running", "prompt_preview": "异常任务"},
        ]
    )
    events = tracker.observe_tasks(
        [
            {"task_id": "agy_ok", "status": "completed", "elapsed_sec": 2.0, "prompt_preview": "正常任务"},
            {"task_id": "agy_err", "status": "failed", "elapsed_sec": 4.0, "prompt_preview": "异常任务"},
        ]
    )
    # alerts_only 模式下仅放行失败告警，过滤普通完成
    assert [e.dedupe_key for e in events] == ["task:agy_err:failed"]

    # off 模式下全部静默（含健康失联与任务失败）
    tracker.set_preferences(mode="off", muted=False)
    assert tracker.get_preferences() == {"mode": "off", "muted": False}
    tracker.observe_tasks([{"task_id": "agy_err2", "status": "running"}])
    assert tracker.observe_tasks([{"task_id": "agy_err2", "status": "failed"}]) == []
    assert tracker.observe_health(False) == []
    assert tracker.observe_health(False) == []
    assert tracker.observe_health(False) == []


def test_sanitization_truncation_and_toast_xml_audio() -> None:
    """验证敏感凭证脱敏、超长截断以及有声/静音 Toast XML 合法性。"""
    dirty = (
        "请用 Bearer eyJhbGciOiJIUzI1NiJ9.secret "
        "oauth_client_secret=MY_TOP_SECRET approval_passcode=998877 sk-abcdef1234567890 "
        + ("长文本" * 40)
    )
    cleaned = sanitize_notification_text(dirty, max_len=72)
    assert len(cleaned) <= 72
    assert cleaned.endswith("…")
    for secret in ("eyJhbGciOiJIUzI1NiJ9", "MY_TOP_SECRET", "998877", "sk-abcdef1234567890"):
        assert secret not in cleaned
    assert "[已脱敏]" in cleaned

    # 有声 XML 与静音 XML 均必须可被标准 XML 解析器解析且特殊字符安全转义
    xml_sound = build_toast_xml("标题 <A&B>", "正文 \"引号\" & <tag>", muted=False)
    root_sound = ET.fromstring(xml_sound)
    audio_sound = root_sound.find("audio")
    assert audio_sound is not None
    assert audio_sound.attrib.get("src") == "ms-winsoundevent:Notification.Default"

    xml_muted = build_toast_xml("标题", "正文", muted=True)
    root_muted = ET.fromstring(xml_muted)
    audio_muted = root_muted.find("audio")
    assert audio_muted is not None
    assert audio_muted.attrib.get("silent") == "true"


def test_async_dispatcher_graceful_degradation() -> None:
    """后台异步发送器在 sender 抛出异常时应静默降级，绝不崩溃或阻塞调用方。"""
    done = threading.Event()
    calls: list[tuple[str, bool]] = []

    def _flaky_sender(title: str, body: str, *, muted: bool, sound: str) -> tuple[bool, str]:
        calls.append((title, muted))
        done.set()
        raise RuntimeError("simulated winrt failure")

    dispatcher = WindowsToastDispatcher(sender=_flaky_sender)
    try:
        queued = dispatcher.enqueue(
            NotificationEvent(kind="test", title="测试标题", body="测试正文"),
            muted=True,
        )
        assert queued is True
        assert done.wait(timeout=3.0) is True
        assert calls == [("测试标题", True)]
    finally:
        dispatcher.shutdown()


def test_monitor_web_api_notification_integration(monkeypatch: pytest.MonkeyPatch) -> None:
    """MonitorWebAPI 应支持通知偏好读写同步，并在 get_status 轮询中非阻塞投递终态通知。"""
    sent_done = threading.Event()
    delivered: list[dict[str, Any]] = []

    def _fake_sender(title: str, body: str, *, muted: bool, sound: str) -> tuple[bool, str]:
        delivered.append({"title": title, "body": body, "muted": muted, "sound": sound})
        sent_done.set()
        return True, "ok"

    dispatcher = WindowsToastDispatcher(sender=_fake_sender)
    task_snapshots: list[list[dict[str, Any]]] = [
        [{"task_id": "agy_live_1", "status": "running", "prompt_preview": "分析日志"}],
        [{"task_id": "agy_live_1", "status": "completed", "elapsed_sec": 6.4, "prompt_preview": "分析日志"}],
    ]
    snap_idx = {"i": 0}

    def _fake_load_tasks(limit: int = 100) -> list[dict[str, Any]]:
        idx = min(snap_idx["i"], len(task_snapshots) - 1)
        snap_idx["i"] += 1
        return task_snapshots[idx]

    monkeypatch.setattr(monitor_ui, "check_local_health", lambda *_a, **_kw: (True, "在线（HTTP 200）"))
    monkeypatch.setattr(monitor_ui, "check_funnel_status", lambda: (False, "Funnel 已关闭"))
    monkeypatch.setattr(monitor_ui, "load_recent_tasks", _fake_load_tasks)

    api = MonitorWebAPI(cfg=BridgeConfig(), toast_dispatcher=dispatcher)
    try:
        boot = api.get_bootstrap()
        assert boot["notification_prefs"] == {"mode": "all", "muted": False}

        updated = api.set_notification_prefs(mode="all", muted=True)
        assert updated == {"ok": True, "mode": "all", "muted": True}
        assert api.get_notification_prefs() == {"ok": True, "mode": "all", "muted": True}

        # 第一次轮询：冷启动基线，不弹窗
        api.get_status()
        assert delivered == []

        # 第二次轮询：running -> completed，触发异步发送且携带 muted=True
        api.get_status()
        assert sent_done.wait(timeout=3.0) is True
        assert len(delivered) == 1
        assert "AGY 任务已完成" in delivered[0]["title"]
        assert delivered[0]["muted"] is True
    finally:
        dispatcher.shutdown()
