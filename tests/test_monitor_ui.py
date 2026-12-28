"""monitor_ui 任务详情完整 prompt 展示、零端口安全隔离、回退机制与 CSS 刻度测试。"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from agy_mcp_bridge import monitor_ui
from agy_mcp_bridge.config import BridgeConfig
from agy_mcp_bridge.monitor_ui import (
    WEB_ASSETS_DIR,
    WEB_INDEX_PATH,
    MonitorWebAPI,
    build_task_view_record,
    format_task_detail_text,
    quota_severity_color,
    read_runtime_policy,
)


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


def test_web_api_never_exposes_sensitive_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """前端桥接接口严禁读取或泄露 oauth_client_secret / approval_passcode 等敏感凭证。"""
    fake_cfg_file = tmp_path / "config.json"
    fake_cfg_file.write_text(
        json.dumps(
            {
                "skip_permissions": False,
                "default_mode": "auto",
                "max_concurrent_tasks": 2,
                "block_self_dir": True,
                "enable_dcr": False,
                "default_timeout_sec": 600,
                "oauth_client_secret": "SUPER_SECRET_DO_NOT_LEAK",
                "approval_passcode": "PASSCODE_DO_NOT_LEAK",
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(monitor_ui, "CONFIG_PATH", fake_cfg_file)
    monkeypatch.setattr(monitor_ui, "check_local_health", lambda *_a, **_kw: (True, "在线（HTTP 200）"))
    monkeypatch.setattr(monitor_ui, "check_funnel_status", lambda: (False, "Funnel 已关闭"))
    monkeypatch.setattr(monitor_ui, "load_recent_tasks", lambda limit=100: [])

    cfg = BridgeConfig(
        host="127.0.0.1",
        port=8765,
        public_base_url="https://demo.ts.net",
        oauth_client_secret="SUPER_SECRET_DO_NOT_LEAK",
        approval_passcode="PASSCODE_DO_NOT_LEAK",
    )
    api = MonitorWebAPI(cfg=cfg)

    boot_dump = json.dumps(api.get_bootstrap(), ensure_ascii=False)
    status_dump = json.dumps(api.get_status(), ensure_ascii=False)
    policy = read_runtime_policy(cfg, config_path=fake_cfg_file)

    for payload in (boot_dump, status_dump, json.dumps(policy, ensure_ascii=False)):
        assert "SUPER_SECRET_DO_NOT_LEAK" not in payload
        assert "PASSCODE_DO_NOT_LEAK" not in payload
        assert "oauth_client_secret" not in payload
        assert "approval_passcode" not in payload

    assert api.run_service_action("invalid_action")["ok"] is False
    assert quota_severity_color(15.0) == "#dc2626"
    assert quota_severity_color(40.0) == "#d97706"
    assert quota_severity_color(80.0) == "#16a34a"


def test_build_task_view_record_preserves_full_detail_text() -> None:
    """前端任务展示对象应完整保留 format_task_detail_text，不得截断 prompt。"""
    long_prompt = "开头-" + ("A" * 400) + "-结尾"
    rec = {
        "task_id": "agy_view_001",
        "status": "completed",
        "workspace": r"D:\work\project-alpha",
        "prompt": long_prompt,
        "response": "执行成功",
        "elapsed_sec": 12.3,
    }
    view = build_task_view_record(rec)
    assert view["detail_text"] == format_task_detail_text(rec)
    assert long_prompt in view["detail_text"]
    assert view["prompt_full"] == long_prompt


def test_main_tk_flag_and_webview_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """`--tk` 参数应直达原生 Tk；pywebview 启动异常时应自动平滑回退原生 Tk。"""
    calls: list[str] = []

    monkeypatch.setattr(monitor_ui, "_launch_tk_monitor", lambda: calls.append("tk"))
    monkeypatch.setattr(monitor_ui, "_launch_webview_monitor", lambda: calls.append("webview"))

    monitor_ui.main(["--tk"])
    assert calls == ["tk"]

    calls.clear()

    def _boom() -> None:
        calls.append("webview_fail")
        raise RuntimeError("simulated webview2 error")

    monkeypatch.setattr(monitor_ui, "_launch_webview_monitor", _boom)
    monitor_ui.main([])
    assert calls == ["webview_fail", "tk"]


def test_web_assets_exist_and_zero_port_uri() -> None:
    """前端三件套齐全，且本地 file:// URI 不会触发 pywebview 内置 HTTP 服务。"""
    assert (WEB_ASSETS_DIR / "index.html").is_file()
    assert (WEB_ASSETS_DIR / "styles.css").is_file()
    assert (WEB_ASSETS_DIR / "app.js").is_file()

    uri = WEB_INDEX_PATH.as_uri()
    assert uri.startswith("file:///")
    try:
        from webview.util import is_local_url

        # pywebview 仅在 is_local_url(url) 为 True 或 http_server=True 时启动本地 HTTP 端口
        assert is_local_url(uri) is False
    except ImportError:
        pass


def test_styles_css_spacing_scale_strictly_4px_whitelist() -> None:
    """styles.css 中全部 margin / padding / gap 像素值必须落在 4px 刻度白名单内。"""
    allowed_px = {0, 2, 4, 6, 8, 10, 12, 16, 20, 24, 32}
    css_text = (WEB_ASSETS_DIR / "styles.css").read_text(encoding="utf-8")
    css_no_comments = re.sub(r"/\*.*?\*/", "", css_text, flags=re.S)

    # 收集 CSS 变量映射（如 --space-12: 12px）
    var_map: dict[str, str] = {}
    for m in re.finditer(r"(--[a-zA-Z0-9_-]+)\s*:\s*([^;]+);", css_no_comments):
        var_map[m.group(1)] = m.group(2).strip()

    def _resolve_vars(val: str) -> str:
        return re.sub(r"var\((--[a-zA-Z0-9_-]+)\)", lambda mm: var_map.get(mm.group(1), mm.group(0)), val)

    prop_re = re.compile(
        r"\b(margin(?:-(?:top|right|bottom|left))?|padding(?:-(?:top|right|bottom|left))?|(?:row-|column-)?gap)\s*:\s*([^;{}]+);",
        flags=re.I,
    )
    violations: list[tuple[str, str, int]] = []
    for m in prop_re.finditer(css_no_comments):
        prop, raw_val = m.group(1), m.group(2).strip()
        resolved = _resolve_vars(raw_val)
        for px_m in re.finditer(r"(-?\d+(?:\.\d+)?)px\b", resolved):
            num = float(px_m.group(1))
            if not num.is_integer() or int(num) not in allowed_px:
                violations.append((prop, raw_val, int(num) if num.is_integer() else -1))

    assert violations == [], f"发现超出 4px 刻度白名单的间距声明: {violations}"


def test_popout_url_zero_port_and_panel_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    """游离窗口 URI 必须是零端口 file:// 协议，且支持弹出、复用、停靠归位与单任务详情查询。"""
    from agy_mcp_bridge.monitor_ui import build_popout_url

    for panel, tid in (("tasks", ""), ("logs", ""), ("detail", "agy_999")):
        uri = build_popout_url(panel, tid)
        assert uri.startswith("file:///")
        assert f"#panel={panel}" in uri
        try:
            from webview.util import is_local_url

            assert is_local_url(uri) is False
        except ImportError:
            pass

    # 模拟 pywebview 窗口与事件，验证弹出、关闭自动归位与手动停靠
    class _FakeEvent:
        def __init__(self) -> None:
            self._handlers: list[Any] = []

        def __iadd__(self, fn: Any) -> "_FakeEvent":
            self._handlers.append(fn)
            return self

        def fire(self) -> None:
            for fn in list(self._handlers):
                fn()

    class _FakeEvents:
        def __init__(self) -> None:
            self.shown = _FakeEvent()
            self.closed = _FakeEvent()

    class _FakeWindow:
        def __init__(self, title: str, url: str) -> None:
            self.title = title
            self.url = url
            self.events = _FakeEvents()
            self.destroyed = False
            self.evals: list[str] = []

        def destroy(self) -> None:
            self.destroyed = True
            self.events.closed.fire()

        def evaluate_js(self, code: str) -> None:
            self.evals.append(code)

        def set_title(self, title: str) -> None:
            self.title = title

    created_wins: list[_FakeWindow] = []

    class _FakeWebviewModule:
        @staticmethod
        def create_window(**kwargs: Any) -> _FakeWindow:
            w = _FakeWindow(kwargs["title"], kwargs["url"])
            created_wins.append(w)
            return w

    import sys

    monkeypatch.setitem(sys.modules, "webview", _FakeWebviewModule)
    monkeypatch.setattr(
        monitor_ui,
        "load_recent_tasks",
        lambda limit=200: [
            {
                "task_id": "agy_pop_1",
                "status": "completed",
                "workspace": r"D:\demo",
                "prompt": "完整提示词",
                "response": "执行完成",
            }
        ],
    )

    api = MonitorWebAPI(cfg=BridgeConfig())
    main_win = _FakeWindow("main", "file:///main")
    api._attach_window(main_win)

    # 未知面板拒绝
    assert api.popout_panel("unknown")["ok"] is False

    # 弹出 tasks 面板
    res = api.popout_panel("tasks")
    assert res["ok"] is True
    assert res["reused"] is False
    assert "tasks" in res["popouts"]
    assert len(created_wins) == 1
    assert created_wins[0].url.startswith("file:///")

    # 重复弹出直接复用已有窗口
    res2 = api.popout_panel("tasks")
    assert res2["ok"] is True
    assert res2["reused"] is True
    assert len(created_wins) == 1

    # 模拟用户关闭游离窗口 -> 自动停靠归位并通知主窗
    created_wins[0].events.closed.fire()
    assert api.get_popout_state()["popouts"] == []
    assert any("__agyOnPopoutStateChanged" in js for js in main_win.evals)

    # 弹出 logs 并主动 dock_panel("all") 归位
    assert api.popout_panel("logs")["ok"] is True
    dock_res = api.dock_panel("all")
    assert dock_res["ok"] is True
    assert dock_res["docked_count"] == 1
    assert api.get_popout_state()["popouts"] == []

    # 单任务详情只读接口
    detail_res = api.get_task_detail("agy_pop_1")
    assert detail_res["ok"] is True
    assert detail_res["task"]["task_id"] == "agy_pop_1"
    assert "完整提示词" in detail_res["task"]["detail_text"]


