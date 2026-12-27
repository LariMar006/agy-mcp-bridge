"""server ASGI 中间件（/health 回环限制、OAuth 限流）与 restart_worker / agy_restart(dry_run) 测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from agy_mcp_bridge import restart_worker, server
from agy_mcp_bridge.agy_runner import AgyTaskManager
from agy_mcp_bridge.config import BridgeConfig
from agy_mcp_bridge.oauth_provider import LocalOAuthProvider
from agy_mcp_bridge.security_audit import SecurityAuditLogger


def _build_isolated_app(tmp_path: Path, **cfg_overrides: object) -> tuple[object, SecurityAuditLogger, AgyTaskManager]:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    cfg = BridgeConfig(
        default_workspace=str(ws),
        allowed_roots=[str(ws)],
        enable_dcr=False,
        oauth_rate_limit_per_min=3,
        oauth_fail_lockout_sec=60,
        **cfg_overrides,
    )
    audit = SecurityAuditLogger(log_path=tmp_path / "security.log", mirror_to_server_log=False)
    limiter = server.InMemoryRateLimiter(
        max_requests_per_min=cfg.oauth_rate_limit_per_min,
        fail_lockout_sec=cfg.oauth_fail_lockout_sec,
    )
    provider = LocalOAuthProvider(
        cfg,
        store_path=tmp_path / "oauth_store.json",
        on_auth_failure=limiter.record_auth_failure,
        on_auth_success=limiter.clear_auth_failures,
        audit_logger=audit,
    )
    runner = AgyTaskManager(cfg, tasks_path=tmp_path / "tasks.json")
    app = server.create_app(
        cfg,
        provider=provider,
        runner=runner,
        rate_limiter=limiter,
        audit_logger=audit,
    )
    return app, audit, runner


def test_health_loopback_only_and_oauth_rate_limit(tmp_path: Path) -> None:
    """/health 仅放行本机无代理头直连；敏感 OAuth 端点触发限流返回 429 并写入审计日志。"""
    app, audit, runner = _build_isolated_app(tmp_path)
    try:
        with TestClient(app, client=("127.0.0.1", 51234)) as tc:
            # 1. 本机回环直连返回 200 ok
            ok = tc.get("/health")
            assert ok.status_code == 200
            assert ok.json() == {"status": "ok", "service": "agy-mcp-bridge"}

            # 2. 携带代理转发头伪装成公网反代访问 /health 应返回 404 隐身
            proxied = tc.get("/health", headers={"X-Forwarded-For": "203.0.113.5"})
            assert proxied.status_code == 404

            # 3. 敏感 OAuth 端点限流（上限 3 次/分钟）
            for _ in range(3):
                r = tc.post("/register", json={})
                assert r.status_code != 429
            blocked = tc.post("/register", json={})
            assert blocked.status_code == 429
            assert blocked.json()["error"] == "too_many_requests"
            assert "Retry-After" in blocked.headers

            # /health 不应受 OAuth 限流影响
            assert tc.get("/health").status_code == 200

        audit_text = (tmp_path / "security.log").read_text(encoding="utf-8")
        assert "event=health_probe_blocked" in audit_text
        assert "event=oauth_rate_limited" in audit_text
    finally:
        runner.shutdown()
        audit.close()

    # 非回环直连访问 /health 应返回 404（StreamableHTTPSessionManager 每个实例只能启动一次）
    remote_dir = tmp_path / "remote"
    remote_dir.mkdir()
    remote_app, remote_audit, remote_runner = _build_isolated_app(remote_dir)
    try:
        with TestClient(remote_app, client=("100.64.0.8", 51234)) as remote_tc:
            assert remote_tc.get("/health").status_code == 404
    finally:
        remote_runner.shutdown()
        remote_audit.close()


def test_schedule_bridge_restart_dry_run_ok_and_syntax_abort(tmp_path: Path) -> None:
    """agy_restart(dry_run=True) 应校验 8 模块 py_compile（含 readonly_tools.py）且不派发进程；语法错误时必须中止。"""
    project_root = Path(__file__).resolve().parent.parent
    tmp_cfg = tmp_path / "config.json"
    tmp_cfg.write_text(json.dumps({"host": "127.0.0.1", "port": 8765}), encoding="utf-8")
    audit = SecurityAuditLogger(log_path=tmp_path / "security.log", mirror_to_server_log=False)

    try:
        res = server.schedule_bridge_restart(
            delay_sec=3,
            dry_run=True,
            base_dir=project_root,
            config_path=tmp_cfg,
            audit_logger=audit,
        )
        assert res["status"] == "dry_run_ok"
        assert res["dry_run"] is True
        assert res["worker_pid"] is None
        assert len(res["checked_modules"]) == 8
        assert "readonly_tools.py" in res["checked_modules"]

        # 构造带语法错误的隔离副本，验证前置防砖检查中止
        broken_dir = tmp_path / "broken_bridge"
        broken_dir.mkdir()
        (broken_dir / "config.json").write_text(json.dumps({"port": 8765}), encoding="utf-8")
        for mod in server.RESTART_CORE_MODULES:
            content = "def broken(:\n" if mod == "server.py" else "x = 1\n"
            (broken_dir / mod).write_text(content, encoding="utf-8")

        aborted = server.schedule_bridge_restart(
            delay_sec=2,
            dry_run=True,
            base_dir=broken_dir,
            audit_logger=audit,
        )
        assert aborted["status"] == "aborted"
        assert "py_compile" in aborted["reason"]
    finally:
        audit.close()


def test_restart_worker_dry_run_and_non_python_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """restart_worker DryRun 不杀进程；遇到非 Python 占端口时拒绝误杀并返回码 2。"""
    assert restart_worker._is_python_image("python.exe") is True
    assert restart_worker._is_python_image("pythonw.exe") is True
    assert restart_worker._is_python_image("node.exe") is False
    assert restart_worker._is_python_image(None) is False

    log_path = tmp_path / "restart.log"
    monkeypatch.setattr(restart_worker, "_check_local_health", lambda port, timeout_sec=1.5: (True, "HTTP 200 ok"))
    monkeypatch.setattr(restart_worker, "_find_listening_pids", lambda port: [12345])

    rc = restart_worker.run_restart(
        delay_sec=0.0,
        port=8765,
        target_pid=0,
        log_path=log_path,
        dry_run=True,
    )
    assert rc == 0
    assert "DryRun 检查完成" in log_path.read_text(encoding="utf-8")

    # 非 Python 进程占用端口必须中止并严禁调用 _terminate_pid
    killed: list[int] = []
    monkeypatch.setattr(restart_worker, "_get_process_image_name", lambda pid: "nginx.exe")
    monkeypatch.setattr(restart_worker, "_terminate_pid", lambda pid, lp, no_tree_pids=None: killed.append(pid))

    rc_non_py = restart_worker.run_restart(
        delay_sec=0.0,
        port=8765,
        target_pid=0,
        log_path=log_path,
        dry_run=False,
    )
    assert rc_non_py == 2
    assert killed == []
