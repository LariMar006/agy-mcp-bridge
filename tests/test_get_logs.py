"""只读监控日志拉取（read_monitored_log 与 agy_get_logs MCP 工具）单元测试。"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest
from mcp.server.auth.provider import AccessToken
from starlette.testclient import TestClient

from agy_mcp_bridge import security_audit, server
from agy_mcp_bridge.agy_runner import AgyTaskManager
from agy_mcp_bridge.config import BridgeConfig
from agy_mcp_bridge.oauth_provider import DEFAULT_SCOPES, LocalOAuthProvider, _hash_token
from agy_mcp_bridge.security_audit import (
    MAX_LOG_RETURN_CHARS,
    SecurityAuditLogger,
    read_monitored_log,
    redact_log_line,
)


def _parse_mcp_json_response(resp) -> dict:
    """兼容 Streamable HTTP 返回 application/json 或 text/event-stream 的响应解析。"""
    ctype = resp.headers.get("content-type", "")
    if "application/json" in ctype:
        return resp.json()
    for line in resp.text.splitlines():
        if line.startswith("data:"):
            payload = line[5:].strip()
            if payload:
                return json.loads(payload)
    raise AssertionError(f"无法解析 MCP 响应: status={resp.status_code}, body={resp.text[:300]}")


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "unknown",
        "config",
        "config.json",
        "security.log",
        "state/security.log",
        "../config.json",
        "..\\config.json",
        "security/../server",
        "C:/Windows/win.ini",
        "security\x00.log",
        "SECURITY",
        " security ",
        None,
        123,
    ],
)
def test_rejects_invalid_log_names_and_path_traversal(tmp_path: Path, bad_name: object) -> None:
    """非法日志名、带扩展名与任意路径穿越尝试必须被立即拒绝。"""
    (tmp_path / "security.log").write_text("ok\n", encoding="utf-8")
    with pytest.raises(ValueError):
        read_monitored_log(bad_name, state_dir=tmp_path)  # type: ignore[arg-type]


def test_missing_log_file_returns_gracefully(tmp_path: Path) -> None:
    """目标白名单日志文件尚不存在时优雅返回空结果而不崩溃。"""
    res = read_monitored_log("restart", lines=20, state_dir=tmp_path)
    assert res == {
        "log_name": "restart",
        "exists": False,
        "file_size_bytes": 0,
        "updated_at": None,
        "total_returned": 0,
        "truncated": False,
        "content": "",
    }
    assert "filter" not in res

    res_with_filter = read_monitored_log(
        "server", lines=10, contains="ERROR", state_dir=tmp_path
    )
    assert res_with_filter["exists"] is False
    assert res_with_filter["total_returned"] == 0
    assert res_with_filter["content"] == ""
    assert res_with_filter["filter"] == "ERROR"


def test_tail_read_lines_clamping_and_multibyte_utf8_chunks(tmp_path: Path) -> None:
    """验证 lines 1..200 限幅、分块跨多字节中文不断码及 3 个白名单文件可读。"""
    sec_file = tmp_path / "security.log"
    lines_data = [f"第{i:03d}行-日志内容-测试中文UTF8-{i}" for i in range(1, 251)]
    sec_file.write_text("\r\n".join(lines_data) + "\r\n", encoding="utf-8")

    # 正常尾读（故意设极小 chunk_size=7 强制切穿 UTF-8 中文多字节与 CRLF）
    tail5 = read_monitored_log("security", lines=5, state_dir=tmp_path, chunk_size=7)
    assert tail5["log_name"] == "security"
    assert tail5["exists"] is True
    assert tail5["file_size_bytes"] == sec_file.stat().st_size
    assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+08:00$", str(tail5["updated_at"]))
    assert tail5["total_returned"] == 5
    assert tail5["truncated"] is False
    assert "filter" not in tail5
    assert tail5["content"].splitlines() == lines_data[-5:]
    assert "\ufffd" not in tail5["content"]

    # 下限限幅到 1
    low0 = read_monitored_log("security", lines=0, state_dir=tmp_path)
    assert low0["total_returned"] == 1
    assert low0["content"] == lines_data[-1]

    low_neg = read_monitored_log("security", lines=-99, state_dir=tmp_path)
    assert low_neg["total_returned"] == 1
    assert low_neg["content"] == lines_data[-1]

    # 上限限幅到 200
    high = read_monitored_log("security", lines=999, state_dir=tmp_path)
    assert high["total_returned"] == 200
    assert high["content"].splitlines() == lines_data[-200:]

    # 其余两个白名单日志（server / restart）均可正常读取
    (tmp_path / "server.log").write_text("INFO: server started\n", encoding="utf-8")
    (tmp_path / "restart.log").write_text("restart ok\n", encoding="utf-8")
    assert read_monitored_log("server", state_dir=tmp_path)["content"] == "INFO: server started"
    assert read_monitored_log("restart", state_dir=tmp_path)["content"] == "restart ok"


def test_contains_case_insensitive_filter_and_2000_line_scan_window(tmp_path: Path) -> None:
    """验证 contains 大小写不敏感过滤，且有过滤时从尾部最多向上扫描 2000 行。"""
    srv_file = tmp_path / "server.log"
    all_lines = [f"line-{i:04d} normal info" for i in range(1, 2501)]
    # 第 100 行在尾部 2000 行扫描窗口之外（2500 - 2000 = 500）
    all_lines[99] = "line-0100 TARGET_EVENT too_old"
    # 第 1200 行在尾部 2000 行扫描窗口之内，大小写混合
    all_lines[1199] = "line-1200 Target_Event mid_hit"
    # 第 2495 行在最新尾部，全小写
    all_lines[2494] = "line-2495 target_event latest_hit"
    srv_file.write_text("\n".join(all_lines) + "\n", encoding="utf-8")

    res = read_monitored_log(
        "server", lines=10, contains="TARGET_EVENT", state_dir=tmp_path
    )
    assert res["exists"] is True
    assert res["filter"] == "TARGET_EVENT"
    assert res["total_returned"] == 2
    assert res["truncated"] is False
    assert res["content"].splitlines() == [
        "line-1200 Target_Event mid_hit",
        "line-2495 target_event latest_hit",
    ]


def test_truncation_at_30000_chars_from_head_and_single_huge_line(tmp_path: Path) -> None:
    """超出 30,000 字符上限时从头部裁剪较旧行并标记 truncated=True，单行超长亦不越界。"""
    srv_file = tmp_path / "server.log"
    # 写入 80 行，每行约 500 字符，总计 ~40,000 字符 > 30,000
    long_lines = [f"L{i:03d}-" + ("A" * 495) for i in range(1, 81)]
    srv_file.write_text("\n".join(long_lines) + "\n", encoding="utf-8")

    res = read_monitored_log("server", lines=80, state_dir=tmp_path)
    assert res["exists"] is True
    assert res["truncated"] is True
    assert len(res["content"]) <= MAX_LOG_RETURN_CHARS
    returned_lines = res["content"].splitlines()
    assert res["total_returned"] == len(returned_lines)
    assert res["total_returned"] < 80
    # 必须保留最新行、丢弃头部较旧行
    assert returned_lines[-1] == long_lines[-1]
    assert returned_lines[0] != long_lines[0]

    # 单行本身超过 30,000 字符时，裁剪至上限且不返回空串
    rst_file = tmp_path / "restart.log"
    huge_line = "HEAD-" + ("X" * (MAX_LOG_RETURN_CHARS + 500)) + "-TAIL"
    rst_file.write_text(huge_line + "\n", encoding="utf-8")

    res_huge = read_monitored_log("restart", lines=5, state_dir=tmp_path)
    assert res_huge["truncated"] is True
    assert res_huge["total_returned"] == 1
    assert len(res_huge["content"]) == MAX_LOG_RETURN_CHARS
    assert res_huge["content"].endswith("-TAIL")


def test_redaction_all_secret_patterns_and_no_filter_side_channel(tmp_path: Path) -> None:
    """兜底脱敏必须覆盖 agy_at_/agy_rt_/sha256:/Bearer/client_secret/approval_passcode 且防过滤侧信道。"""
    sample_lines = [
        "issued access=agy_at_SecretAccess_12345-xyz refresh=agy_rt_SecretRefresh_67890-abc",
        "stored hash=sha256:0123456789abcdef0123456789abcdef01234567",
        "header Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret_payload.sig123",
        "form client_secret=plain_secret_987&approval_passcode=MyPass1234&state=ok",
        'json {"oauth_client_secret": "json_secret_555", "approval_passcode": "JsonPass666"}',
        "kv approval_passcode='quoted_pass_777', client_secret: colon_secret_888",
        '2026-12-21T23:00:00+08:00 event=oauth_approve_failed ip=1.2.3.4 reason="invalid_client_secret"',
    ]
    (tmp_path / "security.log").write_text("\n".join(sample_lines) + "\n", encoding="utf-8")

    res = read_monitored_log("security", lines=20, state_dir=tmp_path)
    content = res["content"]
    assert res["total_returned"] == len(sample_lines)

    # 任何原始敏感片段都不得出现
    for leaked in (
        "SecretAccess_12345",
        "SecretRefresh_67890",
        "0123456789abcdef0123456789abcdef",
        "eyJhbGciOiJIUzI1NiJ9",
        "secret_payload",
        "plain_secret_987",
        "MyPass1234",
        "json_secret_555",
        "JsonPass666",
        "quoted_pass_777",
        "colon_secret_888",
    ):
        assert leaked not in content

    # 必须替换为 <REDACTED> 且不误伤普通 reason 字段
    assert content.count("<REDACTED>") >= 9
    assert "Bearer <REDACTED>" in content
    assert 'reason="invalid_client_secret"' in content
    # 脱敏幂等性验证
    assert redact_log_line(content) == content

    # 脱敏后执行过滤：无法用原密文子串探测到命中行
    probe = read_monitored_log(
        "security", lines=20, contains="SecretAccess_12345", state_dir=tmp_path
    )
    assert probe["total_returned"] == 0
    assert probe["content"] == ""


def test_mcp_agy_get_logs_tool_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """验证 agy_get_logs 已注册到 MCPServer、instructions 已更新且可通过 /mcp 异步调用。"""
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "security.log").write_text(
        "2026-12-21T23:05:00+08:00 event=probe_blocked status=404 token=agy_at_SHOULD_HIDE_999\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(security_audit, "STATE_DIR", state_dir)

    ws = tmp_path / "ws"
    ws.mkdir()
    cfg = BridgeConfig(
        default_workspace=str(ws),
        allowed_roots=[str(ws)],
        enable_dcr=False,
    )
    audit = SecurityAuditLogger(log_path=state_dir / "audit_test.log", mirror_to_server_log=False)
    limiter = server.InMemoryRateLimiter()
    provider = LocalOAuthProvider(
        cfg,
        store_path=tmp_path / "oauth_store.json",
        on_auth_failure=limiter.record_auth_failure,
        on_auth_success=limiter.clear_auth_failures,
        audit_logger=audit,
    )
    # 注入一个仅用于当前离线隔离测试的访问令牌
    test_token = "test_mcp_access_token_only"
    tok_hash = _hash_token(test_token)
    provider._access_tokens[tok_hash] = AccessToken(
        token=tok_hash,
        client_id=cfg.oauth_client_id,
        scopes=list(DEFAULT_SCOPES),
        expires_at=int(time.time()) + 600,
    )
    runner = AgyTaskManager(cfg, tasks_path=tmp_path / "tasks.json")
    app = server.create_app(
        cfg,
        provider=provider,
        runner=runner,
        rate_limiter=limiter,
        audit_logger=audit,
    )

    headers = {
        "Authorization": f"Bearer {test_token}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }

    try:
        with TestClient(
            app,
            base_url="http://127.0.0.1:8765",
            client=("127.0.0.1", 51234),
        ) as tc:
            # 1. initialize 检查 instructions 已包含 agy_get_logs 说明
            init_resp = tc.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "pytest", "version": "1.0"},
                    },
                },
            )
            assert init_resp.status_code == 200
            init_data = _parse_mcp_json_response(init_resp)
            assert "agy_get_logs" in init_data["result"].get("instructions", "")

            # 2. tools/list 确认 agy_get_logs 已注册
            list_resp = tc.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert list_resp.status_code == 200
            tools_data = _parse_mcp_json_response(list_resp)
            tool_names = [t["name"] for t in tools_data["result"]["tools"]]
            assert "agy_get_logs" in tool_names

            # 3. tools/call 正常调用 agy_get_logs 并验证脱敏结果
            call_resp = tc.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "agy_get_logs",
                        "arguments": {"log_name": "security", "lines": 10},
                    },
                },
            )
            assert call_resp.status_code == 200
            call_data = _parse_mcp_json_response(call_resp)
            result_obj = call_data["result"]
            assert not result_obj.get("isError", False)
            structured = result_obj.get("structuredContent") or json.loads(
                result_obj["content"][0]["text"]
            )
            assert structured["log_name"] == "security"
            assert structured["exists"] is True
            assert structured["total_returned"] == 1
            assert "SHOULD_HIDE_999" not in structured["content"]
            assert "<REDACTED>" in structured["content"]

            # 4. tools/call 传入非法路径穿越参数应返回明确工具错误
            bad_resp = tc.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "agy_get_logs",
                        "arguments": {"log_name": "../config.json"},
                    },
                },
            )
            assert bad_resp.status_code == 200
            bad_data = _parse_mcp_json_response(bad_resp)
            assert bad_data["result"].get("isError") is True
    finally:
        runner.shutdown()
        audit.close()
