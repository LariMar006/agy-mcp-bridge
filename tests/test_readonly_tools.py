"""纯 Python 只读代码审查通道（readonly_tools 与 MCP 工具）单元测试与端到端测试。"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
from mcp.server.auth.provider import AccessToken
from starlette.testclient import TestClient

from agy_mcp_bridge import readonly_tools, server
from agy_mcp_bridge.agy_runner import AgyTaskManager
from agy_mcp_bridge.config import BridgeConfig
from agy_mcp_bridge.oauth_provider import DEFAULT_SCOPES, LocalOAuthProvider, _hash_token
from agy_mcp_bridge.readonly_tools import (
    GIT_TIMEOUT_SEC,
    HARD_MAX_CHARS,
    git_readonly,
    is_sensitive_filename,
    list_files,
    read_file_lines,
    redact_sensitive_text,
)
from agy_mcp_bridge.security_audit import SecurityAuditLogger


def _parse_mcp_json_response(resp: Any) -> dict[str, Any]:
    """兼容 Streamable HTTP 返回 application/json 或 text/event-stream 的响应解析。"""
    ctype = resp.headers.get("content-type", "")
    if "application/json" in ctype:
        return resp.json()
    for line in resp.text.splitlines():
        if line.startswith("data:"):
            payload = line[5:].strip()
            if payload:
                return json.loads(payload)
    raise AssertionError(
        f"无法解析 MCP 响应: status={resp.status_code}, body={resp.text[:300]}"
    )


def _run_git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """在测试临时仓库中执行 git 命令。"""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )


def _init_git_repo(repo_dir: Path) -> None:
    """初始化带本地提交者配置的隔离 git 仓库。"""
    repo_dir.mkdir(parents=True, exist_ok=True)
    _run_git(repo_dir, "init")
    _run_git(repo_dir, "config", "user.name", "Pytest Reviewer")
    _run_git(repo_dir, "config", "user.email", "reviewer@example.com")


def test_allowed_roots_allow_and_deny_with_audit(tmp_path: Path) -> None:
    """allowed_roots 仅放行白名单目录及子路径，越界访问必须拒绝并写入安全审计日志。"""
    allowed = tmp_path / "allowed"
    sub = allowed / "src"
    outside = tmp_path / "outside"
    bridge = tmp_path / "bridge_self"
    for d in (sub, outside, bridge):
        d.mkdir(parents=True)

    ok_file = sub / "hello.py"
    ok_file.write_text("print('hi')\n", encoding="utf-8")
    outside_file = outside / "secret_note.py"
    outside_file.write_text("x = 1\n", encoding="utf-8")
    outside_plain = outside / "plain.py"
    outside_plain.write_text("x = 2\n", encoding="utf-8")

    audit_path = tmp_path / "security.log"
    audit = SecurityAuditLogger(log_path=audit_path, mirror_to_server_log=False)
    cfg = BridgeConfig(
        default_workspace=str(allowed),
        allowed_roots=[str(allowed)],
        block_self_dir=True,
    )

    try:
        listed = list_files(cfg, str(allowed), bridge_root=bridge, audit_logger=audit)
        paths = [item["path"] for item in listed["entries"]]
        assert "src" in paths
        assert "src/hello.py" in paths

        read_ok = read_file_lines(
            cfg, str(ok_file), bridge_root=bridge, audit_logger=audit
        )
        assert read_ok["total_lines"] == 1
        assert "1: print('hi')" in read_ok["content"]

        with pytest.raises(ValueError, match="allowed_roots"):
            list_files(cfg, str(outside), bridge_root=bridge, audit_logger=audit)

        with pytest.raises(ValueError, match="allowed_roots"):
            read_file_lines(
                cfg, str(outside_plain), bridge_root=bridge, audit_logger=audit
            )

        with pytest.raises(ValueError, match="allowed_roots"):
            git_readonly(cfg, str(outside), bridge_root=bridge, audit_logger=audit)
    finally:
        audit.close()

    audit_text = audit_path.read_text(encoding="utf-8")
    assert "event=readonly_path_blocked" in audit_text
    assert "outside_allowed_roots" in audit_text


def test_block_self_dir_rejects_bridge_self_children_and_parents(tmp_path: Path) -> None:
    """block_self_dir=True 时即使 allowed_roots=['*']，也绝不允许访问桥接自身目录、内部文件或父目录。"""
    outer = tmp_path / "outer"
    bridge = outer / "agy-mcp-bridge"
    bridge_sub = bridge / "state"
    sibling = outer / "agy-mcp-bridge-sibling"
    for d in (bridge_sub, sibling):
        d.mkdir(parents=True)

    (bridge / "server.py").write_text("# bridge server\n", encoding="utf-8")
    (bridge / "config.json").write_text('{"port": 8765}\n', encoding="utf-8")
    (sibling / "ok.py").write_text("ok = True\n", encoding="utf-8")

    audit_path = tmp_path / "security.log"
    audit = SecurityAuditLogger(log_path=audit_path, mirror_to_server_log=False)
    cfg = BridgeConfig(
        default_workspace=str(sibling),
        allowed_roots=["*"],
        block_self_dir=True,
    )

    try:
        for forbidden_dir in (bridge, bridge_sub, outer, tmp_path):
            with pytest.raises(ValueError, match="黑名单"):
                list_files(
                    cfg, str(forbidden_dir), bridge_root=bridge, audit_logger=audit
                )
            with pytest.raises(ValueError, match="黑名单"):
                git_readonly(
                    cfg, str(forbidden_dir), bridge_root=bridge, audit_logger=audit
                )

        for forbidden_file in (bridge / "server.py", bridge / "config.json"):
            with pytest.raises(ValueError, match="黑名单"):
                read_file_lines(
                    cfg, str(forbidden_file), bridge_root=bridge, audit_logger=audit
                )

        # 同前缀兄弟目录不受影响
        res = read_file_lines(
            cfg, str(sibling / "ok.py"), bridge_root=bridge, audit_logger=audit
        )
        assert "ok = True" in res["content"]
    finally:
        audit.close()

    audit_text = audit_path.read_text(encoding="utf-8")
    assert "block_self_dir" in audit_text


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        r"\\evil-server\share\file.py",
        "//evil-server/share/file.py",
        r"\\?\C:\Windows\win.ini",
        r"\\.\PhysicalDrive0",
        "../outside.py",
        r"..\outside.py",
        "subdir/../../outside.py",
        r"C:\allowed\..\outside.py",
        "C:relative_drive.py",
        r"C:\allowed\file.py:secret_stream",
        "file.py\x00.txt",
    ],
)
def test_rejects_path_traversal_unc_and_ads(tmp_path: Path, bad_path: str) -> None:
    """路径穿越、UNC 共享路径、设备路径、NTFS ADS 与非法控制字符必须一律拒绝并记审计日志。"""
    allowed = tmp_path / "allowed"
    bridge = tmp_path / "bridge"
    allowed.mkdir()
    bridge.mkdir()

    audit_path = tmp_path / "security.log"
    audit = SecurityAuditLogger(log_path=audit_path, mirror_to_server_log=False)
    cfg = BridgeConfig(
        default_workspace=str(allowed),
        allowed_roots=[str(allowed)],
        block_self_dir=True,
    )

    try:
        with pytest.raises(ValueError):
            read_file_lines(cfg, bad_path, bridge_root=bridge, audit_logger=audit)
    finally:
        audit.close()

    audit_text = audit_path.read_text(encoding="utf-8")
    assert "event=readonly_path_blocked" in audit_text


def test_symlink_and_junction_escape_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """指向白名单外目录、桥接目录或敏感文件的符号链接/联接必须被 os.path.realpath 校验拦截。"""
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    bridge = tmp_path / "bridge"
    for d in (allowed, outside, bridge):
        d.mkdir()

    outside_file = outside / "leak.py"
    outside_file.write_text("SECRET = 1\n", encoding="utf-8")
    env_file = allowed / ".env"
    env_file.write_text("API_KEY=123\n", encoding="utf-8")
    innocent_link = allowed / "normal_link.py"
    innocent_link.write_text("placeholder\n", encoding="utf-8")

    audit_path = tmp_path / "security.log"
    audit = SecurityAuditLogger(log_path=audit_path, mirror_to_server_log=False)
    cfg = BridgeConfig(
        default_workspace=str(allowed),
        allowed_roots=[str(allowed)],
        block_self_dir=True,
    )

    try:
        # 1. Windows 无管理员权限也能直接创建目录 Junction，真实测试 os.path.realpath 解析拦截
        junction_dir = allowed / "escape_junction"
        if os.name == "nt":
            mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction_dir), str(outside)],
                capture_output=True,
                text=True,
                check=False,
            )
            if mk.returncode == 0:
                with pytest.raises(ValueError, match="allowed_roots"):
                    list_files(
                        cfg, str(junction_dir), bridge_root=bridge, audit_logger=audit
                    )
                with pytest.raises(ValueError, match="allowed_roots"):
                    read_file_lines(
                        cfg,
                        str(junction_dir / "leak.py"),
                        bridge_root=bridge,
                        audit_logger=audit,
                    )
                # 列举 allowed 时必须跳过指向白名单外的联接目录，绝不泄露 outside 内容
                listed = list_files(
                    cfg, str(allowed), bridge_root=bridge, audit_logger=audit
                )
                assert all(
                    not item["path"].startswith("escape_junction")
                    for item in listed["entries"]
                )

        # 2. 确定性模拟符号链接跳转到白名单外文件、桥接目录与敏感文件名
        orig_realpath = os.path.realpath

        def fake_realpath_outside(p: Any, *, strict: bool = False) -> str:
            if os.path.normcase(str(p)) == os.path.normcase(str(innocent_link)):
                return orig_realpath(str(outside_file), strict=strict)
            return orig_realpath(p, strict=strict)

        monkeypatch.setattr(os.path, "realpath", fake_realpath_outside)
        with pytest.raises(ValueError, match="allowed_roots"):
            read_file_lines(
                cfg, str(innocent_link), bridge_root=bridge, audit_logger=audit
            )

        def fake_realpath_env(p: Any, *, strict: bool = False) -> str:
            if os.path.normcase(str(p)) == os.path.normcase(str(innocent_link)):
                return orig_realpath(str(env_file), strict=strict)
            return orig_realpath(p, strict=strict)

        monkeypatch.setattr(os.path, "realpath", fake_realpath_env)
        with pytest.raises(ValueError, match="敏感文件"):
            read_file_lines(
                cfg, str(innocent_link), bridge_root=bridge, audit_logger=audit
            )
    finally:
        audit.close()


@pytest.mark.parametrize(
    "sensitive_name",
    [
        ".env",
        ".env.local",
        ".env.production",
        "server.pem",
        "private.key",
        "client_secret.json",
        "my_SECRETS.yaml",
        "access_token.txt",
        "oauth_store.json",
        "id_rsa",
        "id_rsa.pub",
        "id_ed25519",
        "credentials.json",
        ".netrc",
    ],
)
def test_sensitive_filenames_rejected_in_read_and_skipped_in_list(
    tmp_path: Path, sensitive_name: str
) -> None:
    """所有敏感文件名在 read_file 中必须拒绝并记审计，在 list_files 中必须隐藏。"""
    allowed = tmp_path / "allowed"
    bridge = tmp_path / "bridge"
    allowed.mkdir()
    bridge.mkdir()

    target = allowed / sensitive_name
    target.write_text("TOP_SECRET=123456\n", encoding="utf-8")
    (allowed / "main.py").write_text("print('safe')\n", encoding="utf-8")

    assert is_sensitive_filename(sensitive_name) is True
    assert is_sensitive_filename("main.py") is False

    audit_path = tmp_path / "security.log"
    audit = SecurityAuditLogger(log_path=audit_path, mirror_to_server_log=False)
    cfg = BridgeConfig(
        default_workspace=str(allowed),
        allowed_roots=[str(allowed)],
        block_self_dir=True,
    )

    try:
        with pytest.raises(ValueError, match="敏感文件"):
            read_file_lines(cfg, str(target), bridge_root=bridge, audit_logger=audit)

        listed = list_files(cfg, str(allowed), bridge_root=bridge, audit_logger=audit)
        returned_paths = [e["path"] for e in listed["entries"]]
        assert sensitive_name not in returned_paths
        assert "main.py" in returned_paths
        assert listed["skipped_sensitive"] >= 1
    finally:
        audit.close()

    assert "event=readonly_sensitive_file_blocked" in audit_path.read_text(encoding="utf-8")


def test_binary_files_rejected_and_utf8_text_allowed(tmp_path: Path) -> None:
    """二进制扩展名、含空字节或不可解字节流必须拒绝；正常 UTF-8 中文源码放行。"""
    allowed = tmp_path / "allowed"
    bridge = tmp_path / "bridge"
    allowed.mkdir()
    bridge.mkdir()

    png_file = allowed / "logo.png"
    png_file.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")

    null_txt = allowed / "disguised.txt"
    null_txt.write_bytes(b"hello\x00world\x01\x02")

    raw_bin = allowed / "blob.log"
    raw_bin.write_bytes(bytes(range(1, 32)) * 20)

    utf8_src = allowed / "chinese.py"
    utf8_src.write_text("# 中文注释验证\nname = '鲁班猫'\n", encoding="utf-8")

    audit_path = tmp_path / "security.log"
    audit = SecurityAuditLogger(log_path=audit_path, mirror_to_server_log=False)
    cfg = BridgeConfig(
        default_workspace=str(allowed),
        allowed_roots=[str(allowed)],
        block_self_dir=True,
    )

    try:
        for bad in (png_file, null_txt, raw_bin):
            with pytest.raises(ValueError, match="二进制"):
                read_file_lines(cfg, str(bad), bridge_root=bridge, audit_logger=audit)

        ok = read_file_lines(cfg, str(utf8_src), bridge_root=bridge, audit_logger=audit)
        assert ok["total_lines"] == 2
        assert "1: # 中文注释验证" in ok["content"]
        assert "2: name = '鲁班猫'" in ok["content"]
    finally:
        audit.close()

    assert "event=readonly_binary_blocked" in audit_path.read_text(encoding="utf-8")


def test_list_files_skip_dirs_pattern_and_max_entries(tmp_path: Path) -> None:
    """list_files 默认跳过 .git/build/__pycache__/node_modules，支持 pattern 过滤与 max_entries 截断。"""
    allowed = tmp_path / "proj"
    bridge = tmp_path / "bridge"
    bridge.mkdir()
    for d in (
        allowed / ".git",
        allowed / "build",
        allowed / "__pycache__",
        allowed / "node_modules" / "pkg",
        allowed / "src",
        allowed / "docs",
    ):
        d.mkdir(parents=True)

    (allowed / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (allowed / "build" / "out.o").write_text("obj\n", encoding="utf-8")
    (allowed / "__pycache__" / "a.pyc").write_bytes(b"\x00\x01")
    (allowed / "node_modules" / "pkg" / "index.js").write_text("1\n", encoding="utf-8")
    (allowed / "src" / "a.py").write_text("a = 1\n", encoding="utf-8")
    (allowed / "src" / "b.py").write_text("b = 22\n", encoding="utf-8")
    (allowed / "docs" / "readme.md").write_text("# doc\n", encoding="utf-8")

    cfg = BridgeConfig(
        default_workspace=str(allowed),
        allowed_roots=[str(allowed)],
        block_self_dir=True,
    )

    full = list_files(cfg, str(allowed), bridge_root=bridge)
    names = [e["path"] for e in full["entries"]]
    for skipped in (".git", "build", "__pycache__", "node_modules"):
        assert all(not p.startswith(skipped) for p in names)
    assert "src/a.py" in names
    assert "docs/readme.md" in names
    file_entry = next(e for e in full["entries"] if e["path"] == "src/b.py")
    assert file_entry["type"] == "file"
    assert file_entry["size_bytes"] == (allowed / "src" / "b.py").stat().st_size

    py_only = list_files(cfg, str(allowed), pattern="*.py", bridge_root=bridge)
    assert [e["path"] for e in py_only["entries"]] == ["src/a.py", "src/b.py"]
    assert py_only["truncated"] is False

    capped = list_files(cfg, str(allowed), max_entries=2, bridge_root=bridge)
    assert capped["total_returned"] == 2
    assert capped["truncated"] is True


def test_read_file_line_slicing_truncation_and_redaction(tmp_path: Path) -> None:
    """验证 1-indexed 行切片、has_more、max_chars 截断与敏感凭据兜底脱敏。"""
    allowed = tmp_path / "allowed"
    bridge = tmp_path / "bridge"
    allowed.mkdir()
    bridge.mkdir()

    src = allowed / "sample.py"
    lines = [f"line_{i:03d} = '{'x' * 30}'" for i in range(1, 31)]
    lines[4] = "AUTH = 'Bearer eyJhbGciOiJIUzI1NiJ9.payload123.sig456'"
    lines[5] = "TOK = 'agy_at_RealTokenLeak_99999'"
    lines[6] = "GH = 'ghp_1234567890abcdefghij1234567890abcd'"
    src.write_text("\n".join(lines) + "\n", encoding="utf-8")

    cfg = BridgeConfig(
        default_workspace=str(allowed),
        allowed_roots=[str(allowed)],
        block_self_dir=True,
    )

    # 1. 行区间切片与脱敏
    part = read_file_lines(
        cfg, str(src), start_line=5, end_line=10, max_chars=30000, bridge_root=bridge
    )
    assert part["start_line"] == 5
    assert part["end_line"] == 10
    assert part["total_lines"] == 30
    assert part["has_more"] is True
    assert part["truncated"] is False
    assert "RealTokenLeak_99999" not in part["content"]
    assert "payload123" not in part["content"]
    assert "ghp_1234567890" not in part["content"]
    assert part["content"].count("<REDACTED>") >= 3
    assert part["content"].startswith("5: AUTH = 'Bearer <REDACTED>'")

    # 2. 读到文件末尾时 has_more 应为 False
    tail = read_file_lines(
        cfg, str(src), start_line=25, end_line=50, bridge_root=bridge
    )
    assert tail["end_line"] == 30
    assert tail["has_more"] is False
    assert tail["truncated"] is False

    # 3. max_chars 截断保护
    short = read_file_lines(
        cfg, str(src), start_line=1, end_line=30, max_chars=120, bridge_root=bridge
    )
    assert short["truncated"] is True
    assert short["has_more"] is True
    assert len(short["content"]) <= 120
    assert short["end_line"] < 30

    # 4. 超出总行数优雅返回空串
    beyond = read_file_lines(
        cfg, str(src), start_line=100, end_line=120, bridge_root=bridge
    )
    assert beyond["content"] == ""
    assert beyond["has_more"] is False

    # 5. PEM 私钥块多行脱敏
    pem_sample = (
        "before\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA1234567890\n"
        "-----END RSA PRIVATE KEY-----\n"
        "after\n"
    )
    redacted_pem = redact_sensitive_text(pem_sample)
    assert "MIIEowIBAAKCAQEA1234567890" not in redacted_pem
    assert "<REDACTED>" in redacted_pem


def test_git_readonly_valid_actions_offset_and_security_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """验证 git status/diff(staged+path)/log(<=15条)/offset 分片，及非法 action 与 `-` 参数注入拦截。"""
    repo = tmp_path / "repo"
    bridge = tmp_path / "bridge"
    bridge.mkdir()
    _init_git_repo(repo)

    src_dir = repo / "src"
    src_dir.mkdir()
    app_file = src_dir / "app.py"
    other_file = src_dir / "other.py"

    # 制造 18 条提交，验证 log 限幅为最近 15 条
    for idx in range(1, 19):
        app_file.write_text(f"version = {idx}\n", encoding="utf-8")
        if idx == 1:
            other_file.write_text("other = 1\n", encoding="utf-8")
        _run_git(repo, "add", ".")
        _run_git(repo, "commit", "-m", f"commit-{idx:02d}")

    # 构造暂存区变更（staged diff）与工作区变更（unstaged diff + 脱敏测试）
    other_file.write_text("other = 2\n# staged_marker\n", encoding="utf-8")
    _run_git(repo, "add", "src/other.py")

    app_file.write_text(
        "version = 999\n"
        + "token = 'agy_at_DiffSecret_88888'\n"
        + "\n".join(f"pad_{i} = '{'Z' * 40}'" for i in range(40))
        + "\n",
        encoding="utf-8",
    )

    audit_path = tmp_path / "security.log"
    audit = SecurityAuditLogger(log_path=audit_path, mirror_to_server_log=False)
    cfg = BridgeConfig(
        default_workspace=str(repo),
        allowed_roots=[str(repo)],
        block_self_dir=True,
    )

    # 监听 subprocess.run 确认 shell=False 且 timeout=10
    recorded_calls: list[dict[str, Any]] = []
    real_run = subprocess.run

    def spy_run(*args: Any, **kwargs: Any) -> Any:
        recorded_calls.append({"args": args, "kwargs": kwargs})
        return real_run(*args, **kwargs)

    monkeypatch.setattr(readonly_tools.subprocess, "run", spy_run)

    try:
        # 1. status
        st = git_readonly(
            cfg, str(repo), action="status", bridge_root=bridge, audit_logger=audit
        )
        assert st["ok"] is True
        assert "src/app.py" in st["content"]
        assert "src/other.py" in st["content"]

        # 2. diff (unstaged + path 过滤 + 脱敏)
        diff_app = git_readonly(
            cfg,
            str(repo),
            action="diff",
            path="src/app.py",
            staged=False,
            bridge_root=bridge,
            audit_logger=audit,
        )
        assert diff_app["ok"] is True
        assert "version = 999" in diff_app["content"]
        assert "staged_marker" not in diff_app["content"]
        assert "DiffSecret_88888" not in diff_app["content"]
        assert "<REDACTED>" in diff_app["content"]

        # 3. diff (staged=True)
        diff_staged = git_readonly(
            cfg,
            str(repo),
            action="diff",
            staged=True,
            bridge_root=bridge,
            audit_logger=audit,
        )
        assert diff_staged["ok"] is True
        assert diff_staged["staged"] is True
        assert "staged_marker" in diff_staged["content"]
        assert "version = 999" not in diff_staged["content"]

        # 4. offset 分片补读拼接后与完整 diff 一致
        p1 = git_readonly(
            cfg,
            str(repo),
            action="diff",
            path="src/app.py",
            offset=0,
            max_chars=300,
            bridge_root=bridge,
            audit_logger=audit,
        )
        assert p1["has_more"] is True
        assert len(p1["content"]) == 300
        chunks = [p1["content"]]
        cur_offset = p1["next_offset"]
        while cur_offset < p1["total_chars"]:
            nxt = git_readonly(
                cfg,
                str(repo),
                action="diff",
                path="src/app.py",
                offset=cur_offset,
                max_chars=300,
                bridge_root=bridge,
                audit_logger=audit,
            )
            chunks.append(nxt["content"])
            cur_offset = nxt["next_offset"]
        assert "".join(chunks) == diff_app["content"]

        # 5. log 限制最近 15 条（commit-18 到 commit-04，不包含 commit-03/02/01）
        lg = git_readonly(
            cfg, str(repo), action="log", bridge_root=bridge, audit_logger=audit
        )
        assert lg["ok"] is True
        assert "commit-18" in lg["content"]
        assert "commit-04" in lg["content"]
        assert "commit-03" not in lg["content"]

        # 验证所有 git 子进程调用均满足 shell=False 与 10s 超时
        assert len(recorded_calls) >= 5
        for call in recorded_calls:
            assert call["kwargs"].get("shell") is False
            assert call["kwargs"].get("timeout") == GIT_TIMEOUT_SEC

        # 6. 非法 action 拒绝
        for bad_action in (
            "commit",
            "push",
            "checkout",
            "reset",
            "clean",
            "show",
            "status --porcelain",
            "",
        ):
            with pytest.raises(ValueError, match="不支持的只读 git action"):
                git_readonly(
                    cfg,
                    str(repo),
                    action=bad_action,
                    bridge_root=bridge,
                    audit_logger=audit,
                )

        # 7. path 以 '-' 开头（防参数注入）、路径穿越、绝对路径、敏感文件名均拒绝
        for bad_path in (
            "-c",
            "--output=evil.txt",
            "  --exec=calc",
            "../outside.py",
            str(app_file),
            ".env",
            "config/client_secret.json",
        ):
            with pytest.raises(ValueError):
                git_readonly(
                    cfg,
                    str(repo),
                    action="diff",
                    path=bad_path,
                    bridge_root=bridge,
                    audit_logger=audit,
                )
    finally:
        audit.close()

    audit_text = audit_path.read_text(encoding="utf-8")
    assert "event=readonly_git_blocked" in audit_text
    assert "flag_injection_blocked" in audit_text
    assert "disallowed_action" in audit_text


def test_mcp_readonly_tools_end_to_end(tmp_path: Path) -> None:
    """验证 3 个只读工具已注册到 MCPServer、instructions 已更新且可通过 /mcp 正常与异常调用。"""
    ws = tmp_path / "ws"
    _init_git_repo(ws)
    (ws / "hello.py").write_text(
        "line1 = 'ok'\nline2 = 'agy_at_McpSecret_12345'\n", encoding="utf-8"
    )
    (ws / ".env").write_text("SECRET=should_not_read\n", encoding="utf-8")
    _run_git(ws, "add", "hello.py")
    _run_git(ws, "commit", "-m", "initial")

    cfg = BridgeConfig(
        default_workspace=str(ws),
        allowed_roots=[str(ws)],
        enable_dcr=False,
        block_self_dir=True,
    )
    audit_path = tmp_path / "security.log"
    audit = SecurityAuditLogger(log_path=audit_path, mirror_to_server_log=False)
    limiter = server.InMemoryRateLimiter()
    provider = LocalOAuthProvider(
        cfg,
        store_path=tmp_path / "oauth_store.json",
        on_auth_failure=limiter.record_auth_failure,
        on_auth_success=limiter.clear_auth_failures,
        audit_logger=audit,
    )
    test_token = "test_readonly_mcp_token"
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
            # 1. initialize 检查 instructions 已包含 3 个只读工具提示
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
            instructions = _parse_mcp_json_response(init_resp)["result"].get(
                "instructions", ""
            )
            for name in ("agy_list_files", "agy_read_file", "agy_git_readonly"):
                assert name in instructions

            # 2. tools/list 确认全部 3 个只读工具已注册
            list_resp = tc.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert list_resp.status_code == 200
            tool_names = {
                t["name"]
                for t in _parse_mcp_json_response(list_resp)["result"]["tools"]
            }
            assert {
                "agy_list_files",
                "agy_read_file",
                "agy_git_readonly",
            }.issubset(tool_names)

            # 3. 调用 agy_list_files（隐藏 .env）
            r_list = tc.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "agy_list_files",
                        "arguments": {"path": str(ws)},
                    },
                },
            )
            list_res = _parse_mcp_json_response(r_list)["result"]
            assert not list_res.get("isError", False)
            list_data = list_res.get("structuredContent") or json.loads(
                list_res["content"][0]["text"]
            )
            entry_paths = [e["path"] for e in list_data["entries"]]
            assert "hello.py" in entry_paths
            assert ".env" not in entry_paths

            # 4. 调用 agy_read_file（带行号且兜底脱敏）
            r_read = tc.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "agy_read_file",
                        "arguments": {"path": str(ws / "hello.py"), "max_chars": HARD_MAX_CHARS + 999},
                    },
                },
            )
            read_res = _parse_mcp_json_response(r_read)["result"]
            assert not read_res.get("isError", False)
            read_data = read_res.get("structuredContent") or json.loads(
                read_res["content"][0]["text"]
            )
            assert read_data["total_lines"] == 2
            assert "McpSecret_12345" not in read_data["content"]
            assert "<REDACTED>" in read_data["content"]

            # 5. 调用 agy_git_readonly (log)
            r_git = tc.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "agy_git_readonly",
                        "arguments": {"workspace": str(ws), "action": "log"},
                    },
                },
            )
            git_res = _parse_mcp_json_response(r_git)["result"]
            assert not git_res.get("isError", False)
            git_data = git_res.get("structuredContent") or json.loads(
                git_res["content"][0]["text"]
            )
            assert git_data["ok"] is True
            assert "initial" in git_data["content"]

            # 6. 非法读取 .env 与非法 git action 必须返回 isError=True
            for req_id, tool_name, arguments in (
                (6, "agy_read_file", {"path": str(ws / ".env")}),
                (
                    7,
                    "agy_git_readonly",
                    {"workspace": str(ws), "action": "push"},
                ),
            ):
                bad = tc.post(
                    "/mcp",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {"name": tool_name, "arguments": arguments},
                    },
                )
                assert bad.status_code == 200
                assert _parse_mcp_json_response(bad)["result"].get("isError") is True
    finally:
        runner.shutdown()
        audit.close()

    audit_text = audit_path.read_text(encoding="utf-8")
    assert "event=readonly_sensitive_file_blocked" in audit_text
    assert "event=readonly_git_blocked" in audit_text
