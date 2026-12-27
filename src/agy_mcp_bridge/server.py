"""AGY MCP Bridge 服务入口（基于 mcp 2.x MCPServer + Streamable HTTP + OAuth 2.1）。

暴露工具：
- agy_start: 异步启动本机 `agy -p` 默认 Agent（绝不传 `--agent`），立即返回 task_id
- agy_poll: 查询任务状态、运行耗时、结果输出及任务前后配额差值
- agy_cancel: 终止排队或运行中的任务进程树
- agy_list_tasks: 列出最近任务摘要
- agy_usage: 查询当前账户剩余配额（不消耗模型额度）
- agy_restart: 前置防砖检查与脱离式延迟重启桥接服务
- agy_get_logs: 只读拉取白名单监控日志（security/server/restart）尾部并兜底脱敏
- agy_list_files: 纯 Python 只读列举白名单目录文件/子目录（0 CLI 额度、毫秒级）
- agy_read_file: 纯 Python 只读按行读取白名单文本/源码文件（0 CLI 额度、毫秒级）
- agy_git_readonly: 纯 Python 只读执行 git status/diff/log 并支持分片补读（0 CLI 额度、毫秒级）
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import uvicorn
from mcp.server.auth.settings import (
    AuthSettings,
    ClientRegistrationOptions,
    RevocationOptions,
)
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

_SRC_DIR = Path(__file__).resolve().parent.parent
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from agy_mcp_bridge.agy_runner import AgyTaskManager
from agy_mcp_bridge.config import BASE_DIR, CONFIG_PATH, STATE_DIR, BridgeConfig, load_config
from agy_mcp_bridge.oauth_provider import (
    DEFAULT_SCOPES,
    MAX_APPROVE_FAILURES,
    LocalOAuthProvider,
    token_auth_method_hint,
)
from agy_mcp_bridge.readonly_tools import (
    DEFAULT_END_LINE,
    DEFAULT_MAX_CHARS,
    DEFAULT_MAX_ENTRIES,
    git_readonly,
    list_files,
    read_file_lines,
)
from agy_mcp_bridge.security_audit import (
    SecurityAuditLogger,
    build_uvicorn_log_config,
    current_request_meta,
    install_uvicorn_access_filter,
    read_monitored_log,
)

# 仅对敏感鉴权入口启用限流，避免误伤已鉴权的 /mcp 调用与本机监控
RATE_LIMITED_PATHS = {"/authorize", "/oauth/approve", "/token", "/register"}
LOOPBACK_IPS = {"127.0.0.1", "::1", "localhost"}
RESTART_CORE_MODULES = (
    "config.py",
    "security_audit.py",
    "readonly_tools.py",
    "agy_runner.py",
    "oauth_provider.py",
    "server.py",
    "start_daemon.py",
    "restart_worker.py",
)
_NO_WINDOW_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
PROXY_FORWARD_HEADERS = (
    "x-forwarded-for",
    "x-real-ip",
    "forwarded",
    "x-forwarded-host",
    "x-forwarded-proto",
    "tailscale-user-login",
)


def _extract_client_ip(scope: Scope) -> str:
    """提取真实客户端 IP：仅在直连对端为本机代理时读取最右 X-Forwarded-For，防止公网伪造。"""
    client = scope.get("client")
    peer_ip = (client[0] if client else "") or "unknown"
    if peer_ip not in {"127.0.0.1", "::1"}:
        return peer_ip

    xff_values: list[str] = []
    real_ip = ""
    for raw_k, raw_v in scope.get("headers", []):
        k = raw_k.decode("latin-1").lower()
        if k == "x-forwarded-for":
            xff_values.append(raw_v.decode("latin-1"))
        elif k == "x-real-ip":
            real_ip = raw_v.decode("latin-1").strip()

    if xff_values:
        # Tailscale 本机反代会把真实客户端 IP 追加在最右端，取最右非空项可防前置伪造
        parts = [p.strip() for val in xff_values for p in val.split(",") if p.strip()]
        if parts:
            return parts[-1]
    if real_ip:
        return real_ip
    return peer_ip


def _is_direct_loopback_request(request: Request) -> bool:
    """判断请求是否为本机回环直连且不携带任何反代转发头。"""
    if not request.client or request.client.host not in LOOPBACK_IPS:
        return False
    for header_name in PROXY_FORWARD_HEADERS:
        if header_name in request.headers:
            return False
    return True


class InMemoryRateLimiter:
    """轻量级零依赖内存滑动窗口限流器，支持口令连续输错后的源 IP 临时冷却。"""

    def __init__(
        self,
        max_requests_per_min: int = 15,
        window_sec: int = 60,
        max_auth_failures: int = MAX_APPROVE_FAILURES,
        fail_lockout_sec: int = 300,
    ) -> None:
        self.max_requests_per_min = max(1, int(max_requests_per_min))
        self.window_sec = max(1, int(window_sec))
        self.max_auth_failures = max(1, int(max_auth_failures))
        self.fail_lockout_sec = max(10, int(fail_lockout_sec))
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}
        self._auth_failures: dict[str, deque[float]] = {}
        self._blocked_until: dict[str, float] = {}

    def _prune_stale_locked(self, now: float) -> None:
        """定期清理过期 IP 键，防止公网扫描撑爆内存。"""
        if (
            len(self._hits) + len(self._auth_failures) + len(self._blocked_until)
            < 512
        ):
            return
        self._blocked_until = {
            ip: ts for ip, ts in self._blocked_until.items() if ts > now
        }
        for store, win in (
            (self._hits, self.window_sec),
            (self._auth_failures, self.fail_lockout_sec),
        ):
            stale_ips: list[str] = []
            for ip, dq in store.items():
                while dq and now - dq[0] >= win:
                    dq.popleft()
                if not dq:
                    stale_ips.append(ip)
            for ip in stale_ips:
                store.pop(ip, None)

    def check_and_hit_with_reason(self, client_ip: str) -> tuple[bool, int, str]:
        """检查是否允许放行；被拦截时返回 (False, retry_after_sec, reason)。"""
        now = time.monotonic()
        with self._lock:
            self._prune_stale_locked(now)
            blocked_until = self._blocked_until.get(client_ip, 0.0)
            if blocked_until > now:
                return False, max(1, int(blocked_until - now) + 1), "ip_lockout"
            if blocked_until:
                self._blocked_until.pop(client_ip, None)

            dq = self._hits.setdefault(client_ip, deque())
            while dq and now - dq[0] >= self.window_sec:
                dq.popleft()
            if len(dq) >= self.max_requests_per_min:
                retry_after = max(1, int(self.window_sec - (now - dq[0])) + 1)
                return False, retry_after, "rate_limit_exceeded"
            dq.append(now)
            return True, 0, ""

    def check_and_hit(self, client_ip: str) -> tuple[bool, int]:
        """兼容旧调用签名：返回 (allowed, retry_after_sec)。"""
        allowed, retry_after, _ = self.check_and_hit_with_reason(client_ip)
        return allowed, retry_after

    def record_auth_failure(self, client_ip: str) -> int:
        """记录源 IP 口令验证失败；达到阈值时触发冷却并返回冷却秒数。"""
        now = time.monotonic()
        with self._lock:
            self._prune_stale_locked(now)
            dq = self._auth_failures.setdefault(client_ip, deque())
            while dq and now - dq[0] >= self.fail_lockout_sec:
                dq.popleft()
            dq.append(now)
            if len(dq) >= self.max_auth_failures:
                self._blocked_until[client_ip] = now + self.fail_lockout_sec
                dq.clear()
                return self.fail_lockout_sec
            return 0

    def clear_auth_failures(self, client_ip: str) -> None:
        """口令验证成功后清除该源 IP 的失败计数。"""
        with self._lock:
            self._auth_failures.pop(client_ip, None)
            self._blocked_until.pop(client_ip, None)


class OAuthRateLimitMiddleware:
    """对敏感 OAuth 端点执行源 IP 滑动窗口限流与口令错误冷却拦截。"""

    def __init__(
        self,
        app: ASGIApp,
        limiter: InMemoryRateLimiter,
        audit_logger: SecurityAuditLogger | None = None,
    ) -> None:
        self.app = app
        self.limiter = limiter
        self.audit_logger = audit_logger

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_path = scope.get("path", "") or "/"
        norm_path = raw_path.rstrip("/") or "/"
        client_ip = _extract_client_ip(scope)
        scope.setdefault("state", {})["client_ip"] = client_ip

        if norm_path in RATE_LIMITED_PATHS:
            allowed, retry_after, limit_reason = self.limiter.check_and_hit_with_reason(
                client_ip
            )
            if not allowed:
                meta = current_request_meta.get()
                if meta is not None:
                    meta["audit_logged"] = True
                if self.audit_logger is not None:
                    self.audit_logger.log_event(
                        "oauth_rate_limited",
                        ip=client_ip,
                        method=scope.get("method", "-"),
                        path=norm_path,
                        status=429,
                        reason=f"{limit_reason},retry_after={retry_after}s",
                    )
                resp = JSONResponse(
                    {
                        "error": "too_many_requests",
                        "error_description": "请求过于频繁或口令多次校验失败，请稍后重试。",
                    },
                    status_code=429,
                    headers={
                        "Cache-Control": "no-store",
                        "Retry-After": str(retry_after),
                    },
                )
                await resp(scope, receive, send)
                return

        await self.app(scope, receive, send)


class SecurityAuditMiddleware:
    """捕获爬虫撞门、未授权访问与未被内层精细记录的 401/403/404/429 安全事件。"""

    def __init__(self, app: ASGIApp, audit_logger: SecurityAuditLogger) -> None:
        self.app = app
        self.audit_logger = audit_logger

    @staticmethod
    def _extract_user_agent(scope: Scope) -> str:
        for raw_k, raw_v in scope.get("headers", []):
            if raw_k.decode("latin-1").lower() == "user-agent":
                return raw_v.decode("latin-1")
        return ""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        raw_path = scope.get("path", "") or "/"
        norm_path = raw_path.rstrip("/") or "/"
        method = str(scope.get("method", "-")).upper()
        client_ip = _extract_client_ip(scope)
        ua = self._extract_user_agent(scope)
        scope.setdefault("state", {})["client_ip"] = client_ip

        meta: dict[str, Any] = {
            "ip": client_ip,
            "method": method,
            "path": norm_path,
            "ua": ua,
            "audit_logged": False,
        }
        reset_tok = current_request_meta.set(meta)
        status_code: int | None = None
        token_err_chunks: list[bytes] = []
        token_err_bytes = 0

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal status_code, token_err_bytes
            msg_type = message.get("type")
            if msg_type == "http.response.start":
                status_code = int(message.get("status", 0))
            elif (
                msg_type == "http.response.body"
                and norm_path == "/token"
                and status_code == 400
                and token_err_bytes < 512
            ):
                # 仅在 /token 返回 400 错误时嗅探 error 码（绝不读取 200 令牌响应体）
                chunk = message.get("body", b"")
                if chunk:
                    take = chunk[: 512 - token_err_bytes]
                    token_err_chunks.append(take)
                    token_err_bytes += len(take)
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            try:
                if not meta.get("audit_logged") and status_code is not None:
                    if norm_path == "/token" and status_code == 400 and token_err_chunks:
                        try:
                            err_obj = json.loads(
                                b"".join(token_err_chunks).decode("utf-8", errors="ignore")
                            )
                            if isinstance(err_obj, dict) and err_obj.get("error") == "invalid_scope":
                                self.audit_logger.log_event(
                                    "oauth_refresh_invalid_scope",
                                    ip=client_ip,
                                    method=method,
                                    path=norm_path,
                                    status=400,
                                    user_agent=ua,
                                    reason="token_endpoint_invalid_scope",
                                )
                                meta["audit_logged"] = True
                        except Exception:
                            pass

                    if not meta.get("audit_logged") and status_code in {401, 403, 404, 429}:
                        if norm_path == "/register" and status_code == 404:
                            event, reason = "dcr_blocked", "dcr_disabled"
                        elif norm_path == "/health" and status_code == 404:
                            event, reason = "health_probe_blocked", "non_loopback_or_proxied"
                        elif norm_path == "/mcp" and status_code in {401, 403}:
                            event, reason = "mcp_unauthorized", "missing_or_invalid_token"
                        else:
                            reason_map = {
                                401: "unauthorized",
                                403: "forbidden",
                                404: "not_found",
                                429: "rate_limited",
                            }
                            event, reason = "probe_blocked", reason_map.get(status_code, "blocked")
                        self.audit_logger.log_event(
                            event,
                            ip=client_ip,
                            method=method,
                            path=norm_path,
                            status=status_code,
                            user_agent=ua,
                            reason=reason,
                        )
            finally:
                current_request_meta.reset(reset_tok)


class TokenAuthMethodCompatMiddleware:
    """在 `/token` 端点根据是否携带 `Authorization: Basic ` 头，自动提示兼容 `client_secret_basic` 或 `client_secret_post`。"""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and (scope.get("path", "").rstrip("/") or "/") == "/token":
            auth_val = ""
            for raw_k, raw_v in scope.get("headers", []):
                if raw_k.decode("latin-1").lower() == "authorization":
                    auth_val = raw_v.decode("latin-1")
                    break
            hint = (
                "client_secret_basic"
                if auth_val.lower().startswith("basic ")
                else "client_secret_post"
            )
            reset_tok = token_auth_method_hint.set(hint)
            try:
                await self.app(scope, receive, send)
            finally:
                token_auth_method_hint.reset(reset_tok)
            return
        await self.app(scope, receive, send)


class LifespanShutdownMiddleware:
    """在 ASGI lifespan 关闭阶段自动清理活跃子进程树，不破坏 MCPServer 自带 session manager 生命周期。"""

    def __init__(self, app: ASGIApp, on_shutdown: Callable[[], Any] | None) -> None:
        self.app = app
        self.on_shutdown = on_shutdown

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "lifespan" or self.on_shutdown is None:
            await self.app(scope, receive, send)
            return

        ran = False

        def run_once() -> None:
            nonlocal ran
            if not ran:
                ran = True
                try:
                    self.on_shutdown()
                except Exception:
                    pass

        async def send_wrapper(message: dict[str, Any]) -> None:
            if message.get("type") == "lifespan.shutdown.complete":
                run_once()
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            run_once()


def schedule_bridge_restart(
    delay_sec: int = 3,
    dry_run: bool = False,
    *,
    base_dir: Path | None = None,
    config_path: Path | None = None,
    audit_logger: SecurityAuditLogger | None = None,
) -> dict[str, Any]:
    """执行前置防砖检查，并在非 DryRun 时脱离式派发隐藏重启进程。"""
    try:
        eff_delay = int(delay_sec)
    except (TypeError, ValueError):
        eff_delay = 3
    eff_delay = max(1, min(eff_delay, 30))

    work_dir = Path(base_dir or BASE_DIR)
    src_dir = (
        work_dir / "src" / "agy_mcp_bridge"
        if (work_dir / "src" / "agy_mcp_bridge").is_dir()
        else work_dir
    )
    cfg_file = Path(config_path) if config_path is not None else (work_dir / "config.json")
    restart_worker_script = src_dir / "restart_worker.py"
    log_path = (work_dir / "state" / "restart.log") if base_dir is not None else (STATE_DIR / "restart.log")
    venv_py = work_dir / ".venv" / "Scripts" / "python.exe"
    venv_pyw = work_dir / ".venv" / "Scripts" / "pythonw.exe"
    py_exe = str(venv_py) if venv_py.exists() else sys.executable
    launcher_exe = str(venv_pyw) if venv_pyw.exists() else py_exe

    def abort(reason: str) -> dict[str, Any]:
        if audit_logger is not None:
            audit_logger.log_event(
                "bridge_restart_aborted",
                status=400,
                reason=reason,
            )
        return {
            "status": "aborted",
            "delay_sec": eff_delay,
            "dry_run": bool(dry_run),
            "worker_pid": None,
            "log_path": str(log_path),
            "reason": reason,
        }

    # 1. 校验 config.json 与纯 Python 重启 worker 存在且配置可正常解析
    if not cfg_file.exists():
        return abort(f"缺少配置文件: {cfg_file.name}")
    try:
        raw_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
        if not isinstance(raw_cfg, dict):
            return abort("config.json 根节点必须为 JSON 对象")
        port_val = int(raw_cfg.get("port", 8765))
        if port_val < 1 or port_val > 65535:
            return abort(f"config.json 端口超出范围: {port_val}")
    except Exception as exc:
        return abort(f"config.json 解析失败: {type(exc).__name__}")

    if not restart_worker_script.exists():
        return abort(f"缺少脱离重启脚本: {restart_worker_script.name}")

    # 2. 用项目 Python 对全部 8 个核心模块执行 py_compile 前置防砖检查
    module_paths: list[str] = []
    for mod in RESTART_CORE_MODULES:
        mod_path = src_dir / mod
        if not mod_path.exists():
            return abort(f"缺少核心源码模块: {mod}")
        module_paths.append(str(mod_path))

    try:
        check_proc = subprocess.run(
            [py_exe, "-m", "py_compile", *module_paths],
            cwd=str(work_dir),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            creationflags=_NO_WINDOW_FLAGS,
            check=False,
        )
    except Exception as exc:
        return abort(f"执行 py_compile 失败: {exc}")

    if check_proc.returncode != 0:
        detail = (check_proc.stderr or check_proc.stdout or "").strip()
        first_line = detail.splitlines()[-1] if detail else f"exit={check_proc.returncode}"
        return abort(f"py_compile 语法检查未通过: {first_line[:160]}")

    # 3. DryRun 仅返回防砖检查结果与执行计划，不派发进程
    if dry_run:
        if audit_logger is not None:
            audit_logger.log_event(
                "bridge_restart_dry_run",
                status=200,
                reason=f"delay={eff_delay}s,modules={len(RESTART_CORE_MODULES)}",
                mirror_warning=False,
            )
        return {
            "status": "dry_run_ok",
            "delay_sec": eff_delay,
            "dry_run": True,
            "worker_pid": None,
            "checked_modules": list(RESTART_CORE_MODULES),
            "script_path": str(restart_worker_script),
            "log_path": str(log_path),
            "message": "前置防砖检查通过（DryRun 模式未派发重启进程）。",
        }

    # 4. 使用 pythonw.exe 脱离式拉起 restart_worker.py（严禁与 DETACHED_PROCESS 混用 CREATE_NO_WINDOW）
    cmd = [
        launcher_exe,
        str(restart_worker_script),
        "--delay",
        str(eff_delay),
        "--port",
        str(port_val),
        "--target-pid",
        str(os.getpid()),
        "--log-path",
        str(log_path),
    ]
    new_group_flag = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    breakaway_flag = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0)
    primary_flags = _NO_WINDOW_FLAGS | new_group_flag | breakaway_flag
    fallback_flags = _NO_WINDOW_FLAGS | new_group_flag

    log_path.parent.mkdir(parents=True, exist_ok=True)
    used_breakaway = bool(breakaway_flag)
    try:
        with open(log_path, "a", encoding="utf-8") as stderr_fh:
            try:
                worker_proc = subprocess.Popen(
                    cmd,
                    cwd=str(work_dir),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr_fh,
                    close_fds=True,
                    creationflags=primary_flags,
                )
            except (OSError, PermissionError):
                if fallback_flags == primary_flags:
                    return abort("派发脱离重启进程失败")
                used_breakaway = False
                worker_proc = subprocess.Popen(
                    cmd,
                    cwd=str(work_dir),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=stderr_fh,
                    close_fds=True,
                    creationflags=fallback_flags,
                )
    except Exception as exc:
        return abort(f"派发脱离重启进程失败: {exc}")

    if audit_logger is not None:
        audit_logger.log_event(
            "bridge_restart_scheduled",
            status=200,
            reason=f"delay={eff_delay}s,worker_pid={worker_proc.pid},breakaway={used_breakaway}",
        )
    return {
        "status": "scheduled",
        "delay_sec": eff_delay,
        "dry_run": False,
        "worker_pid": worker_proc.pid,
        "log_path": str(log_path),
        "breakaway_used": used_breakaway,
        "message": f"前置防砖检查通过，已派发纯 Python 脱离重启进程（约 {eff_delay} 秒后执行），请稍候重连。",
    }


def create_app(
    cfg: BridgeConfig,
    provider: LocalOAuthProvider | None = None,
    runner: AgyTaskManager | None = None,
    rate_limiter: InMemoryRateLimiter | None = None,
    audit_logger: SecurityAuditLogger | None = None,
) -> ASGIApp:
    """根据指定配置构建完整 ASGI 应用（便于生产运行与离线隔离测试）。"""
    install_uvicorn_access_filter()
    audit = audit_logger or SecurityAuditLogger()
    limiter = rate_limiter or InMemoryRateLimiter(
        max_requests_per_min=cfg.oauth_rate_limit_per_min,
        fail_lockout_sec=cfg.oauth_fail_lockout_sec,
    )
    oauth_provider = provider or LocalOAuthProvider(
        cfg,
        on_auth_failure=limiter.record_auth_failure,
        on_auth_success=limiter.clear_auth_failures,
        audit_logger=audit,
    )
    task_runner = runner or AgyTaskManager(cfg)

    issuer_url = cfg.public_base_url.rstrip("/")
    resource_url = cfg.mcp_url
    public_host = urlparse(issuer_url).netloc

    mcp = MCPServer(
        name="agy-mcp-bridge",
        title="本机 Antigravity CLI 默认 Agent 桥接",
        instructions=(
            "这是一个连接用户本机 Antigravity CLI（`agy` 默认 Agent，1x 正常倍率）的异步子代理桥接服务。\n"
            "调用规范：\n"
            "1. 发起耗时任务时先调用 `agy_start` 获取 `task_id`（立即返回，可选 `timeout_sec` 调整单任务超时），不要假设同步完成。\n"
            "2. 然后调用 `agy_poll(task_id, wait_sec=20)` 查询状态（内置长轮询，默认最多等待 20 秒，任务提前完成会立即返回；传 `wait_sec=0` 可立即查询）。若结果过长触发截断（`has_more=true`），可通过 `agy_poll(task_id, wait_sec=0, offset=60000, max_chars=60000)` 分片补读剩余原文。\n"
            "3. 需要多轮续聊同一上下文时，将上次结果中的 `conversation_id` 传回 `agy_start`。\n"
            "4. 随时可调用 `agy_usage` 查看账户 5 小时与每周剩余配额（不消耗模型额度）。\n"
            "5. 需要远程应急重启桥接服务时，可先调用 `agy_restart(dry_run=True)` 做前置防砖检查，再调用 `agy_restart(delay_sec=3)` 延迟脱离重启。\n"
            "6. 需要只读排查安全审计、服务运行或重启日志时，可调用 `agy_get_logs(log_name='security'|'server'|'restart', lines=50, contains='')` 拉取已脱敏的尾部日志。\n"
            "7. 仅需代码审查、查目录、读源码或查 git status/diff/log 时，优先直接调用纯 Python 只读工具 `agy_list_files`、`agy_read_file`、`agy_git_readonly`（0 CLI 额度、毫秒级响应、严格受 `allowed_roots` 与敏感文件/二进制拦截约束）。"
        ),
        auth_server_provider=oauth_provider,
        auth=AuthSettings(
            issuer_url=issuer_url,
            resource_server_url=resource_url,
            client_registration_options=ClientRegistrationOptions(
                enabled=cfg.enable_dcr,
                valid_scopes=DEFAULT_SCOPES,
                default_scopes=DEFAULT_SCOPES,
            ),
            revocation_options=RevocationOptions(enabled=True),
            scopes_supported=DEFAULT_SCOPES,
            # 设为 False 以兼容未在 OAuth 流程中显式携带 RFC 8707 resource 参数的客户端
            validate_token_resource=False,
        ),
    )

    @mcp.custom_route("/health", methods=["GET"])
    async def health_check(request: Request) -> Response:
        """健康检查端点：仅允许本机回环直连访问，对携带代理头或非回环来源返回 404 隐身。"""
        if not _is_direct_loopback_request(request):
            return PlainTextResponse("Not Found", status_code=404)
        return JSONResponse(
            {
                "status": "ok",
                "service": "agy-mcp-bridge",
            }
        )

    @mcp.custom_route("/oauth/approve", methods=["GET", "POST"])
    async def oauth_approve(request: Request) -> Response:
        """单用户网页授权确认页。"""
        return await oauth_provider.handle_approve_page(request)

    @mcp.tool(
        description=(
            "在用户本机后台异步启动 Antigravity CLI（`agy -p` 默认 Agent，绝不触发 4x 自定义 Agent 倍率），"
            "并立即返回 `task_id`。支持通过 `timeout_sec`（10~3600，0 沿用默认）指定超时，完成后通过 `agy_poll` 获取结果与配额差值。"
        )
    )
    def agy_start(
        prompt: str,
        workspace: str = "",
        conversation_id: str = "",
        mode: str = "auto",
        model: str = "",
        timeout_sec: int = 0,
    ) -> dict:
        """异步启动一个 `agy` 默认 Agent 任务。

        参数：
        - prompt: 要交给本机 Antigravity 执行的完整任务指令。
        - workspace: 本地工作区绝对路径（留空则使用配置项 `default_workspace` 指定的默认工作区）。
        - conversation_id: 可选，传入上一轮任务返回的 `conversation_id` 以继续多轮对话。
        - mode: 执行模式，可选 `auto`（默认）、`accept-edits`、`plan`。
        - model: 可选，指定模型别名（留空则使用 `agy` 默认模型）。
        - timeout_sec: 可选，单任务超时秒数（0 表示沿用 config.json 默认值；正数限幅至 10~3600 秒）。
        """
        eff_timeout = 0
        try:
            raw_timeout = int(timeout_sec or 0)
        except (TypeError, ValueError):
            raw_timeout = 0
        if raw_timeout > 0:
            eff_timeout = max(10, min(raw_timeout, 3600))
        return task_runner.start_task(
            prompt=prompt,
            workspace=workspace,
            conversation_id=conversation_id,
            mode=mode,
            model=model,
            timeout_sec=eff_timeout,
        )

    @mcp.tool(
        description=(
            "查询异步任务的当前状态（queued / running / completed / failed / cancelled / timeout / interrupted），"
            "支持长轮询（默认等待 20 秒，wait_sec 允许 0~45，提前完成立即唤醒）与超长输出分片补读（offset / max_chars）。"
            "结束后包含 `response`、`conversation_id`、`token_usage`、`has_more` 及异步补填的 `quota_delta_pct`。"
        )
    )
    async def agy_poll(
        task_id: str,
        wait_sec: int = 20,
        offset: int = 0,
        max_chars: int = 0,
    ) -> dict:
        """查询指定 `task_id` 的进度、结果与配额变化（支持长轮询与超长输出分片补读）。

        参数：
        - task_id: `agy_start` 返回的任务 ID。
        - wait_sec: 长轮询最长等待秒数（默认 20，允许范围 0~45）；任务提前完成会立即返回，传 0 表示不等待立即查询。
        - offset: 可选，超长输出分片补读的起始字符偏移（默认 0）。
        - max_chars: 可选，分片补读最大返回字符数（0 与 offset=0 时保持默认返回；否则上限 60000 字符）。
        """
        return await asyncio.to_thread(
            task_runner.poll_task, task_id, wait_sec, offset, max_chars
        )

    @mcp.tool(description="取消仍在排队或运行中的异步任务，并强制终止对应的 Windows 进程树。")
    def agy_cancel(task_id: str) -> dict:
        """终止指定 `task_id` 的后台任务。"""
        return task_runner.cancel_task(task_id)

    @mcp.tool(description="列出最近的异步任务摘要列表（含状态、耗时、工作区与配额差值）。")
    def agy_list_tasks(limit: int = 10) -> list[dict]:
        """查看最近任务列表。"""
        return task_runner.list_tasks(limit=limit)

    @mcp.tool(description="查询当前 Antigravity 账户的 5 小时及每周剩余配额（调用 `agy usage --json`，不消耗模型额度）。")
    def agy_usage() -> dict:
        """查看账户剩余配额快照。"""
        return task_runner.get_usage()

    @mcp.tool(
        description=(
            "宿主机级应急脱离式重启桥接服务：先执行 8 个核心模块 py_compile 与 config.json 前置防砖检查，"
            "通过后由 pythonw.exe 脱离拉起纯 Python restart_worker.py 延迟重启（先返回响应再重启）。支持 dry_run=True 仅做前置演练。"
        )
    )
    async def agy_restart(delay_sec: int = 3, dry_run: bool = False) -> dict:
        """安全延迟重启本机 AGY MCP Bridge 服务。

        参数：
        - delay_sec: 延迟重启秒数（默认 3，限幅 1~30 秒），确保本条 MCP 响应先返回。
        - dry_run: 设为 True 时仅执行前置防砖检查与返回计划，不派发重启进程。
        """
        return await asyncio.to_thread(
            schedule_bridge_restart,
            delay_sec,
            dry_run,
            audit_logger=audit,
        )

    @mcp.tool(
        description=(
            "只读拉取桥接服务白名单监控日志尾部内容（仅限 security / server / restart），"
            "支持行数限幅（1~200）、大小写不敏感关键字过滤（尾部最多向上扫描 2000 行）、30,000 字符上限自动头部裁剪与敏感凭证兜底脱敏。"
        )
    )
    async def agy_get_logs(
        log_name: str = "security",
        lines: int = 50,
        contains: str = "",
    ) -> dict:
        """只读获取指定白名单日志文件的最新脱敏记录。

        参数：
        - log_name: 日志白名单名称，仅允许 `security`、`server`、`restart`（默认 `security`）。
        - lines: 返回末尾行数，默认 50，自动限幅到 1..200。
        - contains: 可选，大小写不敏感子串过滤；非空时最多从尾部向上扫描 2000 行。
        """
        return await asyncio.to_thread(read_monitored_log, log_name, lines, contains)

    @mcp.tool(
        description=(
            "纯 Python 只读列举白名单目录内的文件与子目录（0 CLI 额度、毫秒级），"
            "默认跳过 .git / build / __pycache__ / node_modules 与敏感文件，严格受 allowed_roots、block_self_dir 与 realpath 符号链接校验保护。"
        )
    )
    async def agy_list_files(
        path: str,
        pattern: str = "",
        max_entries: int = DEFAULT_MAX_ENTRIES,
    ) -> dict:
        """只读列出白名单目录中的相对路径、类型与字节数。

        参数：
        - path: 目标目录绝对路径（必须位于 `allowed_roots` 内且不可命中桥接自目录）。
        - pattern: 可选，通配符过滤（如 `*.py`、`src/*.cpp`）。
        - max_entries: 最大返回条目数（默认 200，限幅 1..1000）。
        """
        return await asyncio.to_thread(
            list_files,
            cfg,
            path,
            pattern,
            max_entries,
            audit_logger=audit,
        )

    @mcp.tool(
        description=(
            "纯 Python 只读按 1-indexed 行号读取白名单内的文本/源码文件（0 CLI 额度、毫秒级），"
            "自动拦截路径穿越、UNC、符号链接越界、敏感文件名与二进制文件，对返回内容执行敏感凭证兜底脱敏与长度上限保护。"
        )
    )
    async def agy_read_file(
        path: str,
        start_line: int = 1,
        end_line: int = DEFAULT_END_LINE,
        max_chars: int = DEFAULT_MAX_CHARS,
    ) -> dict:
        """按行号读取白名单内的文本/源码文件并返回带行号内容、总行数与 `has_more`。

        参数：
        - path: 目标文件绝对路径（必须位于 `allowed_roots` 内且为非敏感文本文件）。
        - start_line: 起始行号（1-indexed，默认 1）。
        - end_line: 结束行号（1-indexed，默认 250）。
        - max_chars: 最大返回字符数（默认 30000，硬上限 60000）。
        """
        return await asyncio.to_thread(
            read_file_lines,
            cfg,
            path,
            start_line,
            end_line,
            max_chars,
            audit_logger=audit,
        )

    @mcp.tool(
        description=(
            "纯 Python 只读执行白名单工作区内的 git status / diff / log（0 CLI 额度、毫秒级），"
            "固定 shell=False、10 秒超时、禁止 `-` 开头参数注入，输出先兜底脱敏再按 offset / max_chars 分片补读。"
        )
    )
    async def agy_git_readonly(
        workspace: str,
        action: str = "status",
        path: str = "",
        staged: bool = False,
        offset: int = 0,
        max_chars: int = DEFAULT_MAX_CHARS,
    ) -> dict:
        """在白名单工作区执行只读 git 查询（仅允许 status / diff / log）。

        参数：
        - workspace: 目标仓库目录绝对路径（受 `allowed_roots` 与 `block_self_dir` 约束）。
        - action: 只读动作，仅允许 `status`、`diff`、`log`（默认 `status`）。
        - path: 可选，仓库内相对路径过滤（严禁以 `-` 开头或路径穿越）。
        - staged: 仅对 `diff` 生效，为 True 时查看暂存区变更（`--cached`）。
        - offset: 分片补读起始字符偏移（默认 0）。
        - max_chars: 单次返回最大字符数（默认 30000，硬上限 60000）。
        """
        return await asyncio.to_thread(
            git_readonly,
            cfg,
            workspace,
            action,
            path,
            staged,
            offset,
            max_chars,
            audit_logger=audit,
        )

    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[
            "127.0.0.1:*",
            "localhost:*",
            "[::1]:*",
            public_host,
            f"{public_host}:*",
        ],
        allowed_origins=[
            "http://127.0.0.1:*",
            "http://localhost:*",
            "http://[::1]:*",
            issuer_url,
            "https://gemini.google.com",
        ],
    )
    starlette_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        transport_security=security,
        host=cfg.host,
    )
    wrapped: ASGIApp = TokenAuthMethodCompatMiddleware(starlette_app)
    wrapped = OAuthRateLimitMiddleware(wrapped, limiter, audit_logger=audit)
    wrapped = SecurityAuditMiddleware(wrapped, audit_logger=audit)
    shutdown_fn = getattr(task_runner, "shutdown", None)
    wrapped = LifespanShutdownMiddleware(wrapped, shutdown_fn if callable(shutdown_fn) else None)
    return wrapped


_DEFAULT_APP: ASGIApp | None = None
_DEFAULT_CFG: BridgeConfig | None = None


def get_default_app() -> ASGIApp:
    """懒加载默认生产 ASGI 应用，避免在仅导入模块测试时误触碰生产状态文件。"""
    global _DEFAULT_APP, _DEFAULT_CFG
    if _DEFAULT_APP is None:
        _DEFAULT_CFG = load_config()
        _DEFAULT_APP = create_app(_DEFAULT_CFG)
    return _DEFAULT_APP


def __getattr__(name: str) -> Any:
    """兼容 `server.app` 与 `server.cfg` 访问方式。"""
    if name == "app":
        return get_default_app()
    if name == "cfg":
        get_default_app()
        return _DEFAULT_CFG
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


if __name__ == "__main__":
    runtime_app = get_default_app()
    runtime_cfg = _DEFAULT_CFG
    assert runtime_cfg is not None
    print(f"[agy-mcp-bridge] 公网 MCP 地址: {runtime_cfg.mcp_url}")
    print(f"[agy-mcp-bridge] 本地监听地址 : http://{runtime_cfg.host}:{runtime_cfg.port}")
    print(f"[agy-mcp-bridge] OAuth ClientID: {runtime_cfg.oauth_client_id}")
    print(f"[agy-mcp-bridge] DCR 动态注册  : {'开启' if runtime_cfg.enable_dcr else '已关闭'}")
    print(f"[agy-mcp-bridge] 工作区白名单 : {runtime_cfg.allowed_roots}")
    uvicorn.run(
        runtime_app,
        host=runtime_cfg.host,
        port=runtime_cfg.port,
        log_level="info",
        log_config=build_uvicorn_log_config(server_log_path=None),
        proxy_headers=True,
        forwarded_allow_ips="127.0.0.1",
        server_header=False,
    )
