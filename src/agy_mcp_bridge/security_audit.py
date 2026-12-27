"""AGY MCP Bridge 安全审计日志、本机健康检查过滤与运行时日志轮转模块（零第三方依赖）。

安全纪律：
- 严禁记录任何明文口令、Token、client_secret、Authorization 头或完整查询参数；
- 统一使用 `SafeRotatingFileHandler` 支持 Windows 下的运行时日志轮转（5 MiB × 3 份）；
- 对同一路径复用进程内单一轮转句柄，避免多句柄同时打开导致 Windows 轮转锁冲突。
"""

from __future__ import annotations

import contextvars
import copy
import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from agy_mcp_bridge.config import STATE_DIR

SERVER_LOG_PATH = STATE_DIR / "server.log"
SECURITY_LOG_PATH = STATE_DIR / "security.log"
RESTART_LOG_PATH = STATE_DIR / "restart.log"
ALLOWED_LOG_FILES: dict[str, str] = {
    "security": "security.log",
    "server": "server.log",
    "restart": "restart.log",
}
DEFAULT_LOG_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB
DEFAULT_LOG_BACKUP_COUNT = 3
MIN_LOG_LINES = 1
MAX_LOG_LINES = 200
MAX_FILTER_SCAN_LINES = 2000
MAX_LOG_RETURN_CHARS = 30_000
LOG_READ_CHUNK_BYTES = 8192
MAX_LOG_SCAN_BYTES = 8 * 1024 * 1024  # 8 MiB 单次扫描字节硬上限，防止异常无换行巨型文件 OOM
REDACTED_PLACEHOLDER = "<REDACTED>"
MAX_UA_CHARS = 120
MAX_PATH_CHARS = 200
MAX_REASON_CHARS = 200
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
BEIJING_TZ = timezone(timedelta(hours=8))

# 日志兜底脱敏正则（按顺序执行，确保幂等且不误伤不含赋值符的普通事件/原因文本）
_SENSITIVE_KEY_GROUP = (
    r"(?:oauth_)?client_secret|approval_passcode|access_token|refresh_token|passcode"
)
_LOG_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # 1. 桥接签发的访问/刷新令牌
    (re.compile(r"\bagy_(?:at|rt)_[A-Za-z0-9._~+/=-]+"), REDACTED_PLACEHOLDER),
    # 2. 单向哈希凭证（如 sha256:<hex>）
    (re.compile(r"\bsha256:[A-Za-z0-9._~+/=-]+", re.IGNORECASE), REDACTED_PLACEHOLDER),
    # 3. Bearer / Authorization Basic 凭证
    (
        re.compile(r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]+"),
        rf"\1 {REDACTED_PLACEHOLDER}",
    ),
    (
        re.compile(r"(?i)(Authorization\s*[:=]\s*Basic)\s+[A-Za-z0-9._~+/=-]+"),
        rf"\1 {REDACTED_PLACEHOLDER}",
    ),
    # 4. 敏感字段带引号赋值（JSON / dict / 带引号日志键值）
    (
        re.compile(
            rf"""(?i)(["']?(?:{_SENSITIVE_KEY_GROUP})["']?\s*[:=]\s*)(["'])(?:\\.|(?!\2).)*\2"""
        ),
        rf"\1\2{REDACTED_PLACEHOLDER}\2",
    ),
    # 5. 敏感字段无引号赋值（key=value / key: value / query 片段）
    (
        re.compile(
            rf"""(?i)(["']?(?:{_SENSITIVE_KEY_GROUP})["']?\s*[:=]\s*)([^\s,;'"&}}\]]+)"""
        ),
        rf"\1{REDACTED_PLACEHOLDER}",
    ),
)

# 当前 HTTP 请求的非敏感元信息（供 OAuth Provider 内部方法精准记录 IP/Method/Path/UA）
current_request_meta: contextvars.ContextVar[dict[str, Any] | None] = (
    contextvars.ContextVar("current_request_meta", default=None)
)

_HANDLER_LOCK = threading.Lock()
_SHARED_SERVER_HANDLERS: dict[str, SafeRotatingFileHandler] = {}

_LOCAL_HEALTH_MSG_RE = re.compile(
    r'^(?:127\.0\.0\.1|localhost|\[?::1\]?):\d+\s+-\s+"GET\s+/health(?:\?[^"]*)?\s+HTTP/[0-9.]+"\s+200\b'
)


def _now_cn_iso() -> str:
    """返回带 +08:00 时区偏移的紧凑 ISO8601 时间戳。"""
    return datetime.now(BEIJING_TZ).isoformat(timespec="seconds")


def _sanitize_text(value: str | None, max_len: int) -> str:
    """清洗换行与引号并截断，防止日志注入或超长刷屏。"""
    if not value:
        return "-"
    cleaned = (
        str(value)
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\t", " ")
        .replace('"', "'")
        .strip()
    )
    if not cleaned:
        return "-"
    if len(cleaned) > max_len:
        return cleaned[: max(1, max_len - 3)] + "..."
    return cleaned


def _extract_host_from_client_addr(client_addr: str) -> str:
    """从 uvicorn.access 的 client_addr（如 127.0.0.1:54321 或 [::1]:54321）中解析主机地址。"""
    raw = (client_addr or "").strip()
    if not raw:
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        if end != -1:
            return raw[1:end].lower()
    # IPv4:port 或 host:port
    if raw.count(":") == 1:
        return raw.rsplit(":", 1)[0].lower()
    # IPv6 无方括号且带端口（如 ::1:54321）
    if raw.startswith("::1:"):
        return "::1"
    return raw.lower()


class SafeRotatingFileHandler(RotatingFileHandler):
    """兼容 Windows 并发只读场景（如 monitor_ui 读取）的安全轮转文件处理器。"""

    def doRollover(self) -> None:
        last_err: OSError | None = None
        for _ in range(3):
            try:
                super().doRollover()
                return
            except OSError as exc:
                last_err = exc
                time.sleep(0.05)
        # 若文件正被外部读取锁占用导致本次重命名失败，安全重新打开原文件继续写入，绝不抛异常影响主业务
        if last_err is not None and not self.delay and self.stream is None:
            try:
                self.stream = self._open()
            except OSError:
                pass


class LocalHealthAccessFilter(logging.Filter):
    """屏蔽本机回环直连且返回 200 的 `GET /health` 访问日志，保留公网探测与非 200 记录。"""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 5:
            client_addr = str(args[0])
            method = str(args[1]).upper()
            full_path = str(args[2]).split("?", 1)[0].rstrip("/") or "/"
            status_str = str(args[4])
            host = _extract_host_from_client_addr(client_addr)
            if (
                host in LOOPBACK_HOSTS
                and method == "GET"
                and full_path == "/health"
                and status_str == "200"
            ):
                return False
            return True

        # 兜底：若被格式化后传入，仅过滤本机 200 健康检查
        msg = record.getMessage()
        if _LOCAL_HEALTH_MSG_RE.match(msg):
            return False
        return True


def install_uvicorn_access_filter(logger: logging.Logger | None = None) -> None:
    """幂等向 `uvicorn.access` 添加本机 `/health 200` 过滤器。"""
    target = logger or logging.getLogger("uvicorn.access")
    if not any(isinstance(f, LocalHealthAccessFilter) for f in target.filters):
        target.addFilter(LocalHealthAccessFilter())


def get_shared_server_log_handler(
    log_path: str | Path = SERVER_LOG_PATH,
    max_bytes: int = DEFAULT_LOG_MAX_BYTES,
    backup_count: int = DEFAULT_LOG_BACKUP_COUNT,
) -> SafeRotatingFileHandler:
    """按路径返回进程内共享的 `server.log` 运行时轮转处理器，避免 Windows 多句柄轮转冲突。"""
    target = Path(log_path).resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    key = os.path.normcase(str(target))
    with _HANDLER_LOCK:
        handler = _SHARED_SERVER_HANDLERS.get(key)
        if handler is None:
            handler = SafeRotatingFileHandler(
                filename=str(target),
                mode="a",
                maxBytes=max_bytes,
                backupCount=backup_count,
                encoding="utf-8",
                delay=False,
            )
            _SHARED_SERVER_HANDLERS[key] = handler
        return handler


def close_shared_server_log_handler(log_path: str | Path = SERVER_LOG_PATH) -> None:
    """关闭并移除指定路径的共享日志处理器（用于进程退出或离线测试清理）。"""
    key = os.path.normcase(str(Path(log_path).resolve()))
    with _HANDLER_LOCK:
        handler = _SHARED_SERVER_HANDLERS.pop(key, None)
    if handler is not None:
        try:
            handler.close()
        except Exception:
            pass


def build_uvicorn_log_config(
    server_log_path: Path | None = None,
    max_bytes: int = DEFAULT_LOG_MAX_BYTES,
    backup_count: int = DEFAULT_LOG_BACKUP_COUNT,
) -> dict[str, Any]:
    """构建带本机 `/health 200` 过滤与可选运行时轮转的 Uvicorn `log_config`。"""
    from uvicorn.config import LOGGING_CONFIG

    cfg = copy.deepcopy(LOGGING_CONFIG)
    cfg.setdefault("filters", {})["local_health_filter"] = {
        "()": "security_audit.LocalHealthAccessFilter",
    }

    if server_log_path is not None:
        log_path_str = str(Path(server_log_path).resolve())
        cfg["formatters"]["default"] = {
            "format": "%(levelname)s:     %(message)s",
        }
        cfg["formatters"]["access"] = {
            "()": "uvicorn.logging.AccessFormatter",
            "fmt": '%(levelprefix)s %(client_addr)s - "%(request_line)s" %(status_code)s',
            "use_colors": False,
        }
        cfg["handlers"] = {
            "default": {
                "()": "security_audit.get_shared_server_log_handler",
                "log_path": log_path_str,
                "max_bytes": max_bytes,
                "backup_count": backup_count,
                "formatter": "default",
            },
            "access": {
                "()": "security_audit.get_shared_server_log_handler",
                "log_path": log_path_str,
                "max_bytes": max_bytes,
                "backup_count": backup_count,
                "formatter": "access",
                "filters": ["local_health_filter"],
            },
        }
    else:
        access_handler = cfg["handlers"].get("access")
        if isinstance(access_handler, dict):
            filters = list(access_handler.get("filters", []))
            if "local_health_filter" not in filters:
                filters.append("local_health_filter")
            access_handler["filters"] = filters

    cfg["loggers"]["uvicorn.access"]["filters"] = ["local_health_filter"]
    cfg["loggers"]["agy.security.mirror"] = {
        "handlers": ["default"],
        "level": "WARNING",
        "propagate": False,
    }
    cfg["loggers"]["agy.daemon"] = {
        "handlers": ["default"],
        "level": "INFO",
        "propagate": False,
    }
    return cfg


class LoggingStreamBridge:
    """将守护模式下的 `sys.stdout`/`sys.stderr` 输出安全转发到运行时轮转日志器。"""

    def __init__(self, logger: logging.Logger, level: int = logging.INFO) -> None:
        self._logger = logger
        self._level = level
        self._buf = ""
        self._lock = threading.Lock()
        self.encoding = "utf-8"

    def write(self, data: str) -> int:
        if not data:
            return 0
        with self._lock:
            self._buf += data
            while "\n" in self._buf:
                line, self._buf = self._buf.split("\n", 1)
                text = line.rstrip("\r")
                if text:
                    self._logger.log(self._level, text)
        return len(data)

    def flush(self) -> None:
        with self._lock:
            text = self._buf.strip()
            self._buf = ""
        if text:
            self._logger.log(self._level, text)

    def isatty(self) -> bool:
        return False


class SecurityAuditLogger:
    """结构化安全审计日志记录器（写入 `state/security.log` 并可选镜像精简 WARNING）。"""

    def __init__(
        self,
        log_path: Path | None = None,
        max_bytes: int = DEFAULT_LOG_MAX_BYTES,
        backup_count: int = DEFAULT_LOG_BACKUP_COUNT,
        mirror_to_server_log: bool = True,
    ) -> None:
        self.log_path = Path(log_path or SECURITY_LOG_PATH)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._mirror = mirror_to_server_log
        self._mirror_logger = logging.getLogger("agy.security.mirror")

        # 为每个实例分配独立 logger，避免测试多实例互相串扰
        self._logger = logging.getLogger(f"agy.security.audit.{id(self)}")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False
        self._handler = SafeRotatingFileHandler(
            filename=str(self.log_path),
            mode="a",
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
            delay=True,
        )
        self._handler.setFormatter(logging.Formatter("%(message)s"))
        self._logger.addHandler(self._handler)

    def log_event(
        self,
        event: str,
        *,
        ip: str | None = None,
        method: str | None = None,
        path: str | None = None,
        status: int | None = None,
        user_agent: str | None = None,
        reason: str = "",
        mirror_warning: bool = True,
    ) -> str:
        """写入一条单行紧凑结构化审计日志，绝不包含明文口令/Token/Secret。"""
        meta = current_request_meta.get() or {}
        eff_ip = _sanitize_text(ip or meta.get("ip") or "unknown", 64)
        eff_method = _sanitize_text(method or meta.get("method") or "-", 16).upper()
        # 仅保留路径部分，强制丢弃 query string 以防敏感参数泄漏
        raw_path = (path or meta.get("path") or "-").split("?", 1)[0]
        eff_path = _sanitize_text(raw_path, MAX_PATH_CHARS)
        eff_status = str(status) if status is not None else "-"
        eff_ua = _sanitize_text(user_agent if user_agent is not None else meta.get("ua"), MAX_UA_CHARS)
        eff_reason = _sanitize_text(reason, MAX_REASON_CHARS)
        eff_event = _sanitize_text(event, 64)

        line = (
            f"{_now_cn_iso()} "
            f"event={eff_event} "
            f"ip={eff_ip} "
            f"method={eff_method} "
            f"path={eff_path} "
            f"status={eff_status} "
            f'ua="{eff_ua}" '
            f'reason="{eff_reason}"'
        )
        self._logger.info(line)

        if self._mirror and mirror_warning:
            self._mirror_logger.warning(
                "[security] event=%s ip=%s %s %s status=%s reason=%s",
                eff_event,
                eff_ip,
                eff_method,
                eff_path,
                eff_status,
                eff_reason,
            )
        return line

    def close(self) -> None:
        """关闭文件句柄（便于服务退出与离线测试清理临时目录）。"""
        self._logger.removeHandler(self._handler)
        try:
            self._handler.close()
        except Exception:
            pass


def redact_log_line(line: str) -> str:
    """对单行日志执行兜底敏感信息脱敏，避免意外残留令牌、哈希或密钥赋值泄露。"""
    if not line:
        return line
    redacted = line
    for pattern, repl in _LOG_REDACTION_RULES:
        redacted = pattern.sub(repl, redacted)
    return redacted


def _resolve_whitelisted_log_path(log_name: str, state_dir: Path | None = None) -> Path:
    """严格校验日志名白名单并防止任何路径穿越或符号链接越界。"""
    if not isinstance(log_name, str):
        raise ValueError(
            f"无效的 log_name 类型，仅允许白名单字符串: {', '.join(ALLOWED_LOG_FILES)}"
        )
    safe_preview = _sanitize_text(log_name, 64)
    if (
        not log_name
        or any(bad in log_name for bad in ("/", "\\", "..", ":", "\x00"))
        or log_name not in ALLOWED_LOG_FILES
    ):
        raise ValueError(
            f"不允许的 log_name: {safe_preview!r}，仅允许: {', '.join(ALLOWED_LOG_FILES)}"
        )

    base_state_dir = Path(state_dir) if state_dir is not None else STATE_DIR
    resolved_state = base_state_dir.resolve()
    candidate = resolved_state / ALLOWED_LOG_FILES[log_name]
    resolved_target = candidate.resolve()
    if resolved_target.parent != resolved_state:
        raise ValueError(f"目标日志路径越界，已拒绝读取: {log_name!r}")
    return resolved_target


def _iter_tail_lines_reversed(
    file_path: Path,
    *,
    max_lines_to_scan: int,
    chunk_size: int = LOG_READ_CHUNK_BYTES,
    max_scan_bytes: int = MAX_LOG_SCAN_BYTES,
) -> tuple[list[str], bool]:
    """从文件末尾分块逆向读取最多 `max_lines_to_scan` 行（按字节切分换行，保证 UTF-8 多字节字符不断码）。

    返回 `(逆序行列表, 是否因字节硬上限提前截断)`。
    """
    eff_chunk = max(1, int(chunk_size))
    collected: list[str] = []
    hit_byte_limit = False

    with open(file_path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        pos = fh.tell()
        if pos == 0:
            return collected, False

        carry = b""
        first_chunk = True
        bytes_read = 0

        while pos > 0 and len(collected) < max_lines_to_scan:
            remaining_budget = max_scan_bytes - bytes_read
            if remaining_budget <= 0:
                hit_byte_limit = True
                break

            read_size = min(eff_chunk, pos, remaining_budget)
            pos -= read_size
            fh.seek(pos, os.SEEK_SET)
            chunk = fh.read(read_size)
            bytes_read += len(chunk)

            buf = chunk + carry
            parts = buf.split(b"\n")
            if first_chunk:
                first_chunk = False
                # 忽略文件末尾最后一个终止换行符产生的尾部空项
                if buf.endswith(b"\n"):
                    parts.pop()

            if pos > 0 and bytes_read < max_scan_bytes:
                carry = parts[0]
                complete_parts = parts[1:]
            else:
                if pos > 0:
                    hit_byte_limit = True
                carry = b""
                complete_parts = parts

            for raw_line in reversed(complete_parts):
                collected.append(raw_line.decode("utf-8", errors="replace").rstrip("\r"))
                if len(collected) >= max_lines_to_scan:
                    break

    return collected, hit_byte_limit


def read_monitored_log(
    log_name: str = "security",
    lines: int = 50,
    contains: str = "",
    *,
    state_dir: Path | None = None,
    max_chars: int = MAX_LOG_RETURN_CHARS,
    max_scan_lines: int = MAX_FILTER_SCAN_LINES,
    chunk_size: int = LOG_READ_CHUNK_BYTES,
) -> dict[str, Any]:
    """只读安全尾读白名单日志文件，执行大小写不敏感过滤、总长度裁剪与正则兜底脱敏。"""
    target_path = _resolve_whitelisted_log_path(log_name, state_dir=state_dir)

    if isinstance(lines, bool):
        eff_lines = 50
    else:
        try:
            eff_lines = int(lines)
        except (TypeError, ValueError):
            eff_lines = 50
    eff_lines = max(MIN_LOG_LINES, min(eff_lines, MAX_LOG_LINES))

    eff_filter = "" if contains is None else str(contains)
    needle = eff_filter.casefold()
    eff_max_chars = max(1, int(max_chars))
    eff_scan_limit = max(eff_lines, int(max_scan_lines)) if needle else eff_lines

    def _missing_result() -> dict[str, Any]:
        payload: dict[str, Any] = {
            "log_name": log_name,
            "exists": False,
            "file_size_bytes": 0,
            "updated_at": None,
            "total_returned": 0,
            "truncated": False,
            "content": "",
        }
        if eff_filter:
            payload["filter"] = eff_filter
        return payload

    try:
        st = target_path.stat()
    except FileNotFoundError:
        return _missing_result()

    if not target_path.is_file():
        return _missing_result()

    file_size_bytes = st.st_size
    updated_at = datetime.fromtimestamp(st.st_mtime, tz=BEIJING_TZ).isoformat(
        timespec="seconds"
    )

    try:
        raw_reversed, hit_byte_limit = _iter_tail_lines_reversed(
            target_path,
            max_lines_to_scan=eff_scan_limit,
            chunk_size=chunk_size,
        )
    except FileNotFoundError:
        return _missing_result()

    # 先脱敏再执行 contains 过滤，杜绝通过子串过滤侧信道探测被脱敏的敏感原文
    matched_reversed: list[str] = []
    for raw_line in raw_reversed:
        safe_line = redact_log_line(raw_line)
        if needle and needle not in safe_line.casefold():
            continue
        matched_reversed.append(safe_line)
        if len(matched_reversed) >= eff_lines:
            break

    # 恢复从旧到新顺序，并在超过总字符上限时从头部裁剪较旧行
    selected_lines = list(reversed(matched_reversed))
    truncated = hit_byte_limit
    full_content = "\n".join(selected_lines)
    if len(full_content) > eff_max_chars:
        truncated = True
        kept_reversed: list[str] = []
        used_chars = 0
        for line in reversed(selected_lines):
            extra = len(line) if not kept_reversed else len(line) + 1
            if used_chars + extra <= eff_max_chars:
                kept_reversed.append(line)
                used_chars += extra
            else:
                # 若最新单行本身即超过总字符上限，保留该行最末尾窗口，避免返回空串
                if not kept_reversed:
                    kept_reversed.append(line[-eff_max_chars:])
                break
        kept_lines = list(reversed(kept_reversed))
        content = "\n".join(kept_lines)
    else:
        kept_lines = selected_lines
        content = full_content

    result: dict[str, Any] = {
        "log_name": log_name,
        "exists": True,
        "file_size_bytes": file_size_bytes,
        "updated_at": updated_at,
        "total_returned": len(kept_lines),
        "truncated": truncated,
        "content": content,
    }
    if eff_filter:
        result["filter"] = eff_filter
    return result
