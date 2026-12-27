"""AGY MCP Bridge 无窗口后台自启入口。

配合 `.venv\\Scripts\\pythonw.exe` 使用：
- 启动前探测目标端口，避免重复启动；
- 通过进程内共享的 `SafeRotatingFileHandler` 将日志写入 `state/server.log` 并支持运行时轮转（5 MiB × 3 份）；
- 通过 Uvicorn `log_config` 自动屏蔽本机 `127.0.0.1` / `::1` 的 `GET /health 200` 刷屏日志；
- 补齐 `agy` 所在目录至 `PATH`，防止登录瞬间环境变量尚未刷新。
"""

from __future__ import annotations

import logging
import os
import socket
import sys
import traceback
from datetime import datetime
from pathlib import Path

# 项目根目录、包目录与日志文件路径
PACKAGE_DIR = Path(__file__).resolve().parent
SRC_DIR = PACKAGE_DIR.parent
BASE_DIR = SRC_DIR.parent
STATE_DIR = BASE_DIR / "state"
LOG_PATH = STATE_DIR / "server.log"
MAX_LOG_BYTES = 5 * 1024 * 1024
LOG_BACKUP_COUNT = 3
# `agy` 默认安装目录：由 %LOCALAPPDATA% 推导，避免硬编码个人用户名
AGY_BIN_DIR = Path(os.environ.get("LOCALAPPDATA", "")) / "agy" / "bin"


def _timestamp() -> str:
    """返回本地可读时间戳字符串。"""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _is_port_open(host: str, port: int, timeout: float = 0.5) -> bool:
    """探测目标主机端口是否已在监听。"""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _append_log_line(message: str) -> None:
    """向日志文件追加一条带时间戳的记录（仅在未接管 logging 前的早退分支使用）。"""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    with open(LOG_PATH, "a", encoding="utf-8") as fh:
        fh.write(f"[{_timestamp()}] {message}\n")


def _ensure_agy_in_path(agy_exe: str = "") -> None:
    """确保 `agy.exe` 所在目录位于当前进程 PATH 中。"""
    candidate = Path(agy_exe).parent if agy_exe else AGY_BIN_DIR
    bin_dir = candidate if candidate.is_dir() else AGY_BIN_DIR
    if not bin_dir.is_dir():
        return
    target = str(bin_dir)
    current_path = os.environ.get("PATH", "")
    parts = [p for p in current_path.split(os.pathsep) if p]
    if any(os.path.normcase(p) == os.path.normcase(target) for p in parts):
        return
    os.environ["PATH"] = f"{current_path}{os.pathsep}{target}" if current_path else target


def main() -> None:
    """启动桥接服务守护进程。"""
    os.chdir(BASE_DIR)
    if str(SRC_DIR) not in sys.path:
        sys.path.insert(0, str(SRC_DIR))
    STATE_DIR.mkdir(parents=True, exist_ok=True)

    from agy_mcp_bridge.config import load_config
    from agy_mcp_bridge.security_audit import (
        LoggingStreamBridge,
        build_uvicorn_log_config,
        close_shared_server_log_handler,
        get_shared_server_log_handler,
    )

    cfg = load_config()

    # 防重复启动：若端口已在响应则记录后直接退出
    if _is_port_open(cfg.host, cfg.port, timeout=0.5):
        _append_log_line(
            f"[daemon] 检测到 {cfg.host}:{cfg.port} 已在监听，跳过重复启动。"
        )
        return

    _ensure_agy_in_path(cfg.agy_exe)

    # 通过共享 SafeRotatingFileHandler 统一接管 stdout/stderr 与 uvicorn 日志，实现运行时 5 MiB × 3 轮转
    shared_handler = get_shared_server_log_handler(
        LOG_PATH, max_bytes=MAX_LOG_BYTES, backup_count=LOG_BACKUP_COUNT
    )
    shared_handler.setFormatter(logging.Formatter("%(levelname)s:     %(message)s"))

    daemon_logger = logging.getLogger("agy.daemon")
    daemon_logger.setLevel(logging.INFO)
    daemon_logger.propagate = False
    if shared_handler not in daemon_logger.handlers:
        daemon_logger.addHandler(shared_handler)

    stdout_bridge = LoggingStreamBridge(daemon_logger, level=logging.INFO)
    stderr_bridge = LoggingStreamBridge(daemon_logger, level=logging.ERROR)
    sys.stdout = stdout_bridge  # type: ignore[assignment]
    sys.stderr = stderr_bridge  # type: ignore[assignment]

    try:
        daemon_logger.info(
            "[%s] [daemon] 正在启动 AGY MCP Bridge (pid=%s, listen=http://%s:%s)...",
            _timestamp(),
            os.getpid(),
            cfg.host,
            cfg.port,
        )
        import uvicorn
        from agy_mcp_bridge import server

        daemon_logger.info("[%s] [daemon] 公网 MCP 地址: %s", _timestamp(), cfg.mcp_url)
        daemon_logger.info("[%s] [daemon] 工作区白名单 : %s", _timestamp(), cfg.allowed_roots)
        log_config = build_uvicorn_log_config(
            server_log_path=LOG_PATH,
            max_bytes=MAX_LOG_BYTES,
            backup_count=LOG_BACKUP_COUNT,
        )
        uvicorn.run(
            server.app,
            host=cfg.host,
            port=cfg.port,
            log_level="info",
            log_config=log_config,
            proxy_headers=True,
            forwarded_allow_ips="127.0.0.1",
            server_header=False,
        )
        daemon_logger.info("[%s] [daemon] 服务已正常退出。", _timestamp())
    except BaseException:
        daemon_logger.error("[%s] [daemon] 服务异常退出：", _timestamp())
        traceback.print_exc()
        raise
    finally:
        stdout_bridge.flush()
        stderr_bridge.flush()
        close_shared_server_log_handler(LOG_PATH)


if __name__ == "__main__":
    main()
