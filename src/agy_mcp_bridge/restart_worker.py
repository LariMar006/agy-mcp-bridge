"""AGY MCP Bridge 纯 Python 脱离式重启 Worker（零第三方依赖）。

由 `server.py` 的 `agy_restart` 工具以 `pythonw.exe` +
`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP [| CREATE_BREAKAWAY_FROM_JOB]`
脱离拉起，避免 Windows 下 `DETACHED_PROCESS | CREATE_NO_WINDOW` 互斥导致的静默退出。
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import socket
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
BASE_DIR = PACKAGE_DIR.parent.parent
CONFIG_PATH = BASE_DIR / "config.json"
DEFAULT_LOG_PATH = BASE_DIR / "state" / "restart.log"
BEIJING_TZ = timezone(timedelta(hours=8))
NO_WINDOW_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
NEW_GROUP_FLAGS = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
PYTHON_IMAGE_NAMES = {"python.exe", "pythonw.exe"}


def _now_cn_iso() -> str:
    """返回带 +08:00 时区的 ISO8601 时间戳。"""
    return datetime.now(BEIJING_TZ).isoformat(timespec="seconds")


def _log(log_path: Path, message: str, level: str = "INFO") -> None:
    """以 UTF-8 追加写入单条带时间戳日志并立即落盘。"""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    line = f"[{_now_cn_iso()}] [{level}] {message}\n"
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(line)


def _read_port_from_config(config_path: Path = CONFIG_PATH) -> int:
    """从 config.json 读取监听端口，失败时兜底返回 8765。"""
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
        port = int(raw.get("port", 8765))
        if 1 <= port <= 65535:
            return port
    except Exception:
        pass
    return 8765


def _run_hidden(cmd: list[str], timeout_sec: int = 8) -> subprocess.CompletedProcess[str]:
    """无黑框运行子进程并按宽容 UTF-8/系统编码解码输出。"""
    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        creationflags=NO_WINDOW_FLAGS,
        check=False,
    )


def _get_process_image_name(pid: int) -> str | None:
    """通过 tasklist 查询指定 PID 的进程映像名；进程不存在时返回 None。"""
    if os.name != "nt":
        return "python"
    proc = _run_hidden(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], timeout_sec=6)
    output = (proc.stdout or "").strip()
    if not output:
        return None
    for row in csv.reader(io.StringIO(output)):
        if len(row) >= 2 and row[1].strip() == str(pid):
            return row[0].strip()
    return None


def _is_python_image(image_name: str | None) -> bool:
    """判断进程映像名是否为 python.exe 或 pythonw.exe。"""
    if not image_name:
        return False
    return image_name.strip().lower() in PYTHON_IMAGE_NAMES


def _find_listening_pids(port: int) -> list[int]:
    """通过 netstat 查找当前监听指定 TCP 端口的所有 PID（排除自身和系统 PID）。"""
    proc = _run_hidden(["netstat", "-ano", "-p", "TCP"], timeout_sec=6)
    if proc.returncode != 0:
        return []
    suffix = f":{port}"
    self_pid = os.getpid()
    pids: set[int] = set()
    for line in (proc.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, local_addr, state, pid_str = parts[0], parts[1], parts[3], parts[4]
        if (
            proto.upper() == "TCP"
            and state.upper() == "LISTENING"
            and local_addr.endswith(suffix)
        ):
            try:
                pid = int(pid_str)
            except ValueError:
                continue
            if pid > 4 and pid != self_pid:
                pids.add(pid)
    return sorted(pids)


def _terminate_pid(
    pid: int,
    log_path: Path,
    no_tree_pids: set[int] | None = None,
) -> None:
    """终止经校验的 Python 进程；对父进程/祖先/目标桥接进程省去 /T 防止沿 PPID 链表自杀。"""
    if os.name != "nt":
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass
        return

    safe_set = set(no_tree_pids or set())
    safe_set.add(os.getppid())
    if pid in safe_set:
        # 关键防自杀：uv 的 pythonw.exe 存在跳板父进程，target_pid 往往是当前 worker 的祖父进程，
        # 若带 /T 会沿 PPID 进程树把 restart_worker 自身一并杀掉，因此必须不带 /T
        cmd = ["taskkill", "/F", "/PID", str(pid)]
        mode_note = "防自杀安全模式(无/T)"
    else:
        cmd = ["taskkill", "/T", "/F", "/PID", str(pid)]
        mode_note = "进程树模式(/T)"

    proc = _run_hidden(cmd, timeout_sec=8)
    detail = (proc.stdout or proc.stderr or "").strip().replace("\r", " ").replace("\n", " ")
    _log(
        log_path,
        f"终止旧进程 PID={pid} [{mode_note}] -> exit={proc.returncode}, detail={detail[:160]}",
    )


def _is_port_open(port: int, timeout: float = 0.3) -> bool:
    """探测 127.0.0.1:<port> 是否仍在监听。"""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout):
            return True
    except OSError:
        return False


def _check_local_health(port: int, timeout_sec: float = 1.5) -> tuple[bool, str]:
    """绕过系统代理探测本机 http://127.0.0.1:<port>/health 是否返回 200 且 status==ok。"""
    url = f"http://127.0.0.1:{port}/health"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout_sec) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status != 200:
                return False, f"HTTP {resp.status}"
            try:
                data = json.loads(body)
                if isinstance(data, dict) and data.get("status") == "ok":
                    return True, "HTTP 200 ok"
            except json.JSONDecodeError:
                pass
            return False, f"HTTP 200 响应体异常: {body[:80]}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def run_restart(
    delay_sec: float,
    port: int,
    target_pid: int,
    log_path: Path,
    dry_run: bool = False,
) -> int:
    """执行脱离式重启主流程，返回进程退出码。"""
    self_pid = os.getpid()
    _log(
        log_path,
        f"restart_worker 启动 (worker_pid={self_pid}, ppid={os.getppid()}, "
        f"delay={delay_sec}s, port={port}, target_pid={target_pid}, dry_run={dry_run})",
    )

    if dry_run:
        ok, detail = _check_local_health(port)
        listening = _find_listening_pids(port)
        _log(
            log_path,
            f"DryRun 检查完成：health={ok} ({detail}), listening_pids={listening}，未终止任何进程，正常退出。",
        )
        return 0

    if delay_sec > 0:
        time.sleep(delay_sec)

    # 1. 收集并校验需要终止的旧 Python 进程 PID
    listening_pids = set(_find_listening_pids(port))
    candidates = set(listening_pids)
    if target_pid > 4 and target_pid != self_pid:
        candidates.add(target_pid)

    targets_to_kill: list[tuple[int, str]] = []
    for pid in sorted(candidates):
        img = _get_process_image_name(pid)
        if img is None:
            _log(log_path, f"候选 PID={pid} 已不在运行，跳过。")
            continue
        if not _is_python_image(img):
            if pid in listening_pids:
                _log(
                    log_path,
                    f"端口 {port} 被非 Python 进程占用 (PID={pid}, image={img})，拒绝误杀并中止重启！",
                    level="ERROR",
                )
                return 2
            _log(
                log_path,
                f"target_pid={pid} 当前映像为非 Python ({img})，疑似 PID 复用，跳过终止。",
                level="WARNING",
            )
            continue
        targets_to_kill.append((pid, img))

    no_tree_pids = set(listening_pids)
    if target_pid > 4:
        no_tree_pids.add(target_pid)

    if not targets_to_kill:
        _log(log_path, f"未发现监听端口 {port} 的旧 Python 进程，将直接拉起新服务。")
    else:
        for pid, img in targets_to_kill:
            _log(log_path, f"准备终止旧桥接进程: PID={pid}, image={img}")
            _terminate_pid(pid, log_path, no_tree_pids=no_tree_pids)

    # 2. 等待端口释放（最多 10 秒，每 0.3 秒探测一次）
    release_deadline = time.monotonic() + 10.0
    released = False
    while time.monotonic() < release_deadline:
        if not _is_port_open(port, timeout=0.3):
            released = True
            break
        time.sleep(0.3)

    if not released:
        _log(
            log_path,
            f"等待端口 127.0.0.1:{port} 释放超时（10s），中止启动以避免端口冲突。",
            level="ERROR",
        )
        return 3
    _log(log_path, f"端口 127.0.0.1:{port} 已释放。")

    # 3. 拉起新的 start_daemon.py
    pythonw_exe = BASE_DIR / ".venv" / "Scripts" / "pythonw.exe"
    launcher_exe = str(pythonw_exe) if pythonw_exe.exists() else sys.executable
    daemon_script = PACKAGE_DIR / "start_daemon.py"
    if not daemon_script.exists():
        _log(log_path, f"缺少守护入口脚本: {daemon_script}", level="ERROR")
        return 4

    new_proc = subprocess.Popen(
        [launcher_exe, str(daemon_script)],
        cwd=str(BASE_DIR),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        creationflags=NO_WINDOW_FLAGS | NEW_GROUP_FLAGS,
    )
    _log(
        log_path,
        f"已拉起新桥接守护进程 (launcher_pid={new_proc.pid}, exe={Path(launcher_exe).name})，开始健康回检...",
    )

    # 4. 绕过系统代理轮询本机 /health（最多 15 秒，每 0.5 秒一次）
    health_deadline = time.monotonic() + 15.0
    last_detail = "未开始探测"
    while time.monotonic() < health_deadline:
        ok, last_detail = _check_local_health(port, timeout_sec=1.5)
        if ok:
            active_pids = _find_listening_pids(port)
            _log(
                log_path,
                f"重启成功！http://127.0.0.1:{port}/health 返回 200 ok (active_pids={active_pids})。",
            )
            return 0
        time.sleep(0.5)

    _log(
        log_path,
        f"新服务启动后 15 秒内健康检查未通过 (http://127.0.0.1:{port}/health, last={last_detail})，请排查 state/server.log。",
        level="ERROR",
    )
    return 5


def main() -> int:
    parser = argparse.ArgumentParser(description="AGY MCP Bridge 纯 Python 脱离式重启 Worker")
    parser.add_argument("--delay", type=float, default=3.0, help="重启前延迟秒数（默认 3）")
    parser.add_argument("--port", type=int, default=0, help="本地监听端口（默认读取 config.json）")
    parser.add_argument("--target-pid", type=int, default=0, help="发起重启的旧 server.py PID")
    parser.add_argument("--log-path", type=str, default=str(DEFAULT_LOG_PATH), help="重启日志文件路径")
    parser.add_argument("--dry-run", action="store_true", help="仅记录启动与健康状态，不杀进程不重启")
    args = parser.parse_args()

    log_path = Path(args.log_path)
    port = args.port if 1 <= args.port <= 65535 else _read_port_from_config()
    delay_sec = max(0.0, min(float(args.delay), 300.0))

    try:
        return run_restart(
            delay_sec=delay_sec,
            port=port,
            target_pid=int(args.target_pid or 0),
            log_path=log_path,
            dry_run=bool(args.dry_run),
        )
    except Exception:
        tb = traceback.format_exc()
        try:
            _log(log_path, f"restart_worker 发生未捕获异常：\n{tb}", level="ERROR")
        except Exception:
            pass
        return 99


if __name__ == "__main__":
    raise SystemExit(main())
