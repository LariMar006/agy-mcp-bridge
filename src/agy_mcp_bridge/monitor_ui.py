"""AGY MCP Bridge 本地监控上位机（零端口 pywebview Fluent 2 桌面壳 + 原生 Tk 兜底）。

安全说明：
- 纯本地桌面 UI，强制 `http_server=False` 并通过 `file://` URI 与 `js_api` 进程内桥接通信，
  严禁监听任何 TCP/HTTP 网络端口，不触及公网暴露面；
- 不读取也不向前端暴露 `oauth_client_secret`、`approval_passcode` 等敏感凭证；
- 只读解析 `state/tasks.json`、`state/server.log`、`state/security.log` 与 `state/restart.log`，
  绝不实例化 `AgyTaskManager` 避免误改运行中任务状态。
"""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

# 项目根目录、源码目录与状态文件路径
PACKAGE_DIR = Path(__file__).resolve().parent
SRC_DIR = PACKAGE_DIR.parent
BASE_DIR = SRC_DIR.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from agy_mcp_bridge.agy_runner import _build_child_env, _parse_usage_snapshot
from agy_mcp_bridge.config import CONFIG_PATH, STATE_DIR, BridgeConfig, load_config
from agy_mcp_bridge.notifier import (
    MonitorNotificationTracker,
    NotificationEvent,
    WindowsToastDispatcher,
)

TASKS_PATH = STATE_DIR / "tasks.json"
LOG_PATH = STATE_DIR / "server.log"
SECURITY_LOG_PATH = STATE_DIR / "security.log"
RESTART_LOG_PATH = STATE_DIR / "restart.log"
WEB_ASSETS_DIR = PACKAGE_DIR / "monitor_web"
WEB_INDEX_PATH = WEB_ASSETS_DIR / "index.html"
WEBVIEW_STORAGE_DIR = STATE_DIR / "monitor_webview2"
DAEMON_SCRIPT = PACKAGE_DIR / "start_daemon.py"
PYTHONW_EXE = BASE_DIR / ".venv" / "Scripts" / "pythonw.exe"
TASK_NAME = "AGY-MCP-Bridge"
DEFAULT_TAILSCALE_EXE = Path(r"C:\Program Files\Tailscale\tailscale.exe")
NO_WINDOW_FLAG = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

_LOGGER = logging.getLogger(__name__)

STATUS_LABELS = {
    "queued": "排队中",
    "running": "运行中",
    "completed": "已完成",
    "failed": "失败",
    "cancelled": "已取消",
    "timeout": "超时",
    "interrupted": "已中断",
}

ACTIVE_STATUSES = {"queued", "running"}
FAILURE_STATUSES = {"failed", "timeout", "interrupted", "cancelled"}

# 仅读取非敏感运行策略字段，严禁读取密钥与口令
_SAFE_POLICY_FIELDS = (
    "skip_permissions",
    "default_mode",
    "max_concurrent_tasks",
    "block_self_dir",
    "enable_dcr",
    "default_timeout_sec",
)

_SECURITY_EVENT_RE = re.compile(r"\bevent=([A-Za-z0-9_.-]+)")


def _find_tailscale_exe() -> str:
    """定位 `tailscale.exe` 可执行文件路径。"""
    found = shutil.which("tailscale")
    if found:
        return found
    if DEFAULT_TAILSCALE_EXE.exists():
        return str(DEFAULT_TAILSCALE_EXE)
    return "tailscale"


def _run_hidden(
    cmd: list[str],
    timeout_sec: int = 10,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """无黑框运行子进程并按 UTF-8 解码输出。"""
    return subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        env=env,
        creationflags=NO_WINDOW_FLAG,
        check=False,
    )


def read_runtime_policy(cfg: BridgeConfig, config_path: Path | None = None) -> dict[str, Any]:
    """只读提取 `config.json` 中的非敏感运行策略字段（绝不触碰密钥或口令）。"""
    policy: dict[str, Any] = {
        "skip_permissions": bool(getattr(cfg, "skip_permissions", False)),
        "default_mode": str(getattr(cfg, "default_mode", "auto") or "auto"),
        "max_concurrent_tasks": int(getattr(cfg, "max_concurrent_tasks", 2) or 2),
        "block_self_dir": bool(getattr(cfg, "block_self_dir", True)),
        "enable_dcr": bool(getattr(cfg, "enable_dcr", False)),
        "default_timeout_sec": int(getattr(cfg, "default_timeout_sec", 600) or 600),
    }
    target = config_path or CONFIG_PATH
    if not target.exists():
        return policy
    try:
        raw = json.loads(target.read_text(encoding="utf-8", errors="replace"))
        if isinstance(raw, dict):
            for key in _SAFE_POLICY_FIELDS:
                if key in raw:
                    policy[key] = raw[key]
    except Exception:
        pass
    return policy


def check_local_health(host: str, port: int, timeout_sec: float = 2.0) -> tuple[bool, str]:
    """探测本地桥接服务 `/health`（绕过系统代理）。"""
    url = f"http://{host}:{port}/health"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout_sec) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status == 200:
                try:
                    data = json.loads(body)
                    if data.get("status") == "ok":
                        return True, "在线（HTTP 200）"
                except json.JSONDecodeError:
                    pass
                return True, f"响应异常但连通（HTTP {resp.status}）"
            return False, f"异常（HTTP {resp.status}）"
    except urllib.error.URLError:
        return False, "离线（未监听）"
    except Exception as exc:
        return False, f"离线（{type(exc).__name__}）"


def check_funnel_status() -> tuple[bool, str]:
    """检查 Tailscale Funnel 公网暴露状态。"""
    exe = _find_tailscale_exe()
    try:
        proc = _run_hidden([exe, "funnel", "status"], timeout_sec=5)
    except FileNotFoundError:
        return False, "未找到 tailscale"
    except subprocess.TimeoutExpired:
        return False, "检测超时"
    except Exception as exc:
        return False, f"检测失败（{type(exc).__name__}）"

    output = f"{proc.stdout}\n{proc.stderr}".strip()
    if proc.returncode != 0:
        return False, "Funnel 状态异常"
    if "Funnel on" in output:
        return True, "Funnel 已开启"
    return False, "Funnel 已关闭"


def quota_severity_color(remaining_pct: float | None) -> str:
    """根据配额剩余百分比返回分级预警色。"""
    if remaining_pct is None:
        return "#9ca3af"
    if remaining_pct < 20.0:
        return "#dc2626"
    if remaining_pct < 50.0:
        return "#d97706"
    return "#16a34a"


def format_reset_countdown(
    reset_time_iso: str | None,
    now_utc: datetime | None = None,
) -> str:
    """将 UTC `reset_time` 转为本地重置倒计时与本地时间点。"""
    if not reset_time_iso:
        return ""
    try:
        target = datetime.fromisoformat(str(reset_time_iso).replace("Z", "+00:00"))
        if target.tzinfo is None:
            target = target.replace(tzinfo=timezone.utc)
    except Exception:
        return ""

    now = now_utc or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)

    local_target = target.astimezone()
    local_now = now.astimezone()
    delta_sec = int((target - now).total_seconds())
    if delta_sec <= 0:
        return "已到重置点，可刷新"

    days, rem = divmod(delta_sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)

    if days > 0:
        span = f"{days}d {hours}h"
        at_str = local_target.strftime("%m-%d %H:%M")
    elif hours > 0:
        span = f"{hours}h {mins:02d}m"
        at_str = (
            local_target.strftime("%H:%M")
            if local_target.date() == local_now.date()
            else local_target.strftime("%m-%d %H:%M")
        )
    elif mins > 0:
        span = f"{mins}m {secs:02d}s"
        at_str = local_target.strftime("%H:%M")
    else:
        span = f"{secs}s"
        at_str = local_target.strftime("%H:%M:%S")
    return f"{span} 后重置 ({at_str})"


def _normalize_bucket_label(group: str, window: str, name: str) -> tuple[str, str]:
    """将配额组与窗口名精简为适合卡片展示的紧凑标签。"""
    g_raw = (group or "默认").strip()
    g_lower = g_raw.lower()
    if "gemini" in g_lower:
        short_group = "Gemini"
    elif "claude" in g_lower or "gpt" in g_lower or "3p" in g_lower:
        short_group = "Claude/GPT"
    else:
        short_group = g_raw[:14]

    win_raw = (window or name or "").strip().lower()
    if "5h" in win_raw or "five" in win_raw:
        short_win = "5小时"
    elif "week" in win_raw:
        short_win = "每周"
    else:
        short_win = (window or name or "配额")[:8]
    return short_group, short_win


def extract_quota_items(snap: dict[str, Any] | None) -> list[dict[str, Any]]:
    """将 `_parse_usage_snapshot` 输出整理为按组和窗口排序的进度条条目列表。"""
    if not isinstance(snap, dict):
        return []
    buckets = snap.get("buckets")
    if not isinstance(buckets, dict):
        return []

    items: list[dict[str, Any]] = []
    for bucket_id, info in buckets.items():
        if not isinstance(info, dict):
            continue
        pct = info.get("remaining_pct")
        if pct is None:
            continue
        group_name = str(info.get("group") or "默认")
        window = str(info.get("window") or "")
        name = str(info.get("name") or "")
        short_group, short_win = _normalize_bucket_label(group_name, window, name)
        win_order = 0 if "5小时" == short_win else (1 if "每周" == short_win else 2)
        group_order = 0 if short_group == "Gemini" else (1 if short_group == "Claude/GPT" else 2)
        items.append(
            {
                "id": str(bucket_id),
                "group": group_name,
                "short_group": short_group,
                "window": window,
                "short_window": short_win,
                "remaining_pct": max(0.0, min(100.0, float(pct))),
                "reset_time": info.get("reset_time"),
                "_sort": (group_order, short_group, win_order, str(bucket_id)),
            }
        )
    items.sort(key=lambda item: item["_sort"])
    for item in items:
        item.pop("_sort", None)
    return items


def fetch_usage_snapshot(
    cfg: BridgeConfig, timeout_sec: int = 20
) -> tuple[bool, dict[str, Any] | None, str]:
    """只读调用 `agy usage --json`，返回结构化快照与纯文本摘要（不耗模型额度）。"""
    try:
        proc = _run_hidden(
            [cfg.agy_exe, "usage", "--json"],
            timeout_sec=timeout_sec,
            env=_build_child_env(),
        )
    except FileNotFoundError:
        return False, None, f"未找到 agy: {cfg.agy_exe}"
    except subprocess.TimeoutExpired:
        return False, None, f"查询超时（{timeout_sec}s）"
    except Exception as exc:
        return False, None, f"查询失败: {exc}"

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        msg = detail[0] if detail else f"code={proc.returncode}"
        return False, None, f"查询失败: {msg[:80]}"

    raw = (proc.stdout or "").strip()
    if not raw:
        return False, None, "返回为空"
    try:
        parsed = json.loads(raw)
        snap = _parse_usage_snapshot(parsed)
    except Exception as exc:
        return False, None, f"解析失败: {exc}"

    items = extract_quota_items(snap)
    if not items:
        summary = (snap.get("summary") or "").replace("\n", " ").strip()
        return True, snap, summary[:120] or "暂无配额桶数据"

    grouped: dict[str, list[str]] = {}
    for item in items:
        grouped.setdefault(item["group"], []).append(
            f"{item['short_window']} {item['remaining_pct']:.1f}%"
        )
    lines = [f"{g}: {' | '.join(vals)}" for g, vals in grouped.items()]
    return True, snap, "\n".join(lines[:3])


def fetch_usage_summary(cfg: BridgeConfig, timeout_sec: int = 20) -> tuple[bool, str]:
    """只读调用 `agy usage --json` 并格式化为简洁配额摘要（兼容旧接口）。"""
    ok, _snap, summary = fetch_usage_snapshot(cfg, timeout_sec=timeout_sec)
    return ok, summary


def load_recent_tasks(limit: int = 100) -> list[dict[str, Any]]:
    """只读加载 `state/tasks.json` 最近任务（兼容 dict 与 list 结构）。"""
    if not TASKS_PATH.exists():
        return []
    try:
        data = json.loads(TASKS_PATH.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []

    records: list[dict[str, Any]] = []
    if isinstance(data, dict):
        for tid, item in data.items():
            if isinstance(item, dict):
                rec = dict(item)
                rec.setdefault("task_id", tid)
                records.append(rec)
    elif isinstance(data, list):
        records = [item for item in data if isinstance(item, dict)]

    records.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
    return records[:limit]


def read_text_file_tail(path: Path, max_lines: int = 150, max_bytes: int = 256 * 1024) -> str:
    """只读读取任意文本日志文件末尾指定行数（限制最大字节数防止大文件卡顿）。"""
    if not path.exists():
        return f"（日志文件尚未生成：{path}）"
    try:
        file_size = path.stat().st_size
        read_bytes = min(file_size, max_bytes)
        with open(path, "rb") as fh:
            if file_size > read_bytes:
                fh.seek(file_size - read_bytes)
            chunk = fh.read()
        text = chunk.decode("utf-8", errors="replace")
        lines = text.splitlines()
        if file_size > read_bytes and lines:
            # 丢弃可能被字节截断的首行
            lines = lines[1:]
        return "\n".join(lines[-max_lines:])
    except Exception as exc:
        return f"（读取日志失败：{exc}）"


def read_log_tail(max_lines: int = 150) -> str:
    """只读读取 `state/server.log` 末尾指定行数。"""
    return read_text_file_tail(LOG_PATH, max_lines=max_lines)


def summarize_security_log(text: str) -> dict[str, int]:
    """统计安全审计日志片段中的核心事件数量。"""
    counts = {
        "total": 0,
        "probe_blocked": 0,
        "auth_or_rate": 0,
        "restart": 0,
        "other": 0,
    }
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("（"):
            continue
        counts["total"] += 1
        match = _SECURITY_EVENT_RE.search(line)
        event = match.group(1).lower() if match else ""
        if "probe" in event:
            counts["probe_blocked"] += 1
        elif any(k in event for k in ("fail", "deny", "denied", "block", "limit", "lock", "reject", "unauth")):
            counts["auth_or_rate"] += 1
        elif "restart" in event:
            counts["restart"] += 1
        else:
            counts["other"] += 1
    return counts


def filter_log_lines(text: str, keyword: str = "") -> str:
    """按关键字（不区分大小写）过滤日志文本行。"""
    kw = (keyword or "").strip().lower()
    if not kw:
        return text
    matched = [line for line in text.splitlines() if kw in line.lower()]
    if not matched:
        return f"（当前窗口内无匹配关键字「{keyword.strip()}」的日志行）"
    return "\n".join(matched)


def _format_local_time(iso_str: str | None) -> str:
    """将 ISO UTC 时间戳转换为本地短时间格式。"""
    if not iso_str:
        return "-"
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return dt.astimezone().strftime("%m-%d %H:%M:%S")
    except Exception:
        return str(iso_str)[:19]


def format_token_count(token_usage: Any) -> str:
    """将 `token_usage` 字典格式化为紧凑可读的总 Token 数。"""
    if not isinstance(token_usage, dict) or not token_usage:
        return "-"
    total = token_usage.get("total_tokens")
    if not isinstance(total, (int, float)):
        inp = token_usage.get("input_tokens") or 0
        out = token_usage.get("output_tokens") or 0
        if isinstance(inp, (int, float)) and isinstance(out, (int, float)) and (inp or out):
            total = inp + out
        else:
            return "-"
    total_val = int(total)
    if total_val >= 1_000_000:
        return f"{total_val / 1_000_000:.2f}M"
    if total_val >= 1_000:
        return f"{total_val / 1_000:.1f}k"
    return str(total_val)


def format_token_detail(token_usage: Any) -> str | None:
    """将 `token_usage` 格式化为可读明细字符串，用于任务详情展示。"""
    if not isinstance(token_usage, dict) or not token_usage:
        return None
    parts: list[str] = []
    field_labels = (
        ("total_tokens", "总计"),
        ("input_tokens", "输入"),
        ("output_tokens", "输出"),
        ("thinking_tokens", "思考"),
        ("cache_read_tokens", "缓存命中"),
    )
    for key, label in field_labels:
        val = token_usage.get(key)
        if isinstance(val, (int, float)):
            parts.append(f"{label}: {int(val):,}")
    if not parts:
        return json.dumps(token_usage, ensure_ascii=False)
    return " | ".join(parts)


def compute_display_elapsed(rec: dict[str, Any], now_utc: datetime | None = None) -> tuple[str, float]:
    """计算任务展示耗时（运行中任务实时估算已运行时长）。"""
    status = str(rec.get("status") or "")
    elapsed = rec.get("elapsed_sec")
    if status == "running":
        started = rec.get("started_at") or rec.get("created_at")
        if started:
            try:
                dt = datetime.fromisoformat(str(started).replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                now = now_utc or datetime.now(timezone.utc)
                if now.tzinfo is None:
                    now = now.replace(tzinfo=timezone.utc)
                sec = max(0.0, (now - dt).total_seconds())
                return f"{sec:.0f}s…", sec
            except Exception:
                pass
    if isinstance(elapsed, (int, float)):
        sec = float(elapsed)
        if sec >= 60.0:
            mins, rem = divmod(int(round(sec)), 60)
            return f"{mins}m{rem:02d}s", sec
        return f"{sec:.1f}s", sec
    return "-", 0.0


def max_quota_drop_pct(delta: Any) -> float:
    """返回任务配额最大单桶消耗幅度（正数，例如 -5.97% 返回 5.97）。"""
    if not isinstance(delta, dict) or not delta:
        return 0.0
    drops = [-float(v) for v in delta.values() if isinstance(v, (int, float)) and v < 0]
    return max(drops) if drops else 0.0


def filter_tasks(
    tasks: list[dict[str, Any]],
    status_filter: str = "all",
    query: str = "",
) -> list[dict[str, Any]]:
    """按状态分类与关键字过滤任务列表。"""
    sf = (status_filter or "all").strip().lower()
    kw = (query or "").strip().lower()

    result: list[dict[str, Any]] = []
    for rec in tasks:
        status = str(rec.get("status") or "").lower()
        if sf == "active" and status not in ACTIVE_STATUSES:
            continue
        if sf == "completed" and status != "completed":
            continue
        if sf == "failed" and status not in FAILURE_STATUSES:
            continue

        if kw:
            haystack = "\n".join(
                str(rec.get(k) or "")
                for k in (
                    "task_id",
                    "workspace",
                    "model",
                    "mode",
                    "conversation_id",
                    "prompt",
                    "prompt_preview",
                    "error",
                )
            ).lower()
            if kw not in haystack:
                continue
        result.append(rec)
    return result


def format_task_detail_text(rec: dict[str, Any]) -> str:
    """格式化任务详情文本，优先展示完整 `prompt`，旧记录无 `prompt` 时回退 `prompt_preview`。"""
    full_prompt = rec.get("prompt")
    if full_prompt is None or full_prompt == "":
        full_prompt = rec.get("prompt_preview")

    sections = [
        ("任务 ID", rec.get("task_id")),
        ("状态", f"{STATUS_LABELS.get(str(rec.get('status') or ''), rec.get('status'))} ({rec.get('status')})"),
        ("创建时间", _format_local_time(rec.get("created_at"))),
        ("完成时间", _format_local_time(rec.get("finished_at"))),
        ("工作区", rec.get("workspace")),
        ("模式 / 模型", f"{rec.get('mode') or '-'} / {rec.get('model') or '默认'}"),
        ("PID / 退出码", f"{rec.get('pid') or '-'} / {rec.get('exit_code')}"),
        ("耗时(s)", rec.get("elapsed_sec")),
        ("Token 统计", format_token_detail(rec.get("token_usage"))),
        ("conversation_id", rec.get("conversation_id")),
        (
            "quota_delta_pct",
            json.dumps(rec.get("quota_delta_pct"), ensure_ascii=False, indent=2)
            if rec.get("quota_delta_pct")
            else None,
        ),
        ("prompt", full_prompt),
        ("error", rec.get("error")),
        ("stderr_tail", rec.get("stderr_tail")),
        ("response", rec.get("response")),
    ]
    parts: list[str] = []
    for title, val in sections:
        if val is None or val == "":
            continue
        parts.append(f"=== {title} ===\n{val}\n")
    return "\n".join(parts)


def _format_delta(delta: Any) -> str:
    """格式化配额差值字段。"""
    if not isinstance(delta, dict) or not delta:
        return "-"
    # 取变化幅度最大的一项展示，避免列过宽
    non_zero = [(k, v) for k, v in delta.items() if isinstance(v, (int, float)) and v != 0]
    if not non_zero:
        return "0.00%"
    non_zero.sort(key=lambda kv: abs(kv[1]), reverse=True)
    key, val = non_zero[0]
    short_key = key.split("-")[-1] if "-" in key else key[:8]
    return f"{short_key} {val:+.2f}%"


def _compact_workspace(ws: str) -> str:
    """列表列中紧凑展示工作区路径，兼顾盘符与末级目录名。"""
    raw = (ws or "").strip()
    if not raw:
        return "-"
    if len(raw) <= 28:
        return raw
    p = Path(raw)
    tail = p.name or raw
    parent = p.parent.name
    if parent:
        compact = f"…\\{parent}\\{tail}"
        return compact if len(compact) <= 30 else f"…\\{tail}"
    return f"…\\{tail}"


def _stop_port_listeners(port: int) -> list[int]:
    """通过 `netstat` + `taskkill` 结束指定 TCP 端口的监听进程树。"""
    killed: list[int] = []
    try:
        proc = _run_hidden(["netstat", "-ano", "-p", "TCP"], timeout_sec=5)
    except Exception:
        return killed
    if proc.returncode != 0:
        return killed

    suffix = f":{port}"
    pids: set[int] = set()
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, local_addr, state, pid_str = parts[0], parts[1], parts[3], parts[4]
        if proto.upper() == "TCP" and state.upper() == "LISTENING" and local_addr.endswith(suffix):
            try:
                pid = int(pid_str)
            except ValueError:
                continue
            if pid > 4 and pid != os.getpid():
                pids.add(pid)

    for pid in sorted(pids):
        _run_hidden(["taskkill", "/T", "/F", "/PID", str(pid)], timeout_sec=5)
        killed.append(pid)
    return killed


def _start_bridge_service(cfg: BridgeConfig) -> str:
    """启动或重启后台桥接服务（优先计划任务，不存在时兜底直接拉起 pythonw）。"""
    _run_hidden(["schtasks", "/End", "/TN", TASK_NAME], timeout_sec=8)
    killed = _stop_port_listeners(cfg.port)
    for _ in range(10):
        ok, _ = check_local_health(cfg.host, cfg.port, timeout_sec=0.4)
        if not ok:
            break
        time.sleep(0.3)

    query = _run_hidden(["schtasks", "/Query", "/TN", TASK_NAME], timeout_sec=5)
    if query.returncode == 0:
        res = _run_hidden(["schtasks", "/Run", "/TN", TASK_NAME], timeout_sec=8)
        if res.returncode != 0:
            raise RuntimeError(f"计划任务启动失败: {(res.stderr or res.stdout).strip()}")
        via = f"计划任务 {TASK_NAME}"
    else:
        exe = str(PYTHONW_EXE) if PYTHONW_EXE.exists() else sys.executable
        # 严禁将 DETACHED_PROCESS 与 CREATE_NO_WINDOW 混用（Windows 下互斥易致静默退出），
        # 参照 server.py / restart_worker.py 使用 CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP [| CREATE_BREAKAWAY_FROM_JOB]
        new_group_flag = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        breakaway_flag = getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0)
        primary_flags = NO_WINDOW_FLAG | new_group_flag | breakaway_flag
        fallback_flags = NO_WINDOW_FLAG | new_group_flag
        popen_kwargs: dict[str, Any] = {
            "cwd": str(BASE_DIR),
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "close_fds": True,
        }
        try:
            subprocess.Popen(
                [exe, str(DAEMON_SCRIPT)],
                creationflags=primary_flags,
                **popen_kwargs,
            )
        except (OSError, PermissionError):
            if fallback_flags == primary_flags:
                raise
            subprocess.Popen(
                [exe, str(DAEMON_SCRIPT)],
                creationflags=fallback_flags,
                **popen_kwargs,
            )
        via = "pythonw 兜底模式"

    for _ in range(16):
        time.sleep(0.4)
        ok, _ = check_local_health(cfg.host, cfg.port, timeout_sec=0.8)
        if ok:
            extra = f"（已替换旧 PID {killed}）" if killed else ""
            return f"桥接服务已通过{via}启动{extra}"
    return f"已触发{via}启动，请稍候观察状态灯"


def _stop_bridge_service(cfg: BridgeConfig) -> str:
    """停止计划任务并清理监听端口。"""
    _run_hidden(["schtasks", "/End", "/TN", TASK_NAME], timeout_sec=8)
    killed = _stop_port_listeners(cfg.port)
    if killed:
        return f"桥接服务已停止（清理 PID {killed}）"
    return "桥接服务已停止"


def _set_funnel_enabled(cfg: BridgeConfig, enabled: bool) -> str:
    """开关 Tailscale Funnel 公网暴露。"""
    exe = _find_tailscale_exe()
    if enabled:
        cmd = [exe, "funnel", "--bg", str(cfg.port)]
        ok_msg = f"Funnel 已开启（代理至本地 {cfg.port} 端口）"
    else:
        cmd = [exe, "funnel", "--https=443", "off"]
        ok_msg = "Funnel 公网暴露已关闭"
    proc = _run_hidden(cmd, timeout_sec=15)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(detail or f"命令退出码 {proc.returncode}")
    return ok_msg


class QuotaBarRow(tk.Frame):
    """单条配额进度条 + 百分比 + 重置倒计时行（纯 Canvas 绘制支持动态变色）。"""

    def __init__(self, parent: tk.Widget, item: dict[str, Any]) -> None:
        super().__init__(parent, bg="#ffffff")
        self.item = item
        pct = float(item.get("remaining_pct", 0.0))
        color = quota_severity_color(pct)
        label_text = f"{item.get('short_group', '')} {item.get('short_window', '')}".strip()

        top = tk.Frame(self, bg="#ffffff")
        top.pack(fill=tk.X)

        self.name_lbl = tk.Label(
            top,
            text=label_text,
            fg="#374151",
            bg="#ffffff",
            font=("Microsoft YaHei UI", 8, "bold"),
            anchor="w",
        )
        self.name_lbl.pack(side=tk.LEFT)

        self.pct_lbl = tk.Label(
            top,
            text=f"{pct:.1f}%",
            fg=color,
            bg="#ffffff",
            font=("Microsoft YaHei UI", 8, "bold"),
            anchor="e",
        )
        self.pct_lbl.pack(side=tk.RIGHT)

        self.countdown_lbl = tk.Label(
            top,
            text=format_reset_countdown(item.get("reset_time")),
            fg="#6b7280",
            bg="#ffffff",
            font=("Microsoft YaHei UI", 8),
            anchor="e",
        )
        self.countdown_lbl.pack(side=tk.RIGHT, padx=(6, 8))

        self.canvas = tk.Canvas(
            self,
            height=7,
            bg="#e5e7eb",
            highlightthickness=0,
            bd=0,
        )
        self.canvas.pack(fill=tk.X, pady=(2, 3))
        self._pct = pct
        self._color = color
        self.canvas.bind("<Configure>", lambda _e: self._redraw_bar())

    def _redraw_bar(self) -> None:
        width = max(1, self.canvas.winfo_width())
        height = max(1, self.canvas.winfo_height())
        fill_w = int(round(width * max(0.0, min(100.0, self._pct)) / 100.0))
        self.canvas.delete("all")
        self.canvas.create_rectangle(0, 0, width, height, fill="#e5e7eb", outline="")
        if fill_w > 0:
            self.canvas.create_rectangle(0, 0, fill_w, height, fill=self._color, outline="")

    def update_countdown(self, now_utc: datetime | None = None) -> None:
        self.countdown_lbl.configure(
            text=format_reset_countdown(self.item.get("reset_time"), now_utc=now_utc)
        )


class MonitorApp:
    """AGY MCP Bridge 本地监控上位机主窗口。"""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.cfg = load_config()
        self._closed = False
        self._refresh_busy = False
        self._log_busy = False
        self._action_busy = False
        self._usage_busy = False

        self._all_tasks: list[dict[str, Any]] = []
        self._tasks_by_id: dict[str, dict[str, Any]] = {}
        self._quota_rows: list[QuotaBarRow] = []
        self._usage_updated_at: str = ""

        # 多日志缓冲区，避免无变化时重绘抖动
        self._raw_logs: dict[str, str] = {"server": "", "security": "", "restart": ""}
        self._rendered_logs: dict[str, str] = {"server": "", "security": "", "restart": ""}

        self.root.title("AGY MCP Bridge 监控上位机")
        self.root.geometry("1200x780")
        self.root.minsize(920, 580)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._setup_style()
        self._build_ui()

        # 启动后立刻异步刷新状态、日志、配额与本地秒级倒计时
        self._schedule_status_refresh()
        self._schedule_log_refresh()
        self._schedule_local_tick()
        self._trigger_usage_refresh()

    def _setup_style(self) -> None:
        """配置清爽现代的 ttk 外观与高 DPI 友好字体。"""
        style = ttk.Style(self.root)
        for theme in ("vista", "clam"):
            if theme in style.theme_names():
                style.theme_use(theme)
                break
        self.root.configure(bg="#f3f5f8")
        style.configure("TFrame", background="#f3f5f8")
        style.configure("Card.TFrame", background="#ffffff", relief="solid", borderwidth=1)
        style.configure("CardTitle.TLabel", background="#ffffff", foreground="#4b5563", font=("Microsoft YaHei UI", 9))
        style.configure("CardValue.TLabel", background="#ffffff", foreground="#111827", font=("Microsoft YaHei UI", 10, "bold"))
        style.configure("CardSub.TLabel", background="#ffffff", foreground="#6b7280", font=("Microsoft YaHei UI", 8))
        style.configure("Status.TLabel", background="#f3f5f8", foreground="#374151", font=("Microsoft YaHei UI", 9))
        style.configure("Section.TLabel", background="#f3f5f8", foreground="#111827", font=("Microsoft YaHei UI", 9, "bold"))
        style.configure("Treeview", rowheight=26, font=("Microsoft YaHei UI", 9))
        style.configure("Treeview.Heading", font=("Microsoft YaHei UI", 9, "bold"))
        style.configure("TNotebook", background="#f3f5f8")
        style.configure("TNotebook.Tab", padding=(10, 4), font=("Microsoft YaHei UI", 9))

    def _build_ui(self) -> None:
        """构建主窗口布局。"""
        outer = ttk.Frame(self.root, padding=10)
        outer.pack(fill=tk.BOTH, expand=True)

        # 0. 安全策略与 skip_permissions 醒目警示横幅
        self.policy_banner = tk.Frame(outer, bg="#ecfdf5", highlightbackground="#86efac", highlightthickness=1)
        self.policy_banner.pack(fill=tk.X, pady=(0, 8))

        self.skip_perm_lbl = tk.Label(
            self.policy_banner,
            text="正在读取运行策略...",
            bg="#ecfdf5",
            fg="#166534",
            font=("Microsoft YaHei UI", 9, "bold"),
            padx=10,
            pady=5,
            anchor="w",
        )
        self.skip_perm_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        self.policy_meta_lbl = tk.Label(
            self.policy_banner,
            text="",
            bg="#ecfdf5",
            fg="#374151",
            font=("Microsoft YaHei UI", 8),
            padx=10,
            pady=5,
            anchor="e",
        )
        self.policy_meta_lbl.pack(side=tk.RIGHT)

        # 1. 顶部 3 张状态卡片（配额卡片赋予更宽权重以承载可视化进度条与倒计时）
        cards = ttk.Frame(outer)
        cards.pack(fill=tk.X, pady=(0, 8))
        cards.columnconfigure(0, weight=2)
        cards.columnconfigure(1, weight=2)
        cards.columnconfigure(2, weight=4)

        self.local_dot, self.local_val, self.local_sub = self._create_status_card(
            cards,
            0,
            f"本地桥接 ({self.cfg.host}:{self.cfg.port})",
            "检测中...",
            sub_initial="健康检查 /health",
            padx=(0, 6),
        )
        public_host = self.cfg.public_base_url.replace("https://", "").replace("http://", "").rstrip("/")
        self.funnel_dot, self.funnel_val, self.funnel_sub = self._create_status_card(
            cards,
            1,
            f"公网 Funnel ({public_host})",
            "检测中...",
            sub_initial="Tailscale HTTPS 443",
            padx=3,
        )
        self._build_quota_card(cards, 2, padx=(6, 0))

        # 2. 控制按钮栏
        btn_bar = ttk.Frame(outer)
        btn_bar.pack(fill=tk.X, pady=(0, 8))

        self.action_buttons: list[ttk.Button] = []
        buttons = [
            ("重启桥接", lambda: self._run_action("正在重启桥接服务...", lambda: _start_bridge_service(self.cfg))),
            ("停止桥接", self._confirm_stop_bridge),
            ("开启 Funnel", lambda: self._run_action("正在开启 Funnel...", lambda: _set_funnel_enabled(self.cfg, True))),
            ("关闭 Funnel", lambda: self._run_action("正在关闭 Funnel...", lambda: _set_funnel_enabled(self.cfg, False))),
            ("刷新配额", self._trigger_usage_refresh),
            ("打开项目目录", self._open_project_dir),
            ("立即刷新", self._manual_refresh_all),
        ]
        for text, cmd in buttons:
            btn = ttk.Button(btn_bar, text=text, command=cmd)
            btn.pack(side=tk.LEFT, padx=(0, 6))
            if text in {"重启桥接", "停止桥接", "开启 Funnel", "关闭 Funnel"}:
                self.action_buttons.append(btn)

        self.feedback_var = tk.StringVar(value="就绪")
        feedback_lbl = ttk.Label(btn_bar, textvariable=self.feedback_var, style="Status.TLabel")
        feedback_lbl.pack(side=tk.RIGHT)

        # 3. 中部可拖动上下分栏（任务看板 + 多标签实时日志）
        paned = ttk.PanedWindow(outer, orient=tk.VERTICAL)
        paned.pack(fill=tk.BOTH, expand=True)

        # 上区：任务列表 + 筛选搜索栏
        self._build_task_section(paned)

        # 下区：服务日志 / 安全审计 / 重启日志多标签面板
        self._build_log_section(paned)

    def _create_status_card(
        self,
        parent: ttk.Frame,
        column: int,
        title: str,
        initial: str,
        sub_initial: str = "",
        padx: tuple[int, int] | int = 0,
        wrap_len: int = 260,
    ) -> tuple[tk.Label, ttk.Label, ttk.Label]:
        """创建顶部单个基础状态卡片。"""
        card = ttk.Frame(parent, style="Card.TFrame", padding=(10, 8))
        card.grid(row=0, column=column, sticky="nsew", padx=padx)

        header_row = tk.Frame(card, bg="#ffffff")
        header_row.pack(fill=tk.X)

        dot = tk.Label(header_row, text="●", fg="#9ca3af", bg="#ffffff", font=("Microsoft YaHei UI", 11))
        dot.pack(side=tk.LEFT, padx=(0, 6))
        title_lbl = tk.Label(
            header_row,
            text=title,
            fg="#4b5563",
            bg="#ffffff",
            font=("Microsoft YaHei UI", 9),
            anchor="w",
        )
        title_lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        val_lbl = ttk.Label(card, text=initial, style="CardValue.TLabel", wraplength=wrap_len, justify=tk.LEFT)
        val_lbl.pack(fill=tk.X, pady=(4, 2))

        sub_lbl = ttk.Label(card, text=sub_initial, style="CardSub.TLabel", wraplength=wrap_len, justify=tk.LEFT)
        sub_lbl.pack(fill=tk.X)
        return dot, val_lbl, sub_lbl

    def _build_quota_card(self, parent: ttk.Frame, column: int, padx: tuple[int, int] | int = 0) -> None:
        """创建顶部配额可视化卡片（进度条 + 重置倒计时 + 预警色）。"""
        card = ttk.Frame(parent, style="Card.TFrame", padding=(10, 8))
        card.grid(row=0, column=column, sticky="nsew", padx=padx)

        header_row = tk.Frame(card, bg="#ffffff")
        header_row.pack(fill=tk.X)

        self.usage_dot = tk.Label(header_row, text="●", fg="#9ca3af", bg="#ffffff", font=("Microsoft YaHei UI", 11))
        self.usage_dot.pack(side=tk.LEFT, padx=(0, 6))

        tk.Label(
            header_row,
            text="Antigravity 配额（零消耗查询）",
            fg="#4b5563",
            bg="#ffffff",
            font=("Microsoft YaHei UI", 9),
            anchor="w",
        ).pack(side=tk.LEFT)

        self.usage_meta_lbl = tk.Label(
            header_row,
            text="",
            fg="#6b7280",
            bg="#ffffff",
            font=("Microsoft YaHei UI", 8),
            anchor="e",
        )
        self.usage_meta_lbl.pack(side=tk.RIGHT)

        self.usage_val = ttk.Label(
            card,
            text="加载中...",
            style="CardValue.TLabel",
            wraplength=460,
            justify=tk.LEFT,
        )
        self.usage_val.pack(fill=tk.X, pady=(4, 0))

        self.quota_bars_frame = tk.Frame(card, bg="#ffffff")
        self.quota_bars_frame.pack(fill=tk.BOTH, expand=True, pady=(4, 0))

    def _build_task_section(self, paned: ttk.PanedWindow) -> None:
        """构建任务看板：状态筛选 + 关键字搜索 + 快捷复制 + 增强表格。"""
        task_frame = ttk.Frame(paned, padding=(0, 2, 0, 6))

        # 标题与操作行
        task_header = ttk.Frame(task_frame)
        task_header.pack(fill=tk.X, pady=(0, 4))
        self.task_title_var = tk.StringVar(value="最近任务（只读 state/tasks.json，双击查看详情，右键快捷复制）")
        ttk.Label(task_header, textvariable=self.task_title_var, style="Section.TLabel").pack(side=tk.LEFT)

        ttk.Button(task_header, text="强制终止选中任务", command=self._kill_selected_task).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(task_header, text="复制 Response", command=lambda: self._copy_selected_field("response", "Response")).pack(
            side=tk.RIGHT, padx=(6, 0)
        )
        ttk.Button(task_header, text="复制 Prompt", command=lambda: self._copy_selected_field("prompt", "Prompt")).pack(
            side=tk.RIGHT, padx=(6, 0)
        )
        ttk.Button(task_header, text="查看详情", command=self._show_selected_detail).pack(side=tk.RIGHT)

        # 状态筛选 + 搜索栏
        filter_bar = ttk.Frame(task_frame)
        filter_bar.pack(fill=tk.X, pady=(0, 5))

        self.status_filter_var = tk.StringVar(value="all")
        self._filter_buttons: dict[str, ttk.Radiobutton] = {}
        filter_specs = [
            ("all", "全部"),
            ("active", "运行中"),
            ("completed", "已完成"),
            ("failed", "失败/终止"),
        ]
        for key, label in filter_specs:
            rb = ttk.Radiobutton(
                filter_bar,
                text=label,
                value=key,
                variable=self.status_filter_var,
                command=self._render_task_tree,
            )
            rb.pack(side=tk.LEFT, padx=(0, 10))
            self._filter_buttons[key] = rb

        ttk.Button(filter_bar, text="清空", width=5, command=self._reset_task_filters).pack(side=tk.RIGHT)
        self.task_search_var = tk.StringVar(value="")
        self.task_search_var.trace_add("write", lambda *_args: self._render_task_tree())
        search_entry = ttk.Entry(filter_bar, textvariable=self.task_search_var, width=28)
        search_entry.pack(side=tk.RIGHT, padx=(4, 6))
        ttk.Label(filter_bar, text="搜索任务:", style="Status.TLabel").pack(side=tk.RIGHT)

        # 任务表格
        tree_container = ttk.Frame(task_frame)
        tree_container.pack(fill=tk.BOTH, expand=True)

        columns = ("time", "status", "task_id", "workspace", "elapsed", "tokens", "delta", "prompt")
        self.tree = ttk.Treeview(tree_container, columns=columns, show="headings", selectmode="browse")
        col_specs = [
            ("time", "时间", 112, tk.W),
            ("status", "状态", 66, tk.CENTER),
            ("task_id", "任务 ID", 122, tk.W),
            ("workspace", "工作区", 170, tk.W),
            ("elapsed", "耗时", 68, tk.E),
            ("tokens", "Tokens", 68, tk.E),
            ("delta", "配额变化", 104, tk.E),
            ("prompt", "提示词预览", 340, tk.W),
        ]
        for col_id, title, width, anchor in col_specs:
            self.tree.heading(col_id, text=title)
            self.tree.column(col_id, width=width, anchor=anchor, stretch=(col_id == "prompt"))

        # 状态与高消耗高亮样式
        self.tree.tag_configure("running", foreground="#1d4ed8", background="#eff6ff")
        self.tree.tag_configure("queued", foreground="#2563eb", background="#f0f9ff")
        self.tree.tag_configure("completed", foreground="#15803d")
        self.tree.tag_configure("high_cost", foreground="#b45309", background="#fffbeb")
        self.tree.tag_configure("failed", foreground="#b91c1c", background="#fef2f2")
        self.tree.tag_configure("timeout", foreground="#b91c1c", background="#fef2f2")
        self.tree.tag_configure("interrupted", foreground="#b91c1c", background="#fef2f2")
        self.tree.tag_configure("cancelled", foreground="#6b7280")

        tree_scroll = ttk.Scrollbar(tree_container, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tree_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.bind("<Double-1>", lambda _evt: self._show_selected_detail())
        self.tree.bind("<Button-3>", self._show_task_context_menu)

        # 右键快捷菜单
        self.task_menu = tk.Menu(self.root, tearoff=0)
        self.task_menu.add_command(label="查看完整详情", command=self._show_selected_detail)
        self.task_menu.add_separator()
        self.task_menu.add_command(label="复制完整 Prompt", command=lambda: self._copy_selected_field("prompt", "Prompt"))
        self.task_menu.add_command(label="复制完整 Response", command=lambda: self._copy_selected_field("response", "Response"))
        self.task_menu.add_command(
            label="复制 Conversation ID",
            command=lambda: self._copy_selected_field("conversation_id", "Conversation ID"),
        )
        self.task_menu.add_command(label="复制 Task ID", command=lambda: self._copy_selected_field("task_id", "Task ID"))
        self.task_menu.add_separator()
        self.task_menu.add_command(label="打开任务工作区目录", command=self._open_selected_workspace)
        self.task_menu.add_command(label="强制终止选中任务", command=self._kill_selected_task)

        paned.add(task_frame, weight=3)

    def _build_log_section(self, paned: ttk.PanedWindow) -> None:
        """构建下区多日志面板（服务日志 + 安全审计日志 + 重启日志 + 过滤高亮）。"""
        log_frame = ttk.Frame(paned, padding=(0, 6, 0, 0))

        log_header = ttk.Frame(log_frame)
        log_header.pack(fill=tk.X, pady=(0, 4))

        ttk.Label(log_header, text="实时日志与安全审计", style="Section.TLabel").pack(side=tk.LEFT)

        self.sec_badge_var = tk.StringVar(value="")
        ttk.Label(log_header, textvariable=self.sec_badge_var, style="Status.TLabel").pack(side=tk.LEFT, padx=(12, 0))

        ttk.Button(log_header, text="打开当前日志", command=self._open_active_log_file).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(log_header, text="复制当前视图", command=self._copy_active_log).pack(side=tk.RIGHT, padx=(6, 0))

        self.auto_scroll_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(log_header, text="自动滚到底部", variable=self.auto_scroll_var).pack(side=tk.RIGHT, padx=(6, 4))

        self.log_lines_var = tk.IntVar(value=200)
        lines_combo = ttk.Combobox(
            log_header,
            textvariable=self.log_lines_var,
            values=(150, 200, 350, 500),
            width=5,
            state="readonly",
        )
        lines_combo.pack(side=tk.RIGHT, padx=(2, 6))
        lines_combo.bind("<<ComboboxSelected>>", lambda _e: self._refresh_log_once(force=True))
        ttk.Label(log_header, text="行数:", style="Status.TLabel").pack(side=tk.RIGHT)

        self.log_filter_var = tk.StringVar(value="")
        self.log_filter_var.trace_add("write", lambda *_args: self._rerender_all_logs())
        ttk.Entry(log_header, textvariable=self.log_filter_var, width=20).pack(side=tk.RIGHT, padx=(4, 8))
        ttk.Label(log_header, text="过滤:", style="Status.TLabel").pack(side=tk.RIGHT)

        self.log_notebook = ttk.Notebook(log_frame)
        self.log_notebook.pack(fill=tk.BOTH, expand=True)

        self._log_widgets: dict[str, tk.Text] = {}
        tabs = [
            ("server", "服务日志 (server.log)"),
            ("security", "安全审计 (security.log)"),
            ("restart", "重启记录 (restart.log)"),
        ]
        for key, title in tabs:
            tab = ttk.Frame(self.log_notebook)
            self.log_notebook.add(tab, text=title)
            widget = self._create_log_text_widget(tab)
            self._log_widgets[key] = widget

        # 保留 `self.log_text` 属性引用服务日志控件以兼容外部访问
        self.log_text = self._log_widgets["server"]
        paned.add(log_frame, weight=2)

    def _create_log_text_widget(self, parent: ttk.Frame) -> tk.Text:
        """创建带垂直/水平滚动条与语义高亮的暗色日志文本框。"""
        container = ttk.Frame(parent)
        container.pack(fill=tk.BOTH, expand=True)

        text = tk.Text(
            container,
            wrap=tk.NONE,
            bg="#181c22",
            fg="#d4d8e0",
            insertbackground="#d4d8e0",
            font=("Consolas", 9),
            relief=tk.FLAT,
            borderwidth=0,
            state=tk.DISABLED,
        )
        y_scroll = ttk.Scrollbar(container, orient=tk.VERTICAL, command=text.yview)
        x_scroll = ttk.Scrollbar(container, orient=tk.HORIZONTAL, command=text.xview)
        text.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)

        text.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        container.rowconfigure(0, weight=1)
        container.columnconfigure(0, weight=1)

        text.tag_configure("err", foreground="#f87171")
        text.tag_configure("warn", foreground="#fbbf24")
        text.tag_configure("info", foreground="#60a5fa")
        text.tag_configure("ok", foreground="#4ade80")
        text.tag_configure("muted", foreground="#9ca3af")
        return text

    def _set_feedback(self, text: str) -> None:
        if not self._closed:
            self.feedback_var.set(text)

    def _copy_to_clipboard(self, content: str, label: str) -> None:
        """复制文本到系统剪贴板并更新顶部状态反馈。"""
        if not content:
            self._set_feedback(f"{label} 为空，未复制")
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(content)
            self.root.update_idletasks()
            self._set_feedback(f"已复制 {label}（{len(content)} 字符）")
        except Exception as exc:
            self._set_feedback(f"复制失败: {exc}")

    def _set_action_buttons_enabled(self, enabled: bool) -> None:
        state = tk.NORMAL if enabled else tk.DISABLED
        for btn in self.action_buttons:
            btn.configure(state=state)

    def _confirm_stop_bridge(self) -> None:
        if messagebox.askyesno("确认停止", "停止后 Gemini 将暂时无法调用本机 agy，确定停止桥接服务吗？"):
            self._run_action("正在停止桥接服务...", lambda: _stop_bridge_service(self.cfg))

    def _run_action(self, pending_msg: str, func: Any) -> None:
        """在后台线程执行控制操作，完成后刷新状态。"""
        if self._action_busy:
            self._set_feedback("上一项操作仍在执行，请稍候...")
            return
        self._action_busy = True
        self._set_action_buttons_enabled(False)
        self._set_feedback(pending_msg)

        def worker() -> None:
            try:
                result_msg = func()
                ok = True
            except Exception as exc:
                result_msg = f"操作失败: {exc}"
                ok = False
            self.root.after(0, lambda: self._on_action_done(ok, str(result_msg)))

        threading.Thread(target=worker, daemon=True).start()

    def _on_action_done(self, ok: bool, msg: str) -> None:
        self._action_busy = False
        if self._closed:
            return
        self._set_action_buttons_enabled(True)
        self._set_feedback(msg if ok else msg[:90])
        if not ok:
            messagebox.showerror("操作失败", msg)
        self._refresh_status_once()
        self._refresh_log_once(force=True)

    def _trigger_usage_refresh(self) -> None:
        """异步查询一次 `agy usage --json`。"""
        if self._usage_busy:
            return
        self._usage_busy = True
        self.usage_dot.configure(fg="#d97706")
        self.usage_meta_lbl.configure(text="查询中...")
        if not self._quota_rows:
            self.usage_val.configure(text="正在查询配额...")

        def worker() -> None:
            ok, snap, summary = fetch_usage_snapshot(self.cfg)
            self.root.after(0, lambda: self._apply_usage(ok, snap, summary))

        threading.Thread(target=worker, daemon=True).start()

    def _apply_usage(self, ok: bool, snap: dict[str, Any] | None, summary: str) -> None:
        self._usage_busy = False
        if self._closed:
            return
        items = extract_quota_items(snap) if ok else []
        self._usage_updated_at = datetime.now().strftime("%H:%M:%S")
        self.usage_meta_lbl.configure(text=f"更新于 {self._usage_updated_at}" if ok else "查询失败")

        for child in self.quota_bars_frame.winfo_children():
            child.destroy()
        self._quota_rows.clear()

        if ok and items:
            min_pct = min(item["remaining_pct"] for item in items)
            self.usage_dot.configure(fg=quota_severity_color(min_pct))
            self.usage_val.pack_forget()
            for item in items[:4]:
                row = QuotaBarRow(self.quota_bars_frame, item)
                row.pack(fill=tk.X)
                self._quota_rows.append(row)
        else:
            self.usage_dot.configure(fg="#16a34a" if ok else "#dc2626")
            if not self.usage_val.winfo_ismapped():
                self.usage_val.pack(fill=tk.X, pady=(4, 0), before=self.quota_bars_frame)
            self.usage_val.configure(text=summary)

    def _manual_refresh_all(self) -> None:
        self._set_feedback("正在刷新状态与日志...")
        self._refresh_status_once()
        self._refresh_log_once(force=True)

    def _refresh_status_once(self) -> None:
        if self._closed or self._refresh_busy:
            return
        self._refresh_busy = True

        def worker() -> None:
            local_ok, local_text = check_local_health(self.cfg.host, self.cfg.port)
            funnel_ok, funnel_text = check_funnel_status()
            tasks = load_recent_tasks(limit=100)
            policy = read_runtime_policy(self.cfg)
            self.root.after(
                0,
                lambda: self._apply_status_update(local_ok, local_text, funnel_ok, funnel_text, tasks, policy),
            )

        threading.Thread(target=worker, daemon=True).start()

    def _schedule_status_refresh(self) -> None:
        if self._closed:
            return
        self._refresh_status_once()
        self.root.after(3000, self._schedule_status_refresh)

    def _schedule_local_tick(self) -> None:
        """每秒纯本地刷新配额倒计时与运行中任务计时（不发起任何外部命令）。"""
        if self._closed:
            return
        now_utc = datetime.now(timezone.utc)
        for row in self._quota_rows:
            row.update_countdown(now_utc=now_utc)
        if any(str(t.get("status") or "") == "running" for t in self._all_tasks):
            self._update_running_elapsed_cells(now_utc)
        self.root.after(1000, self._schedule_local_tick)

    def _update_running_elapsed_cells(self, now_utc: datetime) -> None:
        for tid in self.tree.get_children():
            rec = self._tasks_by_id.get(tid)
            if rec and str(rec.get("status") or "") == "running":
                elapsed_str, _ = compute_display_elapsed(rec, now_utc=now_utc)
                self.tree.set(tid, "elapsed", elapsed_str)

    def _apply_policy_banner(self, policy: dict[str, Any], active_count: int) -> None:
        skip = bool(policy.get("skip_permissions", False))
        mode = str(policy.get("default_mode") or "auto")
        max_conc = policy.get("max_concurrent_tasks", 2)
        block_self = "开" if policy.get("block_self_dir", True) else "关"
        dcr = "开" if policy.get("enable_dcr", False) else "关"

        if skip:
            bg, border, fg = "#fef2f2", "#ef4444", "#b91c1c"
            banner_text = "⚠ 警告：skip_permissions 已开启（免审批危险模式）— 使用完毕请记得在 config.json 关闭！"
        else:
            bg, border, fg = "#ecfdf5", "#86efac", "#166534"
            banner_text = "✓ 安全模式：skip_permissions 已关闭（默认权限审批生效）"

        meta_text = (
            f"模式: {mode}  |  活跃/并发上限: {active_count}/{max_conc}"
            f"  |  自目录保护: {block_self}  |  DCR: {dcr}  |  同步: {datetime.now().strftime('%H:%M:%S')}"
        )
        self.policy_banner.configure(bg=bg, highlightbackground=border)
        self.skip_perm_lbl.configure(text=banner_text, bg=bg, fg=fg)
        self.policy_meta_lbl.configure(text=meta_text, bg=bg, fg="#374151")

    def _apply_status_update(
        self,
        local_ok: bool,
        local_text: str,
        funnel_ok: bool,
        funnel_text: str,
        tasks: list[dict[str, Any]],
        policy: dict[str, Any],
    ) -> None:
        self._refresh_busy = False
        if self._closed:
            return
        now_str = datetime.now().strftime("%H:%M:%S")
        self.local_dot.configure(fg="#16a34a" if local_ok else "#dc2626")
        self.local_val.configure(text=local_text)
        self.local_sub.configure(text=f"健康探测正常 · {now_str}" if local_ok else f"服务未响应 · {now_str}")

        self.funnel_dot.configure(fg="#16a34a" if funnel_ok else "#6b7280")
        self.funnel_val.configure(text=funnel_text)
        self.funnel_sub.configure(text="公网 MCP 可访问" if funnel_ok else "当前仅限本机访问")

        self._all_tasks = tasks
        self._tasks_by_id = {str(t.get("task_id") or idx): t for idx, t in enumerate(tasks)}

        active_cnt = sum(1 for t in tasks if str(t.get("status") or "").lower() in ACTIVE_STATUSES)
        done_cnt = sum(1 for t in tasks if str(t.get("status") or "").lower() == "completed")
        fail_cnt = sum(1 for t in tasks if str(t.get("status") or "").lower() in FAILURE_STATUSES)

        self._filter_buttons["all"].configure(text=f"全部 ({len(tasks)})")
        self._filter_buttons["active"].configure(text=f"运行中 ({active_cnt})")
        self._filter_buttons["completed"].configure(text=f"已完成 ({done_cnt})")
        self._filter_buttons["failed"].configure(text=f"失败/终止 ({fail_cnt})")

        self._apply_policy_banner(policy, active_cnt)
        self._render_task_tree()

    def _reset_task_filters(self) -> None:
        self.status_filter_var.set("all")
        self.task_search_var.set("")
        self._render_task_tree()

    def _render_task_tree(self) -> None:
        """按当前筛选条件与搜索词渲染任务表格并保留选中项。"""
        selected = self.tree.selection()
        selected_id = selected[0] if selected else None

        filtered = filter_tasks(
            self._all_tasks,
            status_filter=self.status_filter_var.get(),
            query=self.task_search_var.get(),
        )
        self.task_title_var.set(
            f"最近任务（显示 {len(filtered)}/{len(self._all_tasks)} 条，只读 state/tasks.json，双击详情/右键复制）"
        )

        new_ids = [str(t.get("task_id") or idx) for idx, t in enumerate(filtered)]
        existing_ids = list(self.tree.get_children())

        if existing_ids != new_ids:
            self.tree.delete(*existing_ids)
            for tid, rec in zip(new_ids, filtered):
                self.tree.insert(
                    "",
                    tk.END,
                    iid=tid,
                    values=self._task_row_values(rec),
                    tags=self._task_row_tags(rec),
                )
        else:
            for tid, rec in zip(new_ids, filtered):
                self.tree.item(tid, values=self._task_row_values(rec), tags=self._task_row_tags(rec))

        if selected_id and self.tree.exists(selected_id):
            self.tree.selection_set(selected_id)

    def _task_row_tags(self, rec: dict[str, Any]) -> tuple[str, ...]:
        status = str(rec.get("status") or "").lower()
        if status == "completed" and max_quota_drop_pct(rec.get("quota_delta_pct")) >= 3.0:
            return ("high_cost",)
        return (status,) if status else ()

    def _task_row_values(self, rec: dict[str, Any]) -> tuple[str, ...]:
        status_raw = str(rec.get("status") or "")
        status_cn = STATUS_LABELS.get(status_raw, status_raw or "-")
        ws = _compact_workspace(str(rec.get("workspace") or "-"))
        elapsed_str, elapsed_sec = compute_display_elapsed(rec)
        if status_raw == "completed" and elapsed_sec >= 180.0:
            elapsed_str = f"⏱{elapsed_str}"
        tok_str = format_token_count(rec.get("token_usage"))
        delta_str = _format_delta(rec.get("quota_delta_pct"))
        if max_quota_drop_pct(rec.get("quota_delta_pct")) >= 3.0:
            delta_str = f"🔥{delta_str}"

        prompt_src = rec.get("prompt_preview") or rec.get("prompt") or ""
        prompt = str(prompt_src).replace("\r", " ").replace("\n", " ").strip()
        if len(prompt) > 96:
            prompt = prompt[:96] + "..."
        return (
            _format_local_time(rec.get("created_at")),
            status_cn,
            str(rec.get("task_id") or "-"),
            ws,
            elapsed_str,
            tok_str,
            delta_str,
            prompt,
        )

    def _refresh_log_once(self, force: bool = False) -> None:
        if self._closed or self._log_busy:
            return
        self._log_busy = True
        max_lines = max(50, int(self.log_lines_var.get() or 200))

        def worker() -> None:
            logs = {
                "server": read_text_file_tail(LOG_PATH, max_lines=max_lines),
                "security": read_text_file_tail(SECURITY_LOG_PATH, max_lines=max_lines),
                "restart": read_text_file_tail(RESTART_LOG_PATH, max_lines=max_lines),
            }
            self.root.after(0, lambda: self._apply_logs(logs, force=force))

        threading.Thread(target=worker, daemon=True).start()

    def _schedule_log_refresh(self) -> None:
        if self._closed:
            return
        self._refresh_log_once()
        self.root.after(2000, self._schedule_log_refresh)

    def _apply_logs(self, logs: dict[str, str], force: bool = False) -> None:
        self._log_busy = False
        if self._closed:
            return
        changed = force or any(logs.get(k) != self._raw_logs.get(k) for k in ("server", "security", "restart"))
        self._raw_logs = logs
        sec_stats = summarize_security_log(logs.get("security", ""))
        self.sec_badge_var.set(
            f"安全审计近窗：总 {sec_stats['total']} | 探测拦截 {sec_stats['probe_blocked']}"
            f" | 鉴权/限流 {sec_stats['auth_or_rate']} | 重启 {sec_stats['restart']}"
        )
        if changed:
            self._rerender_all_logs()

    def _rerender_all_logs(self) -> None:
        kw = self.log_filter_var.get()
        for key, widget in self._log_widgets.items():
            filtered = filter_log_lines(self._raw_logs.get(key, ""), keyword=kw)
            if filtered == self._rendered_logs.get(key):
                continue
            self._rendered_logs[key] = filtered
            self._render_log_widget(key, widget, filtered)

    def _render_log_widget(self, log_key: str, widget: tk.Text, content: str) -> None:
        prev_view = widget.yview()
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        for idx, line in enumerate(content.splitlines()):
            prefix = "\n" if idx > 0 else ""
            tag = self._classify_log_line(log_key, line)
            if tag:
                widget.insert(tk.END, prefix + line, (tag,))
            else:
                widget.insert(tk.END, prefix + line)
        widget.configure(state=tk.DISABLED)
        if self.auto_scroll_var.get():
            widget.see(tk.END)
        elif prev_view:
            widget.yview_moveto(prev_view[0])

    @staticmethod
    def _classify_log_line(log_key: str, line: str) -> str:
        low = line.lower()
        if line.startswith("（"):
            return "muted"
        if log_key == "security":
            if any(k in low for k in ("auth_fail", "denied", "lockout", "rate_limit", "reject", "status=401", "status=403")):
                return "err"
            if "probe_blocked" in low or "status=404" in low:
                return "warn"
            if "restart" in low:
                return "info"
            return ""
        if any(k in low for k in (" error ", "critical", "traceback", "exception", "failed", "失败")):
            return "err"
        if any(k in low for k in (" warning ", " warn ", "超时", "timeout")):
            return "warn"
        if any(k in low for k in ("completed", "200 ok", "started", "已启动")):
            return "ok"
        return ""

    def _active_log_key(self) -> str:
        try:
            idx = self.log_notebook.index(self.log_notebook.select())
        except Exception:
            idx = 0
        return ("server", "security", "restart")[idx] if 0 <= idx < 3 else "server"

    def _get_selected_task(self) -> dict[str, Any] | None:
        sel = self.tree.selection()
        if not sel:
            return None
        return self._tasks_by_id.get(sel[0])

    def _show_task_context_menu(self, event: tk.Event[Any]) -> None:
        row_id = self.tree.identify_row(event.y)
        if row_id:
            self.tree.selection_set(row_id)
            self.tree.focus(row_id)
            try:
                self.task_menu.tk_popup(event.x_root, event.y_root)
            finally:
                self.task_menu.grab_release()

    def _copy_selected_field(self, field: str, label: str) -> None:
        rec = self._get_selected_task()
        if not rec:
            messagebox.showinfo("提示", "请先在列表中选中一条任务。")
            return
        if field == "prompt":
            val = rec.get("prompt") or rec.get("prompt_preview") or ""
        else:
            val = rec.get(field) or ""
        self._copy_to_clipboard(str(val), label)

    def _open_selected_workspace(self) -> None:
        rec = self._get_selected_task()
        if not rec:
            messagebox.showinfo("提示", "请先在列表中选中一条任务。")
            return
        ws = str(rec.get("workspace") or "").strip()
        if not ws or not Path(ws).exists():
            messagebox.showwarning("目录不存在", f"工作区目录不可访问：\n{ws or '-'}")
            return
        try:
            os.startfile(ws)
        except Exception as exc:
            messagebox.showerror("打开失败", str(exc))

    def _show_selected_detail(self) -> None:
        rec = self._get_selected_task()
        if not rec:
            messagebox.showinfo("提示", "请先在列表中选中一条任务。")
            return

        win = tk.Toplevel(self.root)
        win.title(f"任务详情 - {rec.get('task_id', '-')}")
        win.geometry("860x640")
        win.minsize(640, 440)
        win.configure(bg="#f3f5f8")

        # 顶部快捷复制与状态摘要工具栏
        bar = ttk.Frame(win, padding=(10, 8, 10, 4))
        bar.pack(fill=tk.X)

        status_raw = str(rec.get("status") or "")
        status_cn = STATUS_LABELS.get(status_raw, status_raw or "-")
        tok_str = format_token_count(rec.get("token_usage"))
        delta_str = _format_delta(rec.get("quota_delta_pct"))
        summary_text = f"状态: {status_cn}  |  Tokens: {tok_str}  |  配额变化: {delta_str}"
        ttk.Label(bar, text=summary_text, style="Section.TLabel").pack(side=tk.LEFT)

        full_text = format_task_detail_text(rec)
        full_prompt = str(rec.get("prompt") or rec.get("prompt_preview") or "")
        full_resp = str(rec.get("response") or "")
        conv_id = str(rec.get("conversation_id") or "")

        ttk.Button(bar, text="复制全部", command=lambda: self._copy_to_clipboard(full_text, "任务详情")).pack(
            side=tk.RIGHT, padx=(6, 0)
        )
        ttk.Button(bar, text="复制 Conv ID", command=lambda: self._copy_to_clipboard(conv_id, "Conversation ID")).pack(
            side=tk.RIGHT, padx=(6, 0)
        )
        ttk.Button(bar, text="复制 Response", command=lambda: self._copy_to_clipboard(full_resp, "Response")).pack(
            side=tk.RIGHT, padx=(6, 0)
        )
        ttk.Button(bar, text="复制 Prompt", command=lambda: self._copy_to_clipboard(full_prompt, "Prompt")).pack(
            side=tk.RIGHT
        )

        text = scrolledtext.ScrolledText(win, wrap=tk.WORD, font=("Consolas", 9), bg="#ffffff", fg="#111827")
        text.pack(fill=tk.BOTH, expand=True, padx=10, pady=(4, 10))
        text.insert(tk.END, full_text)
        text.configure(state=tk.DISABLED)

    def _kill_selected_task(self) -> None:
        rec = self._get_selected_task()
        if not rec:
            messagebox.showinfo("提示", "请先在列表中选中一条任务。")
            return
        status = str(rec.get("status") or "")
        pid = rec.get("pid")
        tid = rec.get("task_id")
        if status not in ACTIVE_STATUSES:
            messagebox.showinfo("提示", f"任务 {tid} 当前状态为「{STATUS_LABELS.get(status, status)}」，无需终止。")
            return
        if not isinstance(pid, int) or pid <= 4:
            messagebox.showwarning("无法终止", f"任务 {tid} 暂未记录有效 PID。")
            return
        if not messagebox.askyesno("确认强制终止", f"确定强制结束任务 {tid} 的进程树（PID={pid}）吗？"):
            return

        def do_kill() -> str:
            res = _run_hidden(["taskkill", "/T", "/F", "/PID", str(pid)], timeout_sec=8)
            if res.returncode != 0:
                detail = (res.stderr or res.stdout).strip()
                raise RuntimeError(detail or f"taskkill 返回码 {res.returncode}")
            return f"已终止任务 {tid}（PID={pid}）"

        self._run_action(f"正在终止任务 {tid}...", do_kill)

    def _open_project_dir(self) -> None:
        try:
            os.startfile(str(BASE_DIR))
        except Exception as exc:
            messagebox.showerror("打开失败", str(exc))

    def _open_active_log_file(self) -> None:
        path_map = {
            "server": LOG_PATH,
            "security": SECURITY_LOG_PATH,
            "restart": RESTART_LOG_PATH,
        }
        target = path_map.get(self._active_log_key(), LOG_PATH)
        if not target.exists():
            messagebox.showinfo("提示", f"日志文件尚未生成：\n{target}")
            return
        try:
            os.startfile(str(target))
        except Exception as exc:
            messagebox.showerror("打开失败", str(exc))

    def _copy_active_log(self) -> None:
        key = self._active_log_key()
        content = self._rendered_logs.get(key, "")
        self._copy_to_clipboard(content, f"{key}.log 当前视图")

    def _open_log_file(self) -> None:
        """打开服务主日志文件（保留旧方法名兼容）。"""
        if not LOG_PATH.exists():
            messagebox.showinfo("提示", f"日志文件尚未生成：\n{LOG_PATH}")
            return
        try:
            os.startfile(str(LOG_PATH))
        except Exception as exc:
            messagebox.showerror("打开失败", str(exc))

    def _on_close(self) -> None:
        self._closed = True
        self.root.destroy()


def _detect_windows_dark_mode() -> bool:
    """读取 Windows 应用深浅色偏好，用于窗口初始背景与标题栏主题同步。"""
    if os.name != "nt":
        return False
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        ) as key:
            value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            return int(value) == 0
    except Exception:
        return False


def _apply_win11_titlebar_theme(hwnd: int, is_dark: bool) -> bool:
    """通过 Windows DWM API 同步窗口标题栏深浅色（支持 Windows 11 及新版 Windows 10）。"""
    if os.name != "nt" or not hwnd:
        return False
    try:
        dwmapi = ctypes.windll.dwmapi
        value = ctypes.c_int(1 if is_dark else 0)
        # 属性 20 适用于 Windows 11 / Win10 2004+，属性 19 兼容更早期 Win10
        for attr in (20, 19):
            hr = dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd),
                ctypes.c_uint(attr),
                ctypes.byref(value),
                ctypes.sizeof(value),
            )
            if hr == 0:
                return True
    except Exception:
        return False
    return False


def _set_windows_clipboard(text: str) -> None:
    """无黑框将 UTF-8 文本写入系统剪贴板（用于本地 WebView 可靠复制）。"""
    if os.name == "nt":
        proc = subprocess.run(
            ["clip.exe"],
            input=text.encode("utf-16le"),
            capture_output=True,
            timeout=5,
            creationflags=NO_WINDOW_FLAG,
            check=False,
        )
        if proc.returncode == 0:
            return
    # 非 Windows 或 clip 异常时兜底使用 Tk 剪贴板
    tmp = tk.Tk()
    try:
        tmp.withdraw()
        tmp.clipboard_clear()
        tmp.clipboard_append(text)
        tmp.update()
    finally:
        tmp.destroy()


def build_task_view_record(rec: dict[str, Any], now_utc: datetime | None = None) -> dict[str, Any]:
    """将单条任务字典整理为前端展示结构（只读且完整保留 `format_task_detail_text` 输出）。"""
    status_raw = str(rec.get("status") or "")
    status_cn = STATUS_LABELS.get(status_raw, status_raw or "-")
    elapsed_str, elapsed_sec = compute_display_elapsed(rec, now_utc=now_utc)
    if status_raw == "completed" and elapsed_sec >= 180.0:
        elapsed_str = f"⏱{elapsed_str}"

    drop_pct = max_quota_drop_pct(rec.get("quota_delta_pct"))
    delta_str = _format_delta(rec.get("quota_delta_pct"))
    if drop_pct >= 3.0:
        delta_str = f"🔥{delta_str}"

    full_prompt = rec.get("prompt")
    if full_prompt is None or full_prompt == "":
        full_prompt = rec.get("prompt_preview") or ""
    full_prompt_str = str(full_prompt)
    prompt_single = full_prompt_str.replace("\r", " ").replace("\n", " ").strip()
    if len(prompt_single) > 96:
        prompt_single = prompt_single[:96] + "..."

    full_resp = str(rec.get("response") or "")
    conv_id = str(rec.get("conversation_id") or "")
    workspace = str(rec.get("workspace") or "")

    return {
        "task_id": str(rec.get("task_id") or "-"),
        "status": status_raw,
        "status_label": status_cn,
        "is_active": status_raw.lower() in ACTIVE_STATUSES,
        "created_at": rec.get("created_at"),
        "started_at": rec.get("started_at"),
        "created_local": _format_local_time(rec.get("created_at")),
        "workspace": workspace,
        "compact_workspace": _compact_workspace(workspace or "-"),
        "mode": str(rec.get("mode") or ""),
        "model": str(rec.get("model") or ""),
        "pid": rec.get("pid"),
        "elapsed_text": elapsed_str,
        "elapsed_sec": elapsed_sec,
        "tokens_text": format_token_count(rec.get("token_usage")),
        "delta_text": delta_str,
        "max_drop_pct": drop_pct,
        "prompt_preview_short": prompt_single,
        "prompt_full": full_prompt_str,
        "response_full": full_resp,
        "conversation_id": conv_id,
        "has_prompt": bool(full_prompt_str),
        "has_response": bool(full_resp),
        "has_conversation_id": bool(conv_id),
        "detail_text": format_task_detail_text(rec),
    }


# 允许弹出为独立游离窗口的三类面板规格（默认标题、宽高与最小尺寸）
_POPOUT_PANEL_SPECS: dict[str, dict[str, Any]] = {
    "tasks": {
        "title": "任务看板 - AGY MCP Bridge",
        "width": 1080,
        "height": 680,
        "min_size": (720, 440),
    },
    "logs": {
        "title": "实时日志与安全审计 - AGY MCP Bridge",
        "width": 1040,
        "height": 620,
        "min_size": (680, 380),
    },
    "detail": {
        "title": "任务详情 - AGY MCP Bridge",
        "width": 860,
        "height": 720,
        "min_size": (520, 420),
    },
}


def build_popout_url(panel_id: str, task_id: str = "") -> str:
    """构造游离窗口的本地 `file://` URI（严格零端口，仅附加 hash 路由参数）。"""
    panel = str(panel_id or "").strip().lower()
    if panel not in _POPOUT_PANEL_SPECS:
        raise ValueError(f"不支持的游离面板类型: {panel_id}")
    base_uri = WEB_INDEX_PATH.as_uri()
    frag = f"panel={urllib.parse.quote(panel, safe='')}"
    tid = str(task_id or "").strip()
    if panel == "detail" and tid:
        frag += f"&task_id={urllib.parse.quote(tid, safe='')}"
    return f"{base_uri}#{frag}"


class MonitorWebAPI:
    """暴露给 `pywebview` 前端的进程内 `js_api` 桥接对象（零网络端口、零敏感字段）。"""

    def __init__(
        self,
        cfg: BridgeConfig | None = None,
        *,
        notification_tracker: MonitorNotificationTracker | None = None,
        toast_dispatcher: WindowsToastDispatcher | None = None,
    ) -> None:
        self._cfg = cfg or load_config()
        self._window: Any = None
        self._action_lock = threading.Lock()
        self._popout_lock = threading.Lock()
        self._popout_windows: dict[str, Any] = {}
        self._is_dark: bool = _detect_windows_dark_mode()
        self._notification_tracker = notification_tracker or MonitorNotificationTracker(
            mode="all",
            muted=False,
            offline_threshold=3,
        )
        self._toast_dispatcher = toast_dispatcher or WindowsToastDispatcher()

    def _attach_window(self, window: Any) -> None:
        """绑定底层 pywebview 主窗口实例（内部私有，不向前端暴露）。"""
        self._window = window

    def _public_host(self) -> str:
        raw = str(self._cfg.public_base_url or "")
        return raw.replace("https://", "").replace("http://", "").rstrip("/")

    def _current_popout_ids(self) -> list[str]:
        with self._popout_lock:
            return sorted(self._popout_windows.keys())

    @staticmethod
    def _apply_theme_to_window(window: Any, is_dark: bool) -> bool:
        if window is None or os.name != "nt":
            return False
        try:
            native = getattr(window, "native", None)
            handle = getattr(native, "Handle", None)
            if handle is None:
                return False
            hwnd = int(handle.ToInt64()) if hasattr(handle, "ToInt64") else int(handle.ToInt32())
            return _apply_win11_titlebar_theme(hwnd, bool(is_dark))
        except Exception:
            return False

    @staticmethod
    def _focus_window(window: Any) -> None:
        if window is None:
            return
        try:
            if hasattr(window, "restore"):
                window.restore()
        except Exception:
            pass
        if os.name == "nt":
            try:
                native = getattr(window, "native", None)
                handle = getattr(native, "Handle", None)
                if handle is not None:
                    hwnd = int(handle.ToInt64()) if hasattr(handle, "ToInt64") else int(handle.ToInt32())
                    ctypes.windll.user32.ShowWindow(ctypes.c_void_p(hwnd), 9)
                    ctypes.windll.user32.SetForegroundWindow(ctypes.c_void_p(hwnd))
            except Exception:
                pass

    def _notify_main_window_popouts(self) -> None:
        """通知主窗口刷新游离面板状态，使已关闭的游离面板即时停靠归位。"""
        win = self._window
        if win is None:
            return
        popouts_json = json.dumps(self._current_popout_ids())
        try:
            win.evaluate_js(f"window.__agyOnPopoutStateChanged && window.__agyOnPopoutStateChanged({popouts_json});")
        except Exception:
            pass

    def _close_all_popouts(self) -> None:
        """主窗口关闭时清理所有游离窗口并停止通知后台线程，避免留下孤儿进程。"""
        with self._popout_lock:
            wins = list(self._popout_windows.values())
            self._popout_windows.clear()
        for win in wins:
            try:
                win.destroy()
            except Exception:
                pass
        try:
            self._toast_dispatcher.shutdown()
        except Exception:
            pass

    def focus_main_window(self) -> dict[str, Any]:
        """将监控上位机主窗口恢复并置前。"""
        self._focus_window(self._window)
        return {"ok": self._window is not None}

    def get_notification_prefs(self) -> dict[str, Any]:
        """返回当前后端生效的桌面通知模式与静音偏好。"""
        prefs = self._notification_tracker.get_preferences()
        return {"ok": True, **prefs}

    def set_notification_prefs(
        self,
        mode: str | None = None,
        muted: bool | None = None,
    ) -> dict[str, Any]:
        """同步前端通知偏好（模式：all/alerts_only/off；静音：bool）到后端状态机。"""
        prefs = self._notification_tracker.set_preferences(mode=mode, muted=muted)
        return {"ok": True, **prefs}

    def _dispatch_notifications(self, local_ok: bool, local_text: str, tasks_raw: list[dict[str, Any]]) -> None:
        """推进防打扰通知状态机，并通过后台守护线程异步发送原生 Toast（异常静默降级）。"""
        try:
            events = self._notification_tracker.observe(
                local_ok=local_ok,
                health_detail=local_text,
                tasks=tasks_raw,
            )
            if not events:
                return
            is_muted = self._notification_tracker.muted
            for event in events:
                self._toast_dispatcher.enqueue(event, muted=is_muted)
        except Exception as exc:
            _LOGGER.debug("通知状态机调度异常（已降级忽略）: %s", exc)

    def get_bootstrap(self) -> dict[str, Any]:
        """返回非敏感基础配置与运行策略（绝不返回密钥或口令）。"""
        return {
            "host": self._cfg.host,
            "port": self._cfg.port,
            "public_base_url": self._cfg.public_base_url,
            "public_host": self._public_host(),
            "policy": read_runtime_policy(self._cfg),
            "popouts": self._current_popout_ids(),
            "notification_prefs": self._notification_tracker.get_preferences(),
        }

    def get_popout_state(self) -> dict[str, Any]:
        """返回当前处于独立游离窗口状态的面板列表。"""
        return {"popouts": self._current_popout_ids()}

    def get_task_detail(self, task_id: str) -> dict[str, Any]:
        """只读读取单条任务完整展示数据，供游离详情窗口低频刷新使用。"""
        tid = str(task_id or "").strip()
        if not tid:
            return {"ok": False, "message": "未指定 task_id", "task": None}
        tasks_raw = load_recent_tasks(limit=200)
        rec = next((t for t in tasks_raw if str(t.get("task_id") or "") == tid), None)
        if not rec:
            return {"ok": False, "message": f"未找到任务 {tid}", "task": None}
        return {
            "ok": True,
            "task": build_task_view_record(rec, now_utc=datetime.now(timezone.utc)),
        }

    def get_status(self) -> dict[str, Any]:
        """实时采集本地健康状态、Funnel 状态、非敏感策略与最近任务列表。"""
        with ThreadPoolExecutor(max_workers=2) as pool:
            local_fut = pool.submit(check_local_health, self._cfg.host, self._cfg.port)
            funnel_fut = pool.submit(check_funnel_status)
            tasks_raw = load_recent_tasks(limit=100)
            policy = read_runtime_policy(self._cfg)
            local_ok, local_text = local_fut.result()
            funnel_ok, funnel_text = funnel_fut.result()

        self._dispatch_notifications(local_ok=local_ok, local_text=local_text, tasks_raw=tasks_raw)

        now_utc = datetime.now(timezone.utc)
        tasks_view = [build_task_view_record(rec, now_utc=now_utc) for rec in tasks_raw]

        active_cnt = sum(1 for t in tasks_raw if str(t.get("status") or "").lower() in ACTIVE_STATUSES)
        done_cnt = sum(1 for t in tasks_raw if str(t.get("status") or "").lower() == "completed")
        fail_cnt = sum(1 for t in tasks_raw if str(t.get("status") or "").lower() in FAILURE_STATUSES)

        return {
            "host": self._cfg.host,
            "port": self._cfg.port,
            "public_base_url": self._cfg.public_base_url,
            "public_host": self._public_host(),
            "local_ok": local_ok,
            "local_text": local_text,
            "funnel_ok": funnel_ok,
            "funnel_text": funnel_text,
            "policy": policy,
            "tasks": tasks_view,
            "popouts": self._current_popout_ids(),
            "counts": {
                "all": len(tasks_raw),
                "active": active_cnt,
                "completed": done_cnt,
                "failed": fail_cnt,
            },
            "synced_at": datetime.now().strftime("%H:%M:%S"),
        }

    def popout_panel(self, panel_id: str, task_id: str = "") -> dict[str, Any]:
        """将指定面板弹出为独立原生游离窗口（严格零端口 `file://` URI）。"""
        panel = str(panel_id or "").strip().lower()
        spec = _POPOUT_PANEL_SPECS.get(panel)
        if spec is None:
            return {"ok": False, "message": f"不支持的游离面板: {panel_id}", "popouts": self._current_popout_ids()}

        tid = str(task_id or "").strip()
        with self._popout_lock:
            existing = self._popout_windows.get(panel)

        if existing is not None:
            if panel == "detail" and tid:
                try:
                    existing.evaluate_js(
                        f"window.__agySelectDetailTask && window.__agySelectDetailTask({json.dumps(tid)});"
                    )
                except Exception:
                    pass
                try:
                    existing.set_title(f"任务详情 ({tid}) - AGY MCP Bridge")
                except Exception:
                    pass
            self._focus_window(existing)
            return {
                "ok": True,
                "panel": panel,
                "reused": True,
                "message": "已聚焦独立窗口",
                "popouts": self._current_popout_ids(),
            }

        try:
            import webview

            url = build_popout_url(panel, tid)
            title = f"任务详情 ({tid}) - AGY MCP Bridge" if (panel == "detail" and tid) else str(spec["title"])
            bg_color = "#1c1c1c" if self._is_dark else "#f3f3f3"

            # 使用 `file://` URI（is_local_url 返回 False），严禁触发内置 HTTP 端口
            pop_win = webview.create_window(
                title=title,
                url=url,
                js_api=self,
                width=int(spec["width"]),
                height=int(spec["height"]),
                min_size=tuple(spec["min_size"]),
                background_color=bg_color,
                text_select=True,
            )
            if pop_win is None:
                return {"ok": False, "message": "创建独立窗口失败", "popouts": self._current_popout_ids()}

            with self._popout_lock:
                self._popout_windows[panel] = pop_win

            def _on_pop_shown() -> None:
                self._apply_theme_to_window(pop_win, self._is_dark)

            def _on_pop_closed() -> None:
                removed = False
                with self._popout_lock:
                    if self._popout_windows.get(panel) is pop_win:
                        self._popout_windows.pop(panel, None)
                        removed = True
                if removed:
                    self._notify_main_window_popouts()

            try:
                pop_win.events.shown += _on_pop_shown
                pop_win.events.closed += _on_pop_closed
            except Exception:
                pass

            # 尝试立即同步一次标题栏主题（若窗口已完成创建）
            self._apply_theme_to_window(pop_win, self._is_dark)
            self._notify_main_window_popouts()
            return {
                "ok": True,
                "panel": panel,
                "reused": False,
                "message": "已弹出独立窗口",
                "popouts": self._current_popout_ids(),
            }
        except Exception as exc:
            return {"ok": False, "message": f"弹出独立窗口失败: {exc}", "popouts": self._current_popout_ids()}

    def dock_panel(self, panel_id: str) -> dict[str, Any]:
        """关闭指定（或全部）游离窗口并将面板停靠归位到主窗口。"""
        panel = str(panel_id or "").strip().lower()
        targets: list[Any] = []
        with self._popout_lock:
            if panel == "all":
                targets = list(self._popout_windows.values())
                self._popout_windows.clear()
            elif panel in self._popout_windows:
                targets = [self._popout_windows.pop(panel)]

        for win in targets:
            try:
                win.destroy()
            except Exception:
                pass

        self._notify_main_window_popouts()
        return {
            "ok": True,
            "panel": panel,
            "docked_count": len(targets),
            "popouts": self._current_popout_ids(),
        }

    def get_usage(self) -> dict[str, Any]:
        """只读调用 `agy usage --json` 返回配额进度条数据（零模型额度消耗）。"""
        ok, snap, summary = fetch_usage_snapshot(self._cfg)
        now_utc = datetime.now(timezone.utc)
        raw_items = extract_quota_items(snap) if ok else []
        items: list[dict[str, Any]] = []
        for item in raw_items:
            pct = float(item.get("remaining_pct", 0.0))
            enriched = dict(item)
            enriched["severity_color"] = quota_severity_color(pct)
            enriched["countdown"] = format_reset_countdown(item.get("reset_time"), now_utc=now_utc)
            items.append(enriched)
        return {
            "ok": ok,
            "summary": summary,
            "items": items,
            "updated_at": datetime.now().strftime("%H:%M:%S"),
        }

    def get_logs(self, max_lines: int = 200) -> dict[str, Any]:
        """只读获取服务日志、安全审计日志与重启日志尾部及安全统计。"""
        safe_lines = max(50, min(1000, int(max_lines or 200)))
        server_log = read_text_file_tail(LOG_PATH, max_lines=safe_lines)
        security_log = read_text_file_tail(SECURITY_LOG_PATH, max_lines=safe_lines)
        restart_log = read_text_file_tail(RESTART_LOG_PATH, max_lines=safe_lines)
        return {
            "logs": {
                "server": server_log,
                "security": security_log,
                "restart": restart_log,
            },
            "security_stats": summarize_security_log(security_log),
        }

    def run_service_action(self, action: str) -> dict[str, Any]:
        """按白名单执行服务控制动作，串行加锁避免并发冲突。"""
        actions = {
            "restart_bridge": lambda: _start_bridge_service(self._cfg),
            "stop_bridge": lambda: _stop_bridge_service(self._cfg),
            "funnel_on": lambda: _set_funnel_enabled(self._cfg, True),
            "funnel_off": lambda: _set_funnel_enabled(self._cfg, False),
        }
        handler = actions.get(str(action or "").strip())
        if handler is None:
            return {"ok": False, "message": f"未知服务操作: {action}"}
        if not self._action_lock.acquire(blocking=False):
            return {"ok": False, "message": "上一项操作仍在执行，请稍候"}
        try:
            msg = handler()
            return {"ok": True, "message": str(msg)}
        except Exception as exc:
            return {"ok": False, "message": f"操作失败: {exc}"}
        finally:
            self._action_lock.release()

    def kill_task(self, task_id: str) -> dict[str, Any]:
        """根据 `tasks.json` 只读定位活跃任务 PID 并强制结束其进程树。"""
        tid = str(task_id or "").strip()
        if not tid:
            return {"ok": False, "message": "无效的 task_id"}
        tasks = load_recent_tasks(limit=200)
        rec = next((t for t in tasks if str(t.get("task_id") or "") == tid), None)
        if not rec:
            return {"ok": False, "message": f"未找到任务 {tid}"}
        status = str(rec.get("status") or "")
        if status.lower() not in ACTIVE_STATUSES:
            return {"ok": False, "message": f"任务 {tid} 当前状态为「{STATUS_LABELS.get(status, status)}」，无需终止"}
        pid = rec.get("pid")
        if not isinstance(pid, int) or pid <= 4:
            return {"ok": False, "message": f"任务 {tid} 暂未记录有效 PID"}
        try:
            res = _run_hidden(["taskkill", "/T", "/F", "/PID", str(pid)], timeout_sec=8)
            if res.returncode != 0:
                detail = (res.stderr or res.stdout).strip()
                return {"ok": False, "message": detail or f"taskkill 返回码 {res.returncode}"}
            return {"ok": True, "message": f"已终止任务 {tid}（PID={pid}）"}
        except Exception as exc:
            return {"ok": False, "message": f"终止失败: {exc}"}

    def open_project_dir(self) -> dict[str, Any]:
        """在资源管理器中打开项目根目录。"""
        try:
            os.startfile(str(BASE_DIR))
            return {"ok": True, "message": "已打开项目目录"}
        except Exception as exc:
            return {"ok": False, "message": f"打开失败: {exc}"}

    def open_workspace(self, workspace: str) -> dict[str, Any]:
        """在资源管理器中打开指定任务的工作区目录。"""
        ws = str(workspace or "").strip()
        if not ws or not Path(ws).exists():
            return {"ok": False, "message": f"工作区目录不可访问: {ws or '-'}"}
        try:
            os.startfile(ws)
            return {"ok": True, "message": "已打开工作区目录"}
        except Exception as exc:
            return {"ok": False, "message": f"打开失败: {exc}"}

    def open_log_file(self, log_key: str) -> dict[str, Any]:
        """按白名单打开指定日志文件。"""
        path_map = {
            "server": LOG_PATH,
            "security": SECURITY_LOG_PATH,
            "restart": RESTART_LOG_PATH,
        }
        target = path_map.get(str(log_key or "").strip(), LOG_PATH)
        if not target.exists():
            return {"ok": False, "message": f"日志文件尚未生成: {target.name}"}
        try:
            os.startfile(str(target))
            return {"ok": True, "message": f"已打开 {target.name}"}
        except Exception as exc:
            return {"ok": False, "message": f"打开失败: {exc}"}

    def copy_text(self, text: str) -> dict[str, Any]:
        """将文本可靠写入系统剪贴板。"""
        content = str(text or "")
        if not content:
            return {"ok": False, "message": "内容为空"}
        try:
            _set_windows_clipboard(content)
            return {"ok": True, "message": f"已复制 {len(content)} 字符"}
        except Exception as exc:
            return {"ok": False, "message": f"复制失败: {exc}"}

    def set_titlebar_theme(self, is_dark: bool) -> dict[str, Any]:
        """同步主窗口与所有已弹出游离窗口的 Windows 11 标题栏深浅色外观。"""
        self._is_dark = bool(is_dark)
        if os.name != "nt":
            return {"ok": False}
        any_ok = self._apply_theme_to_window(self._window, self._is_dark)
        with self._popout_lock:
            pop_wins = list(self._popout_windows.values())
        for win in pop_wins:
            if self._apply_theme_to_window(win, self._is_dark):
                any_ok = True
        return {"ok": any_ok}


def _enable_high_dpi() -> None:
    """在 Windows 下开启每监视器高 DPI 感知。"""
    if os.name == "nt":
        for level in (2, 1):
            try:
                ctypes.windll.shcore.SetProcessDpiAwareness(level)
                break
            except Exception:
                continue


def _launch_tk_monitor() -> None:
    """启动原生 tkinter 监控窗口（`--tk` 兜底或 WebView 不可用时自动回退）。"""
    _enable_high_dpi()
    root = tk.Tk()
    MonitorApp(root)
    root.mainloop()


def _launch_webview_monitor() -> None:
    """启动零端口 pywebview 本地桌面壳（严格 `http_server=False` + `file://` URI）。"""
    if not WEB_INDEX_PATH.exists():
        raise FileNotFoundError(f"前端入口文件不存在: {WEB_INDEX_PATH}")

    import webview

    _enable_high_dpi()
    initial_dark = _detect_windows_dark_mode()
    initial_bg = "#1c1c1c" if initial_dark else "#f3f3f3"

    api = MonitorWebAPI(cfg=load_config())
    # 使用 `file://` URI 且强制 `http_server=False`，确保 pywebview 不启动任何本地 HTTP 端口
    window = webview.create_window(
        title="AGY MCP Bridge 监控上位机",
        url=WEB_INDEX_PATH.as_uri(),
        js_api=api,
        width=1240,
        height=800,
        min_size=(820, 560),
        background_color=initial_bg,
        text_select=True,
    )
    if window is None:
        raise RuntimeError("pywebview 窗口创建失败")
    api._attach_window(window)

    def _on_shown() -> None:
        api.set_titlebar_theme(initial_dark)

    def _on_closed() -> None:
        api._close_all_popouts()

    try:
        window.events.shown += _on_shown
        window.events.closed += _on_closed
    except Exception:
        pass

    WEBVIEW_STORAGE_DIR.mkdir(parents=True, exist_ok=True)
    webview.start(
        gui="edgechromium" if os.name == "nt" else None,
        debug=False,
        http_server=False,
        private_mode=False,
        storage_path=str(WEBVIEW_STORAGE_DIR),
    )


def main(argv: list[str] | None = None) -> None:
    """主入口：默认启动零端口 pywebview 桌面壳，支持 `--tk` 兜底及启动失败自动回退。"""
    parser = argparse.ArgumentParser(description="AGY MCP Bridge 本地监控上位机")
    parser.add_argument(
        "--tk",
        action="store_true",
        help="强制使用原生 tkinter 兜底界面",
    )
    args, _unknown = parser.parse_known_args(argv)

    if args.tk:
        _launch_tk_monitor()
        return

    try:
        _launch_webview_monitor()
    except Exception as exc:
        _LOGGER.warning("pywebview 启动失败，自动回退原生 Tk 界面: %s", exc)
        _launch_tk_monitor()


if __name__ == "__main__":
    main()
