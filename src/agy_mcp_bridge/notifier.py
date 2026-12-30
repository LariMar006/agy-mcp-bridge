"""Windows 原生 Toast 通知与防打扰状态机（零监听端口、无黑框、零新增第三方依赖）。

设计要点：
- 纯本地桌面通知通道：通过系统内置 `powershell.exe` + `CREATE_NO_WINDOW` 调用 WinRT
  `Windows.UI.Notifications.ToastNotificationManager`，严禁监听任何网络端口；
- 异步后台队列发送：独立守护线程消费有界队列，任何发送异常全部静默降级，绝不阻塞 UI 与轮询；
- 严格防打扰状态机：冷启动基线抑制、仅非终态->终态跃迁触发、`cancelled` 静默、防重复、
  `/health` 连续失败防抖与恢复单次提醒、敏感凭证脱敏与长度截断。
"""

from __future__ import annotations

import base64
import logging
import os
import queue
import re
import subprocess
import threading
from dataclasses import dataclass
from typing import Any, Callable
from xml.sax.saxutils import escape as xml_escape

_LOGGER = logging.getLogger(__name__)

# Windows 下禁止弹出控制台黑框
NO_WINDOW_FLAG = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

# Windows 10/11 预注册的合法 AUMID，无需改注册表或管理员权限即可稳定弹出原生 Toast
DEFAULT_TOAST_APP_ID = (
    r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"
)

# 支持的通知模式
VALID_NOTIFY_MODES = ("all", "alerts_only", "off")

# 任务状态集合
NON_TERMINAL_STATUSES = frozenset({"queued", "running"})
NOTIFY_TERMINAL_STATUSES = frozenset({"completed", "failed", "timeout", "interrupted"})
SILENT_TERMINAL_STATUSES = frozenset({"cancelled"})

# Windows 原生提示音事件 URI
SOUND_DEFAULT = "ms-winsoundevent:Notification.Default"
SOUND_ALERT = "ms-winsoundevent:Notification.Default"

# 敏感凭证脱敏正则（确保通知正文绝不泄露密钥、口令或令牌）
_SENSITIVE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(
        r"(?i)\b(oauth_client_secret|approval_passcode|client_secret|api[_-]?key|access[_-]?token|"
        r"refresh[_-]?token|password|passwd|secret|token)\s*[:=]\s*['\"]?[^\s,;'\"]{4,}['\"]?"
    ),
    re.compile(r"\b(?:sk|pk|ghp|gho|glpat|xoxb|xoxp)-[A-Za-z0-9_-]{10,}\b"),
)

_TERMINAL_STATUS_TITLES = {
    "completed": "任务已完成",
    "failed": "任务执行失败",
    "timeout": "任务执行超时",
    "interrupted": "任务已中断",
}


@dataclass(frozen=True)
class NotificationEvent:
    """单条待发送的系统通知事件。"""

    kind: str
    title: str
    body: str
    is_alert: bool = False
    sound: str = SOUND_DEFAULT
    dedupe_key: str = ""


def sanitize_notification_text(text: Any, max_len: int = 80) -> str:
    """对通知文本做空白折叠、敏感凭证脱敏与长度截断。"""
    raw = str(text or "")
    collapsed = re.sub(r"\s+", " ", raw).strip()
    if not collapsed:
        return ""
    masked = collapsed
    for pattern in _SENSITIVE_PATTERNS:
        masked = pattern.sub("[已脱敏]", masked)
    if max_len > 1 and len(masked) > max_len:
        return masked[: max_len - 1].rstrip() + "…"
    return masked


def _compact_task_id(task_id: str) -> str:
    """将任务 ID 精简为适合 Toast 展示的短 ID。"""
    tid = str(task_id or "").strip()
    if len(tid) <= 22:
        return tid or "-"
    return tid[:21] + "…"


def _format_task_elapsed(rec: dict[str, Any]) -> str:
    """提取任务的紧凑耗时字符串。"""
    elapsed = rec.get("elapsed_sec")
    if not isinstance(elapsed, (int, float)) or elapsed < 0:
        return ""
    sec = float(elapsed)
    if sec >= 60.0:
        mins, rem = divmod(int(round(sec)), 60)
        return f"{mins}m{rem:02d}s"
    return f"{sec:.1f}s"


def _resolve_backend_label(rec: dict[str, Any]) -> str:
    """识别任务所属后端展示前缀。"""
    raw = str(rec.get("backend") or "").strip().lower()
    if raw == "codex":
        return "Codex"
    if raw == "agy":
        return "AGY"
    tid = str(rec.get("task_id") or "").strip().lower()
    return "Codex" if tid.startswith("codex_") else "AGY"


def build_toast_xml(
    title: str,
    body: str,
    muted: bool = False,
    sound: str = SOUND_DEFAULT,
) -> str:
    """构造严格 XML 转义后的 Windows WinRT Toast 载荷。"""
    safe_title = xml_escape(sanitize_notification_text(title, max_len=64) or "AGY MCP Bridge")
    lines = [
        xml_escape(sanitize_notification_text(line, max_len=110))
        for line in str(body or "").splitlines()
        if line.strip()
    ]
    if not lines:
        lines = [xml_escape("状态已更新")]
    # ToastGeneric 最多保留标题 + 2 行正文，防止弹窗臃肿
    text_nodes = [f"<text>{safe_title}</text>"] + [f"<text>{line}</text>" for line in lines[:2]]
    if muted:
        audio_node = '<audio silent="true" />'
    else:
        safe_sound = xml_escape(sound or SOUND_DEFAULT)
        audio_node = f'<audio src="{safe_sound}" />'
    return (
        '<toast duration="short">'
        "<visual>"
        '<binding template="ToastGeneric">'
        f"{''.join(text_nodes)}"
        "</binding>"
        "</visual>"
        f"{audio_node}"
        "</toast>"
    )


def send_windows_toast(
    title: str,
    body: str,
    *,
    muted: bool = False,
    sound: str = SOUND_DEFAULT,
    app_id: str = DEFAULT_TOAST_APP_ID,
    timeout_sec: float = 8.0,
) -> tuple[bool, str]:
    """无黑框发送一条 Windows 原生 WinRT Toast 通知，任何异常均安全降级。"""
    if os.name != "nt":
        return False, "非 Windows 平台，已跳过原生 Toast"

    toast_xml = build_toast_xml(title=title, body=body, muted=muted, sound=sound)
    xml_b64 = base64.b64encode(toast_xml.encode("utf-8")).decode("ascii")
    app_id_b64 = base64.b64encode(str(app_id or DEFAULT_TOAST_APP_ID).encode("utf-8")).decode("ascii")

    # 通过 Base64 传递 XML 与 AppId，彻底杜绝 PowerShell 引号转义或脚本注入风险
    ps_script = (
        "$ErrorActionPreference = 'Stop'\n"
        "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null\n"
        "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null\n"
        f"$xmlText = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{xml_b64}'))\n"
        f"$appId = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{app_id_b64}'))\n"
        "$xml = New-Object Windows.Data.Xml.Dom.XmlDocument\n"
        "$xml.LoadXml($xmlText)\n"
        "$toast = New-Object Windows.UI.Notifications.ToastNotification $xml\n"
        "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)\n"
    )
    encoded_cmd = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")

    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-EncodedCommand",
                encoded_cmd,
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            creationflags=NO_WINDOW_FLAG,
            check=False,
        )
    except FileNotFoundError:
        return False, "未找到 powershell.exe"
    except subprocess.TimeoutExpired:
        return False, f"原生 Toast 发送超时（{timeout_sec}s）"
    except Exception as exc:
        return False, f"原生 Toast 发送异常: {type(exc).__name__}: {exc}"

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip().splitlines()
        msg = err[0][:160] if err else f"exit={proc.returncode}"
        return False, f"原生 Toast 发送失败: {msg}"
    return True, "已发送 Windows 原生 Toast"


class MonitorNotificationTracker:
    """监控上位机通知防打扰状态机（纯内存状态，线程安全、零 IO、易于离线单测）。"""

    def __init__(
        self,
        *,
        mode: str = "all",
        muted: bool = False,
        offline_threshold: int = 3,
    ) -> None:
        self._lock = threading.Lock()
        self._mode = mode if mode in VALID_NOTIFY_MODES else "all"
        self._muted = bool(muted)
        self._offline_threshold = max(1, int(offline_threshold))

        # 任务状态基线与防重集合
        self._tasks_initialized = False
        self._task_statuses: dict[str, str] = {}
        self._notified_terminals: set[tuple[str, str]] = set()

        # 守护进程 /health 连续失败计数与失联告警状态
        self._consecutive_health_failures = 0
        self._daemon_offline_alerted = False

    @property
    def mode(self) -> str:
        with self._lock:
            return self._mode

    @property
    def muted(self) -> bool:
        with self._lock:
            return self._muted

    def get_preferences(self) -> dict[str, Any]:
        """返回当前通知模式与静音偏好。"""
        with self._lock:
            return {"mode": self._mode, "muted": self._muted}

    def set_preferences(
        self,
        *,
        mode: str | None = None,
        muted: bool | None = None,
    ) -> dict[str, Any]:
        """更新通知模式与静音偏好，忽略非法模式值。"""
        with self._lock:
            if mode is not None:
                norm = str(mode).strip().lower()
                if norm in VALID_NOTIFY_MODES:
                    self._mode = norm
            if muted is not None:
                self._muted = bool(muted)
            return {"mode": self._mode, "muted": self._muted}

    def _should_emit_locked(self, event: NotificationEvent) -> bool:
        if self._mode == "off":
            return False
        if self._mode == "alerts_only":
            return bool(event.is_alert)
        return True

    def observe_tasks(self, tasks: list[dict[str, Any]]) -> list[NotificationEvent]:
        """观测最新任务快照并返回应触发的终态通知事件列表。"""
        if not isinstance(tasks, list):
            return []

        with self._lock:
            # 1. 冷启动基线抑制：首次拉取只记录快照，绝不弹出历史任务通知
            if not self._tasks_initialized:
                for rec in tasks:
                    if not isinstance(rec, dict):
                        continue
                    tid = str(rec.get("task_id") or "").strip()
                    status = str(rec.get("status") or "").strip().lower()
                    if not tid:
                        continue
                    self._task_statuses[tid] = status
                    if status in NOTIFY_TERMINAL_STATUSES:
                        self._notified_terminals.add((tid, status))
                self._tasks_initialized = True
                return []

            # 2. 后续轮询：仅当非终态（queued/running）跃迁至可通知终态时触发
            emitted: list[NotificationEvent] = []
            for rec in tasks:
                if not isinstance(rec, dict):
                    continue
                tid = str(rec.get("task_id") or "").strip()
                curr = str(rec.get("status") or "").strip().lower()
                if not tid:
                    continue

                prev = self._task_statuses.get(tid)
                self._task_statuses[tid] = curr

                # 手动取消默认降噪，静默跳过
                if curr in SILENT_TERMINAL_STATUSES:
                    continue

                if prev not in NON_TERMINAL_STATUSES or curr not in NOTIFY_TERMINAL_STATUSES:
                    continue

                dedupe_pair = (tid, curr)
                if dedupe_pair in self._notified_terminals:
                    continue
                self._notified_terminals.add(dedupe_pair)

                event = self._build_task_event(rec, tid, curr)
                if self._should_emit_locked(event):
                    emitted.append(event)

            return emitted

    def observe_health(self, local_ok: bool, detail: str = "") -> list[NotificationEvent]:
        """观测 `/health` 结果，连续失败达到阈值才告警，失联期间不轰炸，恢复后单次提醒。"""
        with self._lock:
            if local_ok:
                self._consecutive_health_failures = 0
                if not self._daemon_offline_alerted:
                    return []
                self._daemon_offline_alerted = False
                event = NotificationEvent(
                    kind="daemon_recovered",
                    title="守护进程已恢复",
                    body="AGY MCP Bridge 本地 /health 健康检查已恢复在线",
                    is_alert=True,
                    sound=SOUND_DEFAULT,
                    dedupe_key="daemon_recovered",
                )
                return [event] if self._should_emit_locked(event) else []

            # 探测失败：累加连续失败计数
            self._consecutive_health_failures += 1
            if (
                self._consecutive_health_failures < self._offline_threshold
                or self._daemon_offline_alerted
            ):
                return []

            self._daemon_offline_alerted = True
            safe_detail = sanitize_notification_text(detail, max_len=48) or "未响应"
            event = NotificationEvent(
                kind="daemon_offline",
                title="守护进程失联告警",
                body=(
                    f"本地 /health 连续 {self._consecutive_health_failures} 次探测失败"
                    f"（{safe_detail}）"
                ),
                is_alert=True,
                sound=SOUND_ALERT,
                dedupe_key="daemon_offline",
            )
            return [event] if self._should_emit_locked(event) else []

    def observe(
        self,
        *,
        local_ok: bool,
        health_detail: str = "",
        tasks: list[dict[str, Any]] | None = None,
    ) -> list[NotificationEvent]:
        """一次轮询同时推进健康与任务状态机，返回应发送的通知事件列表。"""
        events: list[NotificationEvent] = []
        events.extend(self.observe_health(local_ok=local_ok, detail=health_detail))
        if tasks is not None:
            events.extend(self.observe_tasks(tasks))
        return events

    @staticmethod
    def _build_task_event(rec: dict[str, Any], task_id: str, status: str) -> NotificationEvent:
        backend_label = _resolve_backend_label(rec)
        status_title = _TERMINAL_STATUS_TITLES.get(status, f"任务状态：{status}")
        title = f"{backend_label} {status_title}"

        short_id = _compact_task_id(task_id)
        elapsed_str = _format_task_elapsed(rec)
        line1 = f"{short_id} · 耗时 {elapsed_str}" if elapsed_str else short_id

        summary_src = rec.get("prompt_preview") or rec.get("prompt") or ""
        safe_summary = sanitize_notification_text(summary_src, max_len=72)
        if not safe_summary:
            ws_name = os.path.basename(str(rec.get("workspace") or "").rstrip("\\/"))
            safe_summary = sanitize_notification_text(ws_name, max_len=48)
        body = f"{line1}\n{safe_summary}" if safe_summary else line1

        is_alert = status in {"failed", "timeout", "interrupted"}
        return NotificationEvent(
            kind="task_alert" if is_alert else "task_completed",
            title=title,
            body=body,
            is_alert=is_alert,
            sound=SOUND_ALERT if is_alert else SOUND_DEFAULT,
            dedupe_key=f"task:{task_id}:{status}",
        )


class WindowsToastDispatcher:
    """后台守护线程异步发送器（有界队列、不阻塞主线程、异常静默降级）。"""

    def __init__(
        self,
        sender: Callable[..., tuple[bool, str]] = send_windows_toast,
        *,
        max_queue: int = 32,
        enabled: bool = True,
    ) -> None:
        self._sender = sender
        self._enabled = bool(enabled)
        self._queue: queue.Queue[tuple[NotificationEvent, bool] | None] = queue.Queue(
            maxsize=max(1, int(max_queue))
        )
        self._closed = False
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None

    def _ensure_worker_locked(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            return
        self._worker = threading.Thread(
            target=self._run_loop,
            name="agy-toast-dispatcher",
            daemon=True,
        )
        self._worker.start()

    def enqueue(self, event: NotificationEvent, *, muted: bool = False) -> bool:
        """将通知事件非阻塞投递至后台发送队列。"""
        if not self._enabled or self._closed:
            return False
        with self._lock:
            if self._closed:
                return False
            self._ensure_worker_locked()
        try:
            self._queue.put_nowait((event, bool(muted)))
            return True
        except queue.Full:
            _LOGGER.debug("通知发送队列已满，已丢弃通知: %s", event.title)
            return False

    def send_sync(self, event: NotificationEvent, *, muted: bool = False) -> tuple[bool, str]:
        """同步发送一条通知（主要用于显式测试验证）。"""
        if not self._enabled:
            return False, "通知发送器已禁用"
        try:
            return self._sender(
                title=event.title,
                body=event.body,
                muted=bool(muted),
                sound=event.sound,
            )
        except Exception as exc:
            _LOGGER.debug("同步发送原生通知失败: %s", exc)
            return False, f"发送失败: {exc}"

    def shutdown(self) -> None:
        """温和停止后台发送线程。"""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        try:
            self._queue.put_nowait(None)
        except queue.Full:
            pass

    def _run_loop(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            event, muted = item
            try:
                ok, msg = self._sender(
                    title=event.title,
                    body=event.body,
                    muted=muted,
                    sound=event.sound,
                )
                if not ok:
                    _LOGGER.debug("原生通知发送未成功（已优雅降级）: %s", msg)
            except Exception as exc:
                _LOGGER.debug("原生通知发送异常（已优雅降级）: %s", exc)
