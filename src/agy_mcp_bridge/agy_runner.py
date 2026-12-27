"""Antigravity CLI (`agy`) 默认 Agent 异步任务执行器与配额监控模块。

注意：本模块严格调用默认 Agent，绝不传递 `--agent` 参数，避免触发自定义 Agent 4x 额度倍率。
"""

from __future__ import annotations

import atexit
import json
import logging
import os
import subprocess
import threading
import time
import uuid
import weakref
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agy_mcp_bridge.config import (
    BASE_DIR,
    STATE_DIR,
    BridgeConfig,
    is_bridge_self_path,
    resolve_workspace,
)

BRIDGE_ROOT = BASE_DIR
TASKS_PATH = STATE_DIR / "tasks.json"
VALID_MODES = {"accept-edits", "auto", "plan"}
TERMINAL_STATUSES = {"completed", "failed", "cancelled", "timeout", "interrupted"}
MAX_STORED_TASKS = 100
MAX_POLL_WAIT_SEC = 45
MAX_CONCURRENT_LIMIT = 10
MAX_STDERR_CHARS = 4000
MAX_RESPONSE_CHARS = 60000
_NO_WINDOW_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_REPLACE_RETRY_DELAYS = (0.05, 0.10, 0.15, 0.20, 0.25)

_logger = logging.getLogger("agy.runner")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_usage_snapshot(raw_json: dict[str, Any]) -> dict[str, Any]:
    """从 `agy usage --json` 输出中提取关键配额桶剩余比例。"""
    buckets: dict[str, dict[str, Any]] = {}
    groups = raw_json.get("command", {}).get("data", {}).get("groups", [])
    for group in groups:
        group_name = group.get("name", "")
        for bucket in group.get("buckets", []):
            bucket_id = bucket.get("id")
            if not bucket_id:
                continue
            buckets[bucket_id] = {
                "group": group_name,
                "name": bucket.get("name", ""),
                "window": bucket.get("window", ""),
                "remaining_fraction": bucket.get("remaining_fraction"),
                "remaining_pct": (
                    round(float(bucket["remaining_fraction"]) * 100.0, 4)
                    if bucket.get("remaining_fraction") is not None
                    else None
                ),
                "reset_time": bucket.get("reset_time"),
            }
    return {
        "captured_at": _now_iso(),
        "buckets": buckets,
        "summary": raw_json.get("response", "").strip(),
    }


def _compute_usage_delta(
    before: dict[str, Any] | None, after: dict[str, Any] | None
) -> dict[str, float]:
    """计算任务执行前后各配额桶的剩余百分比变化（负数表示消耗）。"""
    if not before or not after:
        return {}
    delta: dict[str, float] = {}
    b_map = before.get("buckets", {})
    a_map = after.get("buckets", {})
    for bucket_id, a_info in a_map.items():
        b_info = b_map.get(bucket_id)
        if not b_info:
            continue
        b_pct = b_info.get("remaining_pct")
        a_pct = a_info.get("remaining_pct")
        if b_pct is not None and a_pct is not None:
            diff = round(float(a_pct) - float(b_pct), 4)
            delta[bucket_id] = diff
    return delta


def _build_child_env() -> dict[str, str]:
    """构建子进程环境变量，强制 UTF-8 避免 Windows 下中文乱码。"""
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _kill_process_tree(pid: int) -> None:
    """在 Windows 下强制结束整个进程树，防止残留子进程。"""
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(pid)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=_NO_WINDOW_FLAGS,
            check=False,
        )
    else:
        try:
            os.kill(pid, 9)
        except ProcessLookupError:
            pass


def _safe_close_pipes(proc: subprocess.Popen[Any]) -> None:
    """安全关闭子进程 stdout/stderr 管道，防止句柄泄漏或二次阻塞。"""
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _atexit_shutdown_manager(mgr_ref: weakref.ReferenceType[AgyTaskManager]) -> None:
    """进程退出时通过弱引用触发活跃子进程清理，避免测试实例泄漏。"""
    mgr = mgr_ref()
    if mgr is not None:
        try:
            mgr.shutdown()
        except Exception:
            pass


class AgyTaskManager:
    """管理异步 `agy -p` 后台任务与本地持久化状态。"""

    def __init__(self, cfg: BridgeConfig, tasks_path: Path | None = None) -> None:
        self.cfg = cfg
        self._tasks_path = tasks_path or TASKS_PATH
        self._outputs_dir = self._tasks_path.parent / "outputs"
        self._lock = threading.Lock()
        self._procs: dict[str, subprocess.Popen[str]] = {}
        self._cancelled: set[str] = set()
        self._done_events: dict[str, threading.Event] = {}
        self._tasks: dict[str, dict[str, Any]] = {}
        try:
            raw_limit = int(getattr(cfg, "max_concurrent_tasks", 2) or 2)
        except (TypeError, ValueError):
            raw_limit = 2
        self.max_concurrent_tasks = max(1, min(raw_limit, MAX_CONCURRENT_LIMIT))
        self._semaphore = threading.BoundedSemaphore(self.max_concurrent_tasks)
        self._load_tasks()
        atexit.register(_atexit_shutdown_manager, weakref.ref(self))

    def _load_tasks(self) -> None:
        self._tasks_path.parent.mkdir(parents=True, exist_ok=True)
        if not self._tasks_path.exists():
            return
        try:
            data = json.loads(self._tasks_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                # 服务重启后，之前处于 running 的任务实际上已随旧进程中断
                for tid, task in data.items():
                    if task.get("status") in {"queued", "running"}:
                        task["status"] = "interrupted"
                        task["finished_at"] = _now_iso()
                        task["error"] = "桥接服务已重启，原后台任务已中断。"
                self._tasks = data
                self._save_tasks_locked()
        except Exception:
            self._tasks = {}

    def _save_tasks_locked(self) -> None:
        self._tasks_path.parent.mkdir(parents=True, exist_ok=True)
        # 仅保留最近 MAX_STORED_TASKS 条记录：始终保护所有活跃（queued/running）任务不被误裁
        if len(self._tasks) > MAX_STORED_TASKS:
            active_ids = [
                tid
                for tid, task in self._tasks.items()
                if task.get("status") not in TERMINAL_STATUSES
            ]
            terminal_ids = sorted(
                (
                    tid
                    for tid, task in self._tasks.items()
                    if task.get("status") in TERMINAL_STATUSES
                ),
                key=lambda tid: self._tasks[tid].get("created_at", ""),
                reverse=True,
            )
            keep_terminal_quota = max(0, MAX_STORED_TASKS - len(active_ids))
            kept = set(active_ids) | set(terminal_ids[:keep_terminal_quota])
            removed_ids = [tid for tid in self._tasks if tid not in kept]
            for tid, ev in list(self._done_events.items()):
                if tid not in kept:
                    ev.set()
                    self._done_events.pop(tid, None)
            for tid in removed_ids:
                self._remove_output_file(tid)
            self._tasks = {tid: task for tid, task in self._tasks.items() if tid in kept}

        tmp_path = self._tasks_path.with_name(
            f"{self._tasks_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            tmp_path.write_text(
                json.dumps(self._tasks, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            last_err: OSError | None = None
            for attempt, delay in enumerate(_REPLACE_RETRY_DELAYS, start=1):
                try:
                    os.replace(tmp_path, self._tasks_path)
                    return
                except OSError as exc:
                    last_err = exc
                    if attempt < len(_REPLACE_RETRY_DELAYS):
                        time.sleep(delay)
            _logger.warning(
                "持久化 %s 失败（已重试 %d 次）: %s",
                self._tasks_path,
                len(_REPLACE_RETRY_DELAYS),
                last_err,
            )
        except OSError as exc:
            _logger.warning("写入临时文件 %s 失败: %s", tmp_path, exc)
        finally:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass

    def get_usage(self, timeout_sec: int = 25) -> dict[str, Any]:
        """调用 `agy usage --json` 查询当前账户配额（不消耗模型额度）。"""
        cmd = [self.cfg.agy_exe, "usage", "--json"]
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_build_child_env(),
            timeout=timeout_sec,
            creationflags=_NO_WINDOW_FLAGS,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"agy usage 执行失败 (code={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
            )
        stdout = (proc.stdout or "").strip()
        if not stdout:
            raise RuntimeError("agy usage 返回为空")
        parsed = json.loads(stdout)
        return _parse_usage_snapshot(parsed)

    def _safe_get_usage(self) -> dict[str, Any] | None:
        try:
            return self.get_usage(timeout_sec=20)
        except Exception:
            return None

    def _output_file_path(self, task_id: str) -> Path:
        """返回指定任务完整超长输出文本的落盘路径。"""
        return self._outputs_dir / f"{task_id}.txt"

    def _write_output_file(self, task_id: str, text: str) -> bool:
        """将完整超长响应以 UTF-8 落盘，供后续分片补读。"""
        target = self._output_file_path(task_id)
        try:
            self._outputs_dir.mkdir(parents=True, exist_ok=True)
            tmp_path = target.with_name(
                f"{target.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            )
            try:
                tmp_path.write_text(text, encoding="utf-8")
                os.replace(tmp_path, target)
                return True
            finally:
                try:
                    if tmp_path.exists():
                        tmp_path.unlink()
                except OSError:
                    pass
        except OSError as exc:
            _logger.warning("写入完整输出文件 %s 失败: %s", target, exc)
            return False

    def _remove_output_file(self, task_id: str) -> None:
        """清理被淘汰任务对应的完整输出文件，防止磁盘泄漏。"""
        try:
            target = self._output_file_path(task_id)
            if target.exists():
                target.unlink()
        except OSError:
            pass

    def start_task(
        self,
        prompt: str,
        workspace: str = "",
        conversation_id: str = "",
        mode: str = "",
        model: str = "",
        timeout_sec: int = 0,
        track_quota: bool = True,
    ) -> dict[str, Any]:
        """校验参数后立刻登记任务并在后台线程中启动 `agy -p` 默认 Agent。"""
        clean_prompt = (prompt or "").strip()
        if not clean_prompt:
            raise ValueError("prompt 不能为空")

        target_ws = resolve_workspace(self.cfg, workspace, bridge_root=BRIDGE_ROOT)
        if getattr(self.cfg, "block_self_dir", True) and is_bridge_self_path(
            target_ws, BRIDGE_ROOT
        ):
            raise ValueError(
                f"禁止将桥接服务自身目录及其子/父目录作为工作区: {target_ws}"
            )
        eff_mode = (mode or self.cfg.default_mode or "auto").strip()
        if eff_mode not in VALID_MODES:
            raise ValueError(f"无效 mode: {eff_mode}，可选: {sorted(VALID_MODES)}")

        eff_timeout = int(timeout_sec or self.cfg.default_timeout_sec)
        if eff_timeout < 10 or eff_timeout > 3600:
            raise ValueError("timeout_sec 必须在 10 到 3600 秒之间")

        task_id = f"agy_{uuid.uuid4().hex[:12]}"
        task_record: dict[str, Any] = {
            "task_id": task_id,
            "status": "queued",
            "workspace": str(target_ws),
            "mode": eff_mode,
            "model": (model or "").strip() or None,
            "resume_conversation_id": (conversation_id or "").strip() or None,
            "conversation_id": None,
            "prompt": clean_prompt,
            "prompt_preview": clean_prompt[:200],
            "created_at": _now_iso(),
            "started_at": None,
            "finished_at": None,
            "elapsed_sec": 0.0,
            "pid": None,
            "exit_code": None,
            "response": None,
            "response_truncated": False,
            "response_total_chars": 0,
            "has_more": False,
            "token_usage": None,
            "quota_before": None,
            "quota_after": None,
            "quota_delta_pct": None,
            "stderr_tail": "",
            "error": None,
        }

        with self._lock:
            self._tasks[task_id] = task_record
            self._done_events[task_id] = threading.Event()
            self._save_tasks_locked()

        worker = threading.Thread(
            target=self._run_worker,
            args=(
                task_id,
                clean_prompt,
                target_ws,
                (conversation_id or "").strip(),
                eff_mode,
                (model or "").strip(),
                eff_timeout,
                bool(track_quota),
            ),
            daemon=True,
        )
        worker.start()

        return {
            "task_id": task_id,
            "status": "queued",
            "workspace": str(target_ws),
            "mode": eff_mode,
            "model": task_record["model"],
            "timeout_sec": eff_timeout,
            "note": "任务已在后台启动（默认 Agent，未使用 --agent）。请调用 agy_poll 查询进度与结果。",
        }

    def _signal_done(self, task_id: str) -> None:
        """触发任务结束事件，唤醒所有长轮询等待方（幂等）。"""
        with self._lock:
            ev = self._done_events.get(task_id)
        if ev is not None:
            ev.set()

    def _run_worker(
        self,
        task_id: str,
        prompt: str,
        workspace: Path,
        conversation_id: str,
        mode: str,
        model: str,
        timeout_sec: int,
        track_quota: bool = True,
    ) -> None:
        acquired = False
        before_holder: dict[str, Any] = {"value": None}
        before_thread: threading.Thread | None = None

        try:
            # 排队等待并发槽位期间保持 queued，短间隔检查取消标记以支持秒级退出
            while True:
                with self._lock:
                    if task_id in self._cancelled:
                        self._cancelled.discard(task_id)
                        task = self._tasks.get(task_id)
                        if task is not None:
                            task["status"] = "cancelled"
                            task["finished_at"] = _now_iso()
                            task["elapsed_sec"] = 0.0
                            self._save_tasks_locked()
                        return
                if self._semaphore.acquire(timeout=0.2):
                    acquired = True
                    break

            # 拿到槽位后再检查是否刚被取消，未取消则立刻启动 agy -p（零配额阻塞）
            with self._lock:
                task = self._tasks.get(task_id)
                if task is None:
                    return
                if task_id in self._cancelled:
                    self._cancelled.discard(task_id)
                    task["status"] = "cancelled"
                    task["finished_at"] = _now_iso()
                    task["elapsed_sec"] = 0.0
                    self._save_tasks_locked()
                    return
                task["status"] = "running"
                task["started_at"] = _now_iso()
                self._save_tasks_locked()

            # 严格调用默认 Agent，绝不添加 --agent 参数
            cmd = [
                self.cfg.agy_exe,
                "-p",
                prompt,
                "--output-format",
                "json",
                "--mode",
                mode,
                "--print-timeout",
                f"{timeout_sec}s",
            ]
            if conversation_id:
                cmd.extend(["--resume", conversation_id])
            if model:
                cmd.extend(["--model", model])
            if self.cfg.skip_permissions:
                cmd.append("--dangerously-skip-permissions")

            stdout_text = ""
            stderr_text = ""
            exit_code: int | None = None
            error_msg: str | None = None
            timed_out = False
            # 将 t0 精确打在 subprocess.Popen 时刻，不含排队与配额查询耗时
            t0 = time.monotonic()

            if track_quota:
                def _capture_before() -> None:
                    snap = self._safe_get_usage()
                    before_holder["value"] = snap
                    if snap is None:
                        return
                    with self._lock:
                        t = self._tasks.get(task_id)
                        if t is not None:
                            t["quota_before"] = snap
                            if t.get("quota_after") is not None:
                                t["quota_delta_pct"] = _compute_usage_delta(
                                    snap, t["quota_after"]
                                )
                            self._save_tasks_locked()

                before_thread = threading.Thread(target=_capture_before, daemon=True)
                before_thread.start()

            try:
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(workspace),
                    # 关键避坑：显式关闭 stdin 防止 Windows 无头模式挂死，并禁用黑框窗口
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=_build_child_env(),
                    creationflags=_NO_WINDOW_FLAGS,
                )

                # 登记进程句柄前二次检查取消标记，彻底堵死 cancel_task vs Popen 竞态窗口
                cancelled_after_spawn = False
                with self._lock:
                    if task_id in self._cancelled:
                        cancelled_after_spawn = True
                    else:
                        self._procs[task_id] = proc
                        if task_id in self._tasks:
                            self._tasks[task_id]["pid"] = proc.pid
                            self._save_tasks_locked()

                if cancelled_after_spawn:
                    _kill_process_tree(proc.pid)
                    _safe_close_pipes(proc)
                    try:
                        proc.wait(timeout=5)
                    except Exception:
                        pass
                    with self._lock:
                        self._cancelled.discard(task_id)
                        task = self._tasks.get(task_id)
                        if task is not None:
                            task["status"] = "cancelled"
                            task["finished_at"] = _now_iso()
                            task["elapsed_sec"] = round(time.monotonic() - t0, 2)
                            task["pid"] = proc.pid
                            self._save_tasks_locked()
                    return

                try:
                    stdout_text, stderr_text = proc.communicate(timeout=timeout_sec + 30)
                    exit_code = proc.returncode
                except subprocess.TimeoutExpired:
                    timed_out = True
                    _kill_process_tree(proc.pid)
                    try:
                        stdout_text, stderr_text = proc.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                        _safe_close_pipes(proc)
                        try:
                            proc.wait(timeout=3)
                        except Exception:
                            pass
                    exit_code = proc.returncode
                    error_msg = f"任务超过硬超时限制 ({timeout_sec + 30}s)，已终止进程树。"
            except Exception as exc:
                error_msg = f"启动或等待 agy 进程异常: {exc}"
            finally:
                with self._lock:
                    self._procs.pop(task_id, None)

            elapsed_sec = round(time.monotonic() - t0, 2)

            parsed_response: str | None = None
            parsed_conv_id: str | None = None
            parsed_usage: dict[str, Any] | None = None
            parsed_status: str | None = None

            raw_out = (stdout_text or "").strip()
            if raw_out:
                try:
                    payload = json.loads(raw_out)
                    if isinstance(payload, dict):
                        parsed_conv_id = payload.get("conversation_id") or None
                        parsed_status = payload.get("status")
                        parsed_response = str(payload.get("response", ""))
                        parsed_usage = payload.get("usage")
                except json.JSONDecodeError:
                    parsed_response = raw_out

            response_truncated = False
            response_total_chars = len(parsed_response) if parsed_response else 0
            has_more = False
            display_response = parsed_response
            if parsed_response and response_total_chars > MAX_RESPONSE_CHARS:
                self._write_output_file(task_id, parsed_response)
                response_truncated = True
                has_more = True
                display_response = (
                    parsed_response[:MAX_RESPONSE_CHARS]
                    + f"\n\n...（输出过长，已截断至前 {MAX_RESPONSE_CHARS} 字符，完整共 {response_total_chars} 字符，可通过 agy_poll(task_id, offset={MAX_RESPONSE_CHARS}) 分片补读）"
                )

            with self._lock:
                task = self._tasks.get(task_id)
                if task is None:
                    return
                was_cancelled = task_id in self._cancelled
                self._cancelled.discard(task_id)

                if was_cancelled:
                    final_status = "cancelled"
                elif timed_out:
                    final_status = "timeout"
                elif error_msg is not None or (exit_code not in (0, None)):
                    final_status = "failed"
                elif parsed_status and parsed_status.upper() not in {"SUCCESS", "OK"}:
                    final_status = "failed"
                    error_msg = f"agy 返回非成功状态: {parsed_status}"
                else:
                    final_status = "completed"

                task["status"] = final_status
                task["finished_at"] = _now_iso()
                task["elapsed_sec"] = elapsed_sec
                task["exit_code"] = exit_code
                task["conversation_id"] = parsed_conv_id or task["resume_conversation_id"]
                task["response"] = display_response
                task["response_truncated"] = response_truncated
                task["response_total_chars"] = response_total_chars
                task["has_more"] = has_more
                task["token_usage"] = parsed_usage
                task["stderr_tail"] = (stderr_text or "").strip()[-MAX_STDERR_CHARS:]
                if error_msg:
                    task["error"] = error_msg
                self._save_tasks_locked()

            # 终态落盘后立刻唤醒所有长轮询等待方，绝不被 quota_after 阻塞
            self._signal_done(task_id)

            if track_quota:
                b_thread = before_thread

                def _capture_after() -> None:
                    after_snap = self._safe_get_usage()
                    if b_thread is not None and b_thread.is_alive():
                        b_thread.join(timeout=10.0)
                    with self._lock:
                        t = self._tasks.get(task_id)
                        if t is None:
                            return
                        b_snap = before_holder["value"] or t.get("quota_before")
                        if b_snap is None and after_snap is None:
                            return
                        if b_snap is not None and t.get("quota_before") is None:
                            t["quota_before"] = b_snap
                        t["quota_after"] = after_snap
                        t["quota_delta_pct"] = _compute_usage_delta(b_snap, after_snap)
                        self._save_tasks_locked()

                threading.Thread(target=_capture_after, daemon=True).start()
        finally:
            if acquired:
                self._semaphore.release()
            # 兜底唤醒所有长轮询等待方，确保任何异常路径都不会导致永久挂死
            self._signal_done(task_id)

    def poll_task(
        self,
        task_id: str,
        wait_sec: int = 0,
        offset: int = 0,
        max_chars: int = 0,
    ) -> dict[str, Any]:
        """查询指定任务状态、输出与配额消耗差值，支持长轮询与超长输出分片补读。"""
        try:
            eff_wait = int(wait_sec)
        except (TypeError, ValueError):
            eff_wait = 0
        eff_wait = max(0, min(eff_wait, MAX_POLL_WAIT_SEC))

        try:
            eff_offset = max(0, int(offset or 0))
        except (TypeError, ValueError):
            eff_offset = 0
        try:
            raw_max = int(max_chars or 0)
        except (TypeError, ValueError):
            raw_max = 0

        event_to_wait: threading.Event | None = None
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                raise ValueError(f"未找到任务: {task_id}")
            snapshot = dict(task)
            if eff_wait > 0 and snapshot.get("status") not in TERMINAL_STATUSES:
                event_to_wait = self._done_events.get(task_id)

        if event_to_wait is not None:
            # 释放锁后再阻塞等待，避免卡住其他任务状态更新与取消操作
            event_to_wait.wait(timeout=eff_wait)
            with self._lock:
                latest = self._tasks.get(task_id)
                if latest is not None:
                    snapshot = dict(latest)

        if snapshot["status"] in {"queued", "running"} and snapshot.get("started_at"):
            try:
                started_dt = datetime.fromisoformat(snapshot["started_at"])
                snapshot["elapsed_sec"] = round(
                    (datetime.now(timezone.utc) - started_dt).total_seconds(), 2
                )
            except Exception:
                pass

        # 当传入 offset > 0 或 max_chars > 0 时，启用分片补读模式
        if eff_offset > 0 or raw_max > 0:
            eff_max = (
                MAX_RESPONSE_CHARS
                if raw_max <= 0
                else max(1, min(raw_max, MAX_RESPONSE_CHARS))
            )
            full_text: str | None = None
            out_file = self._output_file_path(task_id)
            if out_file.exists():
                try:
                    full_text = out_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    full_text = None
            if full_text is None:
                full_text = str(snapshot.get("response") or "")

            total_chars = len(full_text)
            chunk = full_text[eff_offset : eff_offset + eff_max]
            returned_chars = len(chunk)
            snapshot["response"] = chunk
            snapshot["response_offset"] = eff_offset
            snapshot["response_returned_chars"] = returned_chars
            snapshot["response_total_chars"] = total_chars
            snapshot["has_more"] = (eff_offset + returned_chars) < total_chars

        return snapshot

    def list_tasks(self, limit: int = 10) -> list[dict[str, Any]]:
        """列出最近任务摘要。"""
        n = max(1, min(int(limit or 10), 50))
        with self._lock:
            items = sorted(
                self._tasks.values(),
                key=lambda t: t.get("created_at", ""),
                reverse=True,
            )[:n]
            return [
                {
                    "task_id": t["task_id"],
                    "status": t["status"],
                    "workspace": t["workspace"],
                    "mode": t["mode"],
                    "model": t["model"],
                    "conversation_id": t["conversation_id"],
                    "created_at": t["created_at"],
                    "elapsed_sec": t["elapsed_sec"],
                    "quota_delta_pct": t["quota_delta_pct"],
                    "prompt_preview": t["prompt_preview"],
                }
                for t in items
            ]

    def cancel_task(self, task_id: str) -> dict[str, Any]:
        """取消排队中或运行中的任务并清理进程树，同时唤醒长轮询等待方。"""
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                raise ValueError(f"未找到任务: {task_id}")
            ev = self._done_events.get(task_id)
            if task["status"] not in {"queued", "running"}:
                if ev is not None:
                    ev.set()
                return {
                    "task_id": task_id,
                    "status": task["status"],
                    "message": "任务已结束，无需取消。",
                }
            self._cancelled.add(task_id)
            proc = self._procs.get(task_id)

        if proc is not None and proc.poll() is None:
            _kill_process_tree(proc.pid)
        if ev is not None:
            ev.set()

        return {
            "task_id": task_id,
            "status": "cancelling",
            "message": "已发送终止信号。",
        }

    def shutdown(self) -> int:
        """优雅清理所有仍在运行的子进程树并唤醒等待事件（幂等）。"""
        with self._lock:
            active_procs = list(self._procs.items())
            for tid, _ in active_procs:
                self._cancelled.add(tid)
            for tid, task in self._tasks.items():
                if task.get("status") in {"queued", "running"}:
                    self._cancelled.add(tid)
            events = list(self._done_events.values())

        killed_count = 0
        for _, proc in active_procs:
            if proc.poll() is None:
                _kill_process_tree(proc.pid)
                killed_count += 1
            _safe_close_pipes(proc)

        for ev in events:
            ev.set()
        return killed_count
