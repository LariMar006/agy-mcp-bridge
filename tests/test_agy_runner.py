"""agy_runner 核心行为测试：异步非阻塞配额、超时透传、长轮询、超长落盘分片、淘汰清理、并发与取消竞态。"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agy_mcp_bridge import agy_runner
from agy_mcp_bridge.config import BridgeConfig


class _FakePopen:
    """可控虚拟子进程，模拟 agy -p 执行行为而不启动真实外部进程。"""

    def __init__(
        self,
        cmd: list[str],
        *,
        stdout_text: str = "",
        stderr_text: str = "",
        returncode: int = 0,
        delay_sec: float = 0.0,
        wait_event: threading.Event | None = None,
        on_start: Any = None,
        on_end: Any = None,
        pid: int = 99001,
    ) -> None:
        self.cmd = list(cmd)
        self.pid = pid
        self.stdout = None
        self.stderr = None
        self._stdout_text = stdout_text
        self._stderr_text = stderr_text
        self._returncode = returncode
        self._delay_sec = delay_sec
        self._wait_event = wait_event
        self._on_start = on_start
        self._on_end = on_end
        self._killed = threading.Event()
        self.returncode: int | None = None

    def poll(self) -> int | None:
        return self.returncode

    def kill(self) -> None:
        self._killed.set()
        self.returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None:
            self.returncode = -9 if self._killed.is_set() else self._returncode
        return self.returncode

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        if self._on_start:
            self._on_start()
        try:
            if self._wait_event is not None:
                while not self._wait_event.is_set() and not self._killed.is_set():
                    self._wait_event.wait(timeout=0.02)
            elif self._delay_sec > 0:
                self._killed.wait(timeout=self._delay_sec)
            self.returncode = -9 if self._killed.is_set() else self._returncode
            return self._stdout_text, self._stderr_text
        finally:
            if self._on_end:
                self._on_end()


def _make_manager(tmp_path: Path, **cfg_overrides: object) -> tuple[agy_runner.AgyTaskManager, Path]:
    ws = tmp_path / "workspace"
    ws.mkdir(exist_ok=True)
    cfg = BridgeConfig(
        default_workspace=str(ws),
        allowed_roots=[str(ws)],
        block_self_dir=True,
        **cfg_overrides,
    )
    mgr = agy_runner.AgyTaskManager(cfg, tasks_path=tmp_path / "state" / "tasks.json")
    return mgr, ws


def test_async_nonblocking_quota_timeout_passthrough_and_long_poll(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """验证配额异步零阻塞、--print-timeout 透传、不传 --agent 以及长轮询即时唤醒。"""
    mgr, ws = _make_manager(tmp_path)
    captured_cmds: list[list[str]] = []
    popen_started_at: list[float] = []
    usage_calls = {"count": 0}

    def fake_get_usage(timeout_sec: int = 25) -> dict[str, Any]:
        usage_calls["count"] += 1
        call_no = usage_calls["count"]
        # 故意延迟，验证既不阻塞 Popen 启动，也不阻塞终态唤醒长轮询
        time.sleep(0.35)
        pct = 90.0 if call_no == 1 else 88.5
        return {
            "captured_at": "2026-12-21T00:00:00+00:00",
            "buckets": {"5h": {"remaining_pct": pct}},
            "summary": f"call-{call_no}",
        }

    def fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        captured_cmds.append(list(cmd))
        popen_started_at.append(time.monotonic())
        payload = json.dumps(
            {
                "status": "SUCCESS",
                "conversation_id": "conv-abc",
                "response": "执行成功",
                "usage": {"total_tokens": 42},
            },
            ensure_ascii=False,
        )
        return _FakePopen(cmd, stdout_text=payload, delay_sec=0.15)

    monkeypatch.setattr(mgr, "get_usage", fake_get_usage)
    monkeypatch.setattr(agy_runner.subprocess, "Popen", fake_popen)

    try:
        t0 = time.monotonic()
        started = mgr.start_task(prompt="分析代码", workspace=str(ws), timeout_sec=123)
        tid = started["task_id"]
        assert started["timeout_sec"] == 123

        # 长轮询等待最长 5 秒，但任务 0.15s 完成应立刻唤醒，绝不等待 0.35s 的 quota_after
        polled = mgr.poll_task(tid, wait_sec=5)
        poll_elapsed = time.monotonic() - t0

        assert polled["status"] == "completed"
        assert polled["response"] == "执行成功"
        assert polled["conversation_id"] == "conv-abc"
        assert poll_elapsed < 0.8
        assert popen_started_at and (popen_started_at[0] - t0) < 0.25

        # 校验命令参数：透传 --print-timeout 123s 且绝不带 --agent
        assert len(captured_cmds) == 1
        cmd = captured_cmds[0]
        assert "--agent" not in cmd
        idx = cmd.index("--print-timeout")
        assert cmd[idx + 1] == "123s"

        # 稍等后台异步配额线程完成，验证 quota_delta_pct 正确补填
        deadline = time.monotonic() + 2.0
        final_snap = polled
        while time.monotonic() < deadline:
            final_snap = mgr.poll_task(tid, wait_sec=0)
            if final_snap.get("quota_delta_pct"):
                break
            time.sleep(0.05)
        assert final_snap["quota_delta_pct"] == {"5h": -1.5}
    finally:
        mgr.shutdown()


def test_over_60k_output_spillover_and_chunked_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """超过 60k 字符的输出应落盘至 outputs/<task_id>.txt 并支持按 offset/max_chars 完整分片补读。"""
    mgr, ws = _make_manager(tmp_path)
    full_text = "".join(f"[{i:06d}]" for i in range(15000))  # 120,000 字符
    assert len(full_text) == 120000

    def fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        return _FakePopen(
            cmd,
            stdout_text=json.dumps({"status": "SUCCESS", "response": full_text}),
        )

    monkeypatch.setattr(agy_runner.subprocess, "Popen", fake_popen)

    try:
        tid = mgr.start_task(prompt="输出超长日志", workspace=str(ws), track_quota=False)["task_id"]
        first = mgr.poll_task(tid, wait_sec=5)
        assert first["status"] == "completed"
        assert first["response_truncated"] is True
        assert first["has_more"] is True
        assert first["response_total_chars"] == len(full_text)
        out_file = tmp_path / "state" / "outputs" / f"{tid}.txt"
        assert out_file.exists()

        # 按 50000 分片补读并拼回校验一字不差
        reassembled: list[str] = []
        offset = 0
        while True:
            chunk = mgr.poll_task(tid, wait_sec=0, offset=offset, max_chars=50000)
            reassembled.append(chunk["response"])
            offset += chunk["response_returned_chars"]
            if not chunk["has_more"]:
                break
        assert "".join(reassembled) == full_text
    finally:
        mgr.shutdown()


def test_eviction_protects_active_tasks_and_cleans_output_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """超出 MAX_STORED_TASKS 淘汰旧终态任务时，保护活跃任务并同步删除淘汰任务的输出文件。"""
    monkeypatch.setattr(agy_runner, "MAX_STORED_TASKS", 3)
    mgr, ws = _make_manager(tmp_path)
    big_text = "A" * (agy_runner.MAX_RESPONSE_CHARS + 500)

    def fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        return _FakePopen(cmd, stdout_text=json.dumps({"status": "SUCCESS", "response": big_text}))

    monkeypatch.setattr(agy_runner.subprocess, "Popen", fake_popen)

    try:
        # 先注入一条活跃 running 记录，验证不会被裁掉
        with mgr._lock:
            mgr._tasks["agy_active_keep"] = {
                "task_id": "agy_active_keep",
                "status": "running",
                "workspace": str(ws),
                "mode": "auto",
                "model": None,
                "conversation_id": None,
                "created_at": "2020-01-01T00:00:00+00:00",
                "elapsed_sec": 0.0,
                "quota_delta_pct": None,
                "prompt_preview": "active",
            }
            mgr._save_tasks_locked()

        tids: list[str] = []
        for idx in range(3):
            tid = mgr.start_task(prompt=f"job-{idx}", workspace=str(ws), track_quota=False)["task_id"]
            mgr.poll_task(tid, wait_sec=5)
            tids.append(tid)
            time.sleep(0.02)

        with mgr._lock:
            remaining_ids = set(mgr._tasks.keys())

        assert "agy_active_keep" in remaining_ids
        assert len(remaining_ids) == 3
        assert tids[0] not in remaining_ids
        assert not (tmp_path / "state" / "outputs" / f"{tids[0]}.txt").exists()
        assert (tmp_path / "state" / "outputs" / f"{tids[-1]}.txt").exists()
    finally:
        mgr.shutdown()


def test_concurrency_semaphore_and_cancel_races(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """验证并发信号量上限、排队中取消以及 Popen 创建瞬间取消竞态处理。"""
    mgr, ws = _make_manager(tmp_path, max_concurrent_tasks=1)
    gate = threading.Event()
    started_ev = threading.Event()
    active_count = {"now": 0, "peak": 0}
    count_lock = threading.Lock()
    killed_pids: list[int] = []

    monkeypatch.setattr(agy_runner, "_kill_process_tree", lambda pid: killed_pids.append(pid))

    def fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        def _on_start() -> None:
            with count_lock:
                active_count["now"] += 1
                active_count["peak"] = max(active_count["peak"], active_count["now"])
            started_ev.set()

        def _on_end() -> None:
            with count_lock:
                active_count["now"] -= 1

        return _FakePopen(
            cmd,
            stdout_text=json.dumps({"status": "SUCCESS", "response": "ok"}),
            wait_event=gate,
            on_start=_on_start,
            on_end=_on_end,
            pid=55001,
        )

    monkeypatch.setattr(agy_runner.subprocess, "Popen", fake_popen)

    try:
        t1 = mgr.start_task(prompt="t1", workspace=str(ws), track_quota=False)["task_id"]
        assert started_ev.wait(timeout=2.0)
        t2 = mgr.start_task(prompt="t2", workspace=str(ws), track_quota=False)["task_id"]

        # t2 应因信号量为 1 保持 queued
        time.sleep(0.1)
        assert mgr.poll_task(t2, wait_sec=0)["status"] == "queued"

        # 排队中取消 t2（cancel_task 立即唤醒事件，worker 最多 0.2s 从信号量超时退出并写终态）
        mgr.cancel_task(t2)
        deadline = time.monotonic() + 2.0
        t2_res = mgr.poll_task(t2, wait_sec=0)
        while t2_res["status"] != "cancelled" and time.monotonic() < deadline:
            time.sleep(0.05)
            t2_res = mgr.poll_task(t2, wait_sec=0)
        assert t2_res["status"] == "cancelled"

        # 放行 t1，验证并发峰值严格为 1
        gate.set()
        assert mgr.poll_task(t1, wait_sec=2)["status"] == "completed"
        assert active_count["peak"] == 1

        # 测试 Popen 刚返回瞬间的 cancel 竞态（cancelled_after_spawn 分支）
        race_tid_holder: dict[str, str] = {}

        def race_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
            # 在 Popen 返回后、登记 _procs 前触发取消标记
            with mgr._lock:
                for tid, rec in mgr._tasks.items():
                    if rec["prompt_preview"] == "race-job":
                        race_tid_holder["tid"] = tid
                        mgr._cancelled.add(tid)
            return _FakePopen(cmd, stdout_text="{}", pid=55999)

        monkeypatch.setattr(agy_runner.subprocess, "Popen", race_popen)
        t3 = mgr.start_task(prompt="race-job", workspace=str(ws), track_quota=False)["task_id"]
        t3_res = mgr.poll_task(t3, wait_sec=3)
        assert t3_res["status"] == "cancelled"
        assert 55999 in killed_pids
    finally:
        gate.set()
        mgr.shutdown()


def test_full_prompt_saved_and_preview_capped_at_200(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """任务记录与 tasks.json 应保存完整 prompt 原文，同时 prompt_preview 截断为前 200 字符。"""
    mgr, ws = _make_manager(tmp_path)
    long_prompt = "第一段详细任务说明：" + ("测试内容" * 120) + "【末尾完整标记】"
    assert len(long_prompt) > 400

    def fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        return _FakePopen(cmd, stdout_text=json.dumps({"status": "SUCCESS", "response": "done"}))

    monkeypatch.setattr(agy_runner.subprocess, "Popen", fake_popen)

    try:
        tid = mgr.start_task(prompt=long_prompt, workspace=str(ws), track_quota=False)["task_id"]
        snap = mgr.poll_task(tid, wait_sec=5)
        assert snap["status"] == "completed"
        assert snap["prompt"] == long_prompt
        assert snap["prompt_preview"] == long_prompt[:200]
        assert len(snap["prompt_preview"]) == 200

        # 校验落盘 tasks.json 包含完整 prompt 原文
        persisted = json.loads((tmp_path / "state" / "tasks.json").read_text(encoding="utf-8"))
        assert persisted[tid]["prompt"] == long_prompt
        assert persisted[tid]["prompt_preview"] == long_prompt[:200]

        # 列表摘要继续返回前 200 字的 prompt_preview
        listed = mgr.list_tasks(limit=5)
        assert listed[0]["prompt_preview"] == long_prompt[:200]
    finally:
        mgr.shutdown()
