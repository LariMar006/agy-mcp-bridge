"""配置管理、allowed_roots 白名单与 block_self_dir 自目录黑名单测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agy_mcp_bridge import agy_runner
from agy_mcp_bridge.config import BridgeConfig, is_bridge_self_path, load_config, resolve_workspace


def test_default_block_self_dir_enabled() -> None:
    """默认配置应开启自目录黑名单保护。"""
    cfg = BridgeConfig()
    assert cfg.block_self_dir is True


def test_default_config_has_no_personal_hardcoding() -> None:
    """默认配置不得携带个人域名、用户名或固定盘符路径，且 agy_exe 应能被推导出非空值。"""
    cfg = BridgeConfig()
    assert cfg.public_base_url == "https://your-machine.your-tailnet.ts.net"
    assert cfg.agy_exe
    assert cfg.default_workspace == str(Path.home() / "agy-workspace")


def test_load_config_backfills_block_self_dir(tmp_path: Path) -> None:
    """旧版配置文件缺少 block_self_dir 时应自动补齐为 True 并写回。"""
    cfg_path = tmp_path / "config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "host": "127.0.0.1",
                "port": 18765,
                "allowed_roots": [str(tmp_path)],
            }
        ),
        encoding="utf-8",
    )

    cfg = load_config(cfg_path)
    assert cfg.block_self_dir is True
    saved = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert saved["block_self_dir"] is True


def test_allowed_roots_whitelist(tmp_path: Path) -> None:
    """allowed_roots 仅放行白名单目录及其子目录，拒绝白名单外路径。"""
    allowed = tmp_path / "allowed"
    nested = allowed / "project_a"
    outside = tmp_path / "outside"
    bridge = tmp_path / "bridge_self"
    for p in (allowed, nested, outside, bridge):
        p.mkdir(parents=True)

    cfg = BridgeConfig(
        default_workspace=str(allowed),
        allowed_roots=[str(allowed)],
        block_self_dir=True,
    )

    assert resolve_workspace(cfg, str(allowed), bridge_root=bridge) == allowed.resolve()
    assert resolve_workspace(cfg, str(nested), bridge_root=bridge) == nested.resolve()

    with pytest.raises(ValueError, match="allowed_roots"):
        resolve_workspace(cfg, str(outside), bridge_root=bridge)

    with pytest.raises(ValueError, match="不存在"):
        resolve_workspace(cfg, str(allowed / "missing"), bridge_root=bridge)


def test_block_self_dir_blocks_self_child_and_parents(tmp_path: Path) -> None:
    """block_self_dir=True 时，即使 allowed_roots 包含 '*' 或父目录，也必须拦截自身/子/父目录。"""
    outer = tmp_path / "outer"
    bridge = outer / "agy-mcp-bridge"
    bridge_sub = bridge / "state"
    sibling_same_prefix = outer / "agy-mcp-bridge-work"
    for p in (bridge_sub, sibling_same_prefix):
        p.mkdir(parents=True)

    assert is_bridge_self_path(bridge, bridge) is True
    assert is_bridge_self_path(bridge_sub, bridge) is True
    assert is_bridge_self_path(outer, bridge) is True
    assert is_bridge_self_path(tmp_path, bridge) is True
    assert is_bridge_self_path(sibling_same_prefix, bridge) is False

    cfg = BridgeConfig(
        default_workspace=str(sibling_same_prefix),
        allowed_roots=["*"],
        block_self_dir=True,
    )

    for forbidden in (bridge, bridge_sub, outer, tmp_path):
        with pytest.raises(ValueError, match="黑名单"):
            resolve_workspace(cfg, str(forbidden), bridge_root=bridge)

    # 同前缀的兄弟目录不应误杀
    assert (
        resolve_workspace(cfg, str(sibling_same_prefix), bridge_root=bridge)
        == sibling_same_prefix.resolve()
    )


def test_block_self_dir_can_be_disabled(tmp_path: Path) -> None:
    """显式关闭 block_self_dir 后，若白名单允许则可解析桥接目录。"""
    bridge = tmp_path / "bridge"
    bridge.mkdir()
    cfg = BridgeConfig(
        default_workspace=str(bridge),
        allowed_roots=[str(tmp_path)],
        block_self_dir=False,
    )
    assert resolve_workspace(cfg, str(bridge), bridge_root=bridge) == bridge.resolve()


def test_agy_runner_enforces_bridge_root_blacklist(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AgyTaskManager.start_task 必须基于 BRIDGE_ROOT 拒绝自身、子目录与父目录。"""
    parent = tmp_path / "parent"
    fake_bridge = parent / "bridge"
    fake_sub = fake_bridge / "sub"
    fake_sub.mkdir(parents=True)

    monkeypatch.setattr(agy_runner, "BRIDGE_ROOT", fake_bridge)
    cfg = BridgeConfig(
        default_workspace=str(tmp_path),
        allowed_roots=["*"],
        block_self_dir=True,
    )
    mgr = agy_runner.AgyTaskManager(cfg, tasks_path=tmp_path / "tasks.json")
    try:
        for bad_ws in (fake_bridge, fake_sub, parent, tmp_path):
            with pytest.raises(ValueError, match="黑名单|禁止"):
                mgr.start_task(prompt="hello", workspace=str(bad_ws))
    finally:
        mgr.shutdown()
