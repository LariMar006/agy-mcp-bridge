"""桥接服务配置管理模块。

首次运行时会自动生成 `config.json`，包含随机 OAuth 客户端密钥与网页授权口令。
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
from dataclasses import asdict, dataclass, field
from pathlib import Path

# 项目根目录、包目录与状态持久化目录
PACKAGE_DIR = Path(__file__).resolve().parent
BASE_DIR = PACKAGE_DIR.parent.parent
CONFIG_PATH = BASE_DIR / "config.json"
STATE_DIR = BASE_DIR / "state"


def _generate_passcode(length: int = 12) -> str:
    """生成便于人工输入、不含易混淆字符的授权口令。"""
    alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _default_agy_exe() -> str:
    """推导 `agy` 可执行文件默认路径：优先 PATH 查找，其次 `%LOCALAPPDATA%\\agy\\bin`，最后回退为裸命令名。"""
    found = shutil.which("agy")
    if found:
        return found
    local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
    if local_appdata:
        candidate = Path(local_appdata) / "agy" / "bin" / "agy.exe"
        if candidate.exists():
            return str(candidate)
    return "agy"


def _default_workspace() -> str:
    """默认工作区：当前用户主目录下的 `agy-workspace`（请在首次使用前自行创建或在 config.json 中修改）。"""
    return str(Path.home() / "agy-workspace")


@dataclass
class BridgeConfig:
    """AGY MCP 桥接服务配置项。"""

    host: str = "127.0.0.1"
    port: int = 8765
    # 公网访问基址占位符：请改为你自己的 Tailscale Funnel 域名（https://<机器名>.<tailnet>.ts.net）
    public_base_url: str = "https://your-machine.your-tailnet.ts.net"
    agy_exe: str = field(default_factory=_default_agy_exe)
    default_workspace: str = field(default_factory=_default_workspace)
    # 设为 ["*"] 表示放行所有已存在的本地目录；如需收紧可改为具体目录列表
    allowed_roots: list[str] = field(default_factory=lambda: ["*"])
    # 默认禁止将桥接服务自身目录及其子/父目录作为工作区，防止间接改写自身源码或配置
    block_self_dir: bool = True
    default_mode: str = "auto"
    # 默认不强开 --dangerously-skip-permissions，可按需在 config.json 中手动开启
    skip_permissions: bool = False
    default_timeout_sec: int = 600
    # 后台 agy 最大并发任务数（允许 1..10，避免资源打满与配额统计互扰）
    max_concurrent_tasks: int = 2
    # 默认关闭动态客户端注册（DCR /register），防止公网刷爆客户端存储
    enable_dcr: bool = False
    # 允许的 OAuth 回调域名白名单（以 "." 开头表示匹配该后缀子域，其余为精确主机名匹配）
    allowed_redirect_hosts: list[str] = field(
        default_factory=lambda: [
            "google.com",
            ".google.com",
            ".googleusercontent.com",
            "localhost",
            "127.0.0.1",
            "::1",
        ]
    )
    # 敏感 OAuth 端点限流配置（每分钟请求上限与口令连续输错冷却秒数）
    oauth_rate_limit_per_min: int = 15
    oauth_fail_lockout_sec: int = 300
    oauth_client_id: str = "gemini-agy-client"
    oauth_client_secret: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    approval_passcode: str = field(default_factory=_generate_passcode)
    # 令牌有效期（秒）：访问令牌 24 小时，刷新令牌 90 天
    access_token_ttl_sec: int = 86400
    refresh_token_ttl_sec: int = 86400 * 90

    @property
    def mcp_url(self) -> str:
        """返回完整的公网 MCP 端点地址。"""
        return f"{self.public_base_url.rstrip('/')}/mcp"


def load_config(path: Path | None = None) -> BridgeConfig:
    """加载配置文件；若不存在则自动创建并写入默认随机密钥。"""
    target_path = path or CONFIG_PATH
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if not target_path.exists():
        cfg = BridgeConfig()
        save_config(cfg, target_path)
        return cfg

    raw = json.loads(target_path.read_text(encoding="utf-8"))
    defaults = asdict(BridgeConfig())
    # 用默认字段补齐可能缺失的新增配置项
    merged = {**defaults, **{k: v for k, v in raw.items() if k in defaults}}
    cfg = BridgeConfig(**merged)
    if set(raw.keys()) != set(defaults.keys()):
        save_config(cfg, target_path)
    return cfg


def save_config(cfg: BridgeConfig, path: Path | None = None) -> None:
    """以 UTF-8 格式化写入配置文件。"""
    target_path = path or CONFIG_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.write_text(
        json.dumps(asdict(cfg), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def is_bridge_self_path(target: Path, bridge_root: Path | None = None) -> bool:
    """判断目标路径是否等于桥接根目录、位于其内部或为其父目录。"""
    resolved_target = target.resolve()
    resolved_root = (bridge_root or BASE_DIR).resolve()
    return (
        resolved_target == resolved_root
        or resolved_target.is_relative_to(resolved_root)
        or resolved_root.is_relative_to(resolved_target)
    )


def resolve_workspace(
    cfg: BridgeConfig,
    workspace: str = "",
    *,
    bridge_root: Path | None = None,
) -> Path:
    """校验并解析目标工作区路径。"""
    raw = (workspace or "").strip() or cfg.default_workspace
    target = Path(raw).expanduser().resolve()
    if not target.exists() or not target.is_dir():
        raise ValueError(f"工作区目录不存在或不是文件夹: {target}")

    # 开启自目录黑名单时，严格禁止等于桥接目录、其子目录或其父目录
    if getattr(cfg, "block_self_dir", True):
        root_guard = (bridge_root or BASE_DIR).resolve()
        if is_bridge_self_path(target, root_guard):
            raise ValueError(
                f"工作区命中自目录保护黑名单，禁止访问桥接目录及其子/父目录: {target}"
            )

    # "*" 表示放行所有已存在的本地目录（仍受 block_self_dir 保护）
    if "*" in cfg.allowed_roots:
        return target

    for root in cfg.allowed_roots:
        root_path = Path(root).expanduser().resolve()
        try:
            target.relative_to(root_path)
            return target
        except ValueError:
            continue

    raise ValueError(
        f"工作区不在白名单 allowed_roots 内: {target}（当前允许: {cfg.allowed_roots}）"
    )
