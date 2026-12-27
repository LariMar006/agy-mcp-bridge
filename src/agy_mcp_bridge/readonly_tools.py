"""AGY MCP Bridge 纯 Python 只读代码审查工具模块（零 CLI 额度、毫秒级、零第三方依赖）。

提供 3 个精简只读能力：
- list_files: 列举白名单目录内的文件/子目录（跳过噪音目录与敏感文件）
- read_file_lines: 按 1-indexed 行号读取白名单内的文本/源码文件（拦截二进制与敏感文件）
- git_readonly: 执行硬编码只读 git 子命令（status / diff / log），支持 offset 分片补读

安全纪律：
- 严格复用 `config.py` 的 `allowed_roots`、`block_self_dir` 与 `os.path.realpath` 真实路径解析；
- 禁止访问桥接服务自身目录及其子/父目录，禁止 UNC 路径、路径穿越、NTFS 备用数据流与越界符号链接；
- 拦截敏感文件名与二进制文件，对所有返回内容执行敏感凭证兜底脱敏；
- 所有安全拦截与只读调用均写入 `security_audit` 审计日志。
"""

from __future__ import annotations

import fnmatch
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from agy_mcp_bridge.config import BASE_DIR, BridgeConfig, is_bridge_self_path
from agy_mcp_bridge.security_audit import REDACTED_PLACEHOLDER, SecurityAuditLogger, redact_log_line

BRIDGE_ROOT = BASE_DIR
DEFAULT_MAX_CHARS = 30_000
HARD_MAX_CHARS = 60_000
DEFAULT_MAX_ENTRIES = 200
HARD_MAX_ENTRIES = 1000
DEFAULT_END_LINE = 250
MAX_READ_FILE_BYTES = 20 * 1024 * 1024  # 20 MiB 单文件扫描防 OOM 硬上限
BINARY_SNIFF_BYTES = 8192
GIT_TIMEOUT_SEC = 10
GIT_LOG_MAX_COUNT = 15
ALLOWED_GIT_ACTIONS = frozenset({"status", "diff", "log"})
DEFAULT_SKIP_DIRS = frozenset({".git", "build", "__pycache__", "node_modules"})
_NO_WINDOW_FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# 敏感文件名黑名单（小写匹配，并兼容 Windows 剥离尾随点/空格的特性）
SENSITIVE_FILE_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*secret*",
    "*token*",
    "oauth_store.json",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "id_dsa*",
    "credentials.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
)

# 常见二进制扩展名黑名单（小写）
BINARY_EXTENSIONS = frozenset(
    {
        ".exe",
        ".dll",
        ".pyd",
        ".so",
        ".dylib",
        ".bin",
        ".dat",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".pyc",
        ".pyo",
        ".class",
        ".jar",
        ".war",
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".ico",
        ".webp",
        ".tif",
        ".tiff",
        ".psd",
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".mp3",
        ".mp4",
        ".wav",
        ".flac",
        ".ogg",
        ".avi",
        ".mkv",
        ".mov",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".o",
        ".obj",
        ".a",
        ".lib",
        ".elf",
        ".hex",
        ".wasm",
    }
)

# 额外代码内容兜底脱敏规则（与 security_audit.redact_log_line 叠加，避免误伤常规源码可读性）
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_EXTRA_SECRET_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # GitHub Classic / Fine-Grained PAT
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), REDACTED_PLACEHOLDER),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), REDACTED_PLACEHOLDER),
    # Google API Key
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), REDACTED_PLACEHOLDER),
    # AWS Access Key ID
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED_PLACEHOLDER),
    # OpenAI / Anthropic 风格 sk- 密钥
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b"), REDACTED_PLACEHOLDER),
)


def _audit_block(
    audit_logger: SecurityAuditLogger | None,
    *,
    event: str,
    target: str,
    reason: str,
) -> None:
    """记录越界或敏感访问拦截审计日志。"""
    if audit_logger is not None:
        audit_logger.log_event(
            event,
            method="MCP",
            path=target or "-",
            status=403,
            reason=reason,
            mirror_warning=True,
        )


def _audit_allow(
    audit_logger: SecurityAuditLogger | None,
    *,
    event: str,
    target: str,
    reason: str,
) -> None:
    """记录合法只读访问的轻量审计日志（不镜像为 server.log WARNING）。"""
    if audit_logger is not None:
        audit_logger.log_event(
            event,
            method="MCP",
            path=target or "-",
            status=200,
            reason=reason,
            mirror_warning=False,
        )


def _normalize_int(
    value: Any,
    *,
    default: int,
    min_value: int,
    max_value: int,
) -> int:
    """将输入参数安全转换为闭区间 `[min_value, max_value]` 内的整数。"""
    if isinstance(value, bool):
        num = default
    else:
        try:
            num = int(value)
        except (TypeError, ValueError):
            num = default
    return max(min_value, min(num, max_value))


def _norm_path_for_compare(path_str: str) -> Path:
    """规范化真实路径用于跨大小写（Windows）前缀与归属比较。"""
    return Path(os.path.normcase(os.path.realpath(path_str)))


def _is_unc_or_device_path(raw: str) -> bool:
    """检测 UNC 共享路径或 Windows 设备命名空间路径（\\\\server\\share、//server/share、\\\\?\\ 等）。"""
    return raw.startswith("\\\\") or raw.startswith("//")


def _has_path_traversal_segment(raw: str) -> bool:
    """检测原始路径中是否包含 `..` 路径穿越段。"""
    parts = re.split(r"[\\/]+", raw)
    return any(part == ".." for part in parts)


def _has_illegal_colon_or_ads(raw: str) -> bool:
    """检测非法冒号（如 Windows 驱动器相对路径 `C:foo` 或 NTFS 备用数据流 `file:stream`）。"""
    if os.name == "nt":
        # 允许形如 `C:\...` 或 `C:/...` 的标准盘符前缀，其余位置禁止出现冒号
        if len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":":
            if len(raw) == 2 or raw[2] not in ("\\", "/"):
                return True
            return ":" in raw[2:]
        return ":" in raw
    return False


def is_sensitive_filename(name_or_path: str | Path) -> bool:
    """判断文件名是否命中敏感凭证/密钥文件黑名单。"""
    raw_name = Path(str(name_or_path)).name
    if not raw_name:
        return False
    # 兼容 Windows 静默剥离尾随空格与点号的特性
    cleaned = raw_name.strip().rstrip(". ").lower()
    if not cleaned:
        return False
    return any(
        fnmatch.fnmatchcase(cleaned, pattern)
        for pattern in SENSITIVE_FILE_PATTERNS
    )


def redact_sensitive_text(text: str) -> str:
    """复用 `security_audit.redact_log_line` 并叠加高置信度密钥/私钥块兜底脱敏。"""
    if not text:
        return text
    redacted = _PEM_PRIVATE_KEY_RE.sub(REDACTED_PLACEHOLDER, text)
    for pattern, repl in _EXTRA_SECRET_RULES:
        redacted = pattern.sub(repl, redacted)
    if "\n" in redacted:
        return "\n".join(redact_log_line(line) for line in redacted.splitlines()) + (
            "\n" if redacted.endswith("\n") else ""
        )
    return redact_log_line(redacted)


def _is_under_allowed_roots(real_target: Path, cfg: BridgeConfig) -> bool:
    """严格对齐 `config.resolve_workspace` 规则校验 `real_target` 是否在 `allowed_roots` 内。"""
    if "*" in cfg.allowed_roots:
        return True
    cmp_target = _norm_path_for_compare(str(real_target))
    for root in cfg.allowed_roots:
        if not root or not isinstance(root, str):
            continue
        expanded = os.path.expanduser(root.strip())
        if not expanded:
            continue
        cmp_root = _norm_path_for_compare(expanded)
        if cmp_target == cmp_root or cmp_target.is_relative_to(cmp_root):
            return True
    return False


def _hits_bridge_self_guard(
    real_target: Path,
    cfg: BridgeConfig,
    bridge_root: Path | None = None,
) -> bool:
    """校验 `real_target` 是否命中 `block_self_dir` 自目录黑名单（含自身、子路径与父目录）。"""
    if not getattr(cfg, "block_self_dir", True):
        return False
    guard_root = Path(os.path.realpath(str(bridge_root or BRIDGE_ROOT)))
    cmp_target = _norm_path_for_compare(str(real_target))
    cmp_guard = _norm_path_for_compare(str(guard_root))
    return is_bridge_self_path(cmp_target, cmp_guard)


def validate_readonly_path(
    cfg: BridgeConfig,
    raw_path: str,
    *,
    expect_dir: bool,
    check_sensitive_file: bool = False,
    bridge_root: Path | None = None,
    audit_logger: SecurityAuditLogger | None = None,
    tool_name: str = "readonly",
) -> Path:
    """统一校验只读路径：拦截空路径、UNC、路径穿越、ADS、符号链接越界、`block_self_dir`、非白名单路径及敏感文件名。"""
    if not isinstance(raw_path, str) or not raw_path.strip():
        _audit_block(
            audit_logger,
            event="readonly_path_blocked",
            target=str(raw_path),
            reason=f"{tool_name}:empty_path",
        )
        raise ValueError("路径不能为空。")

    cleaned_raw = raw_path.strip()
    if "\x00" in cleaned_raw or "\r" in cleaned_raw or "\n" in cleaned_raw:
        _audit_block(
            audit_logger,
            event="readonly_path_blocked",
            target=cleaned_raw,
            reason=f"{tool_name}:invalid_control_chars",
        )
        raise ValueError("路径包含非法控制字符。")

    if _is_unc_or_device_path(cleaned_raw):
        _audit_block(
            audit_logger,
            event="readonly_path_blocked",
            target=cleaned_raw,
            reason=f"{tool_name}:unc_or_device_path",
        )
        raise ValueError(f"禁止访问 UNC 或设备路径: {cleaned_raw}")

    if _has_path_traversal_segment(cleaned_raw):
        _audit_block(
            audit_logger,
            event="readonly_path_blocked",
            target=cleaned_raw,
            reason=f"{tool_name}:path_traversal",
        )
        raise ValueError(f"禁止包含路径穿越段 '..': {cleaned_raw}")

    if _has_illegal_colon_or_ads(cleaned_raw):
        _audit_block(
            audit_logger,
            event="readonly_path_blocked",
            target=cleaned_raw,
            reason=f"{tool_name}:illegal_colon_or_ads",
        )
        raise ValueError(f"禁止包含非法盘符相对路径或备用数据流语法: {cleaned_raw}")

    expanded = os.path.expanduser(cleaned_raw)
    real_str = os.path.realpath(expanded)
    if _is_unc_or_device_path(real_str):
        _audit_block(
            audit_logger,
            event="readonly_path_blocked",
            target=cleaned_raw,
            reason=f"{tool_name}:resolved_unc_path",
        )
        raise ValueError(f"符号链接解析结果命中禁止的 UNC 路径: {cleaned_raw}")

    real_target = Path(real_str)

    # 先执行自目录保护与白名单校验，防止通过报错探测越界路径是否存在
    if _hits_bridge_self_guard(real_target, cfg, bridge_root=bridge_root):
        _audit_block(
            audit_logger,
            event="readonly_path_blocked",
            target=cleaned_raw,
            reason=f"{tool_name}:block_self_dir",
        )
        raise ValueError(
            f"路径命中自目录保护黑名单，禁止访问桥接目录及其子/父目录: {cleaned_raw}"
        )

    if not _is_under_allowed_roots(real_target, cfg):
        _audit_block(
            audit_logger,
            event="readonly_path_blocked",
            target=cleaned_raw,
            reason=f"{tool_name}:outside_allowed_roots",
        )
        raise ValueError(
            f"路径不在白名单 allowed_roots 内（含符号链接真实目标校验）: {cleaned_raw}"
        )

    # 在检查 exists() 前对原始文件名与真实文件名双重执行敏感拦截（不泄露存在性，且防软链改名绕过）
    if check_sensitive_file:
        if is_sensitive_filename(cleaned_raw):
            _audit_block(
                audit_logger,
                event="readonly_sensitive_file_blocked",
                target=cleaned_raw,
                reason=f"{tool_name}:sensitive_filename",
            )
            raise ValueError(f"禁止读取敏感文件: {Path(cleaned_raw).name}")
        if is_sensitive_filename(real_target):
            _audit_block(
                audit_logger,
                event="readonly_sensitive_file_blocked",
                target=cleaned_raw,
                reason=f"{tool_name}:sensitive_real_filename",
            )
            raise ValueError(
                f"禁止读取敏感文件（符号链接目标命中黑名单）: {real_target.name}"
            )

    if not real_target.exists():
        raise ValueError(f"目标路径不存在: {real_target}")

    if expect_dir and not real_target.is_dir():
        raise ValueError(f"目标路径不是目录: {real_target}")
    if not expect_dir and not real_target.is_file():
        raise ValueError(f"目标路径不是普通文件: {real_target}")

    return real_target


def _is_binary_file(file_path: Path) -> bool:
    """结合扩展名黑名单与文件头 8 KiB 字节嗅探判定是否为二进制文件。"""
    if file_path.suffix.lower() in BINARY_EXTENSIONS:
        return True

    with open(file_path, "rb") as fh:
        sample = fh.read(BINARY_SNIFF_BYTES)

    if not sample:
        return False
    if b"\x00" in sample:
        return True

    # 优先尝试 UTF-8 严格解码（兼容 8 KiB 恰好截断多字节字符尾部的场景）
    decoded: str | None = None
    for trim in range(4):
        piece = sample if trim == 0 else sample[:-trim]
        if not piece:
            break
        try:
            decoded = piece.decode("utf-8")
            break
        except UnicodeDecodeError as exc:
            if exc.reason == "unexpected end of data" and trim < 3:
                continue
            break

    # 若非 UTF-8，回退尝试 GB18030（兼容旧中文源码），仍失败则判定二进制
    if decoded is None:
        for trim in range(4):
            piece = sample if trim == 0 else sample[:-trim]
            if not piece:
                break
            try:
                decoded = piece.decode("gb18030")
                break
            except UnicodeDecodeError as exc:
                if exc.reason == "unexpected end of data" and trim < 3:
                    continue
                return True

    if not decoded:
        return False

    # 统计非空白控制字符占比（>5% 视为二进制/损坏流）
    bad_ctrl = sum(
        1
        for ch in decoded
        if (ord(ch) < 32 and ch not in "\t\n\r\f\v\x1b") or ord(ch) == 0x7F
    )
    return (bad_ctrl / len(decoded)) > 0.05


def _matches_list_pattern(rel_posix: str, name: str, pattern: str) -> bool:
    """支持按文件名或相对 POSIX 路径大小写不敏感匹配通配符。"""
    if not pattern:
        return True
    pat_norm = pattern.replace("\\", "/").strip().lower()
    if not pat_norm:
        return True
    rel_lower = rel_posix.lower()
    name_lower = name.lower()
    if "/" in pat_norm:
        return fnmatch.fnmatchcase(rel_lower, pat_norm)
    return fnmatch.fnmatchcase(name_lower, pat_norm) or fnmatch.fnmatchcase(
        rel_lower, pat_norm
    )


def list_files(
    cfg: BridgeConfig,
    path: str,
    pattern: str = "",
    max_entries: int = DEFAULT_MAX_ENTRIES,
    *,
    bridge_root: Path | None = None,
    audit_logger: SecurityAuditLogger | None = None,
) -> dict[str, Any]:
    """列举白名单目录内的文件与子目录（默认跳过 `.git`/`build`/`__pycache__`/`node_modules` 及敏感文件）。"""
    real_dir = validate_readonly_path(
        cfg,
        path,
        expect_dir=True,
        bridge_root=bridge_root,
        audit_logger=audit_logger,
        tool_name="agy_list_files",
    )
    eff_max = _normalize_int(
        max_entries,
        default=DEFAULT_MAX_ENTRIES,
        min_value=1,
        max_value=HARD_MAX_ENTRIES,
    )
    eff_pattern = "" if pattern is None else str(pattern).strip()

    entries: list[dict[str, Any]] = []
    truncated = False
    skipped_sensitive = 0
    approx_chars = 0

    for current_root, dirnames, filenames in os.walk(real_dir, followlinks=False):
        current_path = Path(current_root)
        # 过滤噪音目录、指向越界/自目录的符号链接目录
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            if dname in DEFAULT_SKIP_DIRS:
                continue
            full_sub = current_path / dname
            real_sub = Path(os.path.realpath(str(full_sub)))
            if _hits_bridge_self_guard(real_sub, cfg, bridge_root=bridge_root):
                continue
            if not _is_under_allowed_roots(real_sub, cfg):
                continue
            kept_dirs.append(dname)
            rel_posix = full_sub.relative_to(real_dir).as_posix()
            if _matches_list_pattern(rel_posix, dname, eff_pattern):
                item = {"path": rel_posix, "type": "dir", "size_bytes": 0}
                approx_chars += len(rel_posix) + 40
                if len(entries) >= eff_max or approx_chars > DEFAULT_MAX_CHARS:
                    truncated = True
                    break
                entries.append(item)

        if truncated:
            dirnames[:] = []
            break

        # 绝不进入符号链接子目录，防止环路或越界扫描
        dirnames[:] = [
            d for d in kept_dirs if not (current_path / d).is_symlink()
        ]

        for fname in sorted(filenames):
            full_file = current_path / fname
            real_file = Path(os.path.realpath(str(full_file)))
            if is_sensitive_filename(fname) or is_sensitive_filename(real_file):
                skipped_sensitive += 1
                continue
            if _hits_bridge_self_guard(real_file, cfg, bridge_root=bridge_root):
                continue
            if not _is_under_allowed_roots(real_file, cfg):
                continue
            rel_posix = full_file.relative_to(real_dir).as_posix()
            if not _matches_list_pattern(rel_posix, fname, eff_pattern):
                continue
            try:
                size_bytes = full_file.stat().st_size if full_file.exists() else 0
            except OSError:
                size_bytes = 0
            approx_chars += len(rel_posix) + 48
            if len(entries) >= eff_max or approx_chars > DEFAULT_MAX_CHARS:
                truncated = True
                break
            entries.append(
                {
                    "path": rel_posix,
                    "type": "file",
                    "size_bytes": size_bytes,
                }
            )

        if truncated:
            break

    _audit_allow(
        audit_logger,
        event="readonly_list_files",
        target=str(real_dir),
        reason=f"entries={len(entries)},truncated={truncated},pattern={eff_pattern or '*'}",
    )
    return {
        "root": str(real_dir),
        "pattern": eff_pattern,
        "entries": entries,
        "total_returned": len(entries),
        "truncated": truncated,
        "skipped_sensitive": skipped_sensitive,
    }


def _open_text_lines(file_path: Path) -> tuple[list[str], str]:
    """以 UTF-8（必要时回退 GB18030 / replace）流式读取全部文本行（受最大字节上限约束）。"""
    raw_bytes = file_path.read_bytes()
    try:
        text = raw_bytes.decode("utf-8")
        encoding = "utf-8"
    except UnicodeDecodeError:
        try:
            text = raw_bytes.decode("gb18030")
            encoding = "gb18030"
        except UnicodeDecodeError:
            text = raw_bytes.decode("utf-8", errors="replace")
            encoding = "utf-8-replace"
    return text.splitlines(), encoding


def read_file_lines(
    cfg: BridgeConfig,
    path: str,
    start_line: int = 1,
    end_line: int = DEFAULT_END_LINE,
    max_chars: int = DEFAULT_MAX_CHARS,
    *,
    bridge_root: Path | None = None,
    audit_logger: SecurityAuditLogger | None = None,
) -> dict[str, Any]:
    """按 1-indexed 行号只读读取白名单内的文本/源码文件，并执行敏感文件/二进制拦截与兜底脱敏。"""
    real_file = validate_readonly_path(
        cfg,
        path,
        expect_dir=False,
        check_sensitive_file=True,
        bridge_root=bridge_root,
        audit_logger=audit_logger,
        tool_name="agy_read_file",
    )

    file_size = real_file.stat().st_size
    if file_size > MAX_READ_FILE_BYTES:
        _audit_block(
            audit_logger,
            event="readonly_file_too_large",
            target=str(real_file),
            reason=f"agy_read_file:size={file_size}",
        )
        raise ValueError(
            f"文件超过单次只读大小上限 ({MAX_READ_FILE_BYTES} 字节): {file_size}"
        )

    if _is_binary_file(real_file):
        _audit_block(
            audit_logger,
            event="readonly_binary_blocked",
            target=str(real_file),
            reason="agy_read_file:binary_file",
        )
        raise ValueError(f"禁止读取二进制文件: {real_file.name}")

    eff_start = _normalize_int(start_line, default=1, min_value=1, max_value=10_000_000)
    eff_end = _normalize_int(
        end_line,
        default=max(eff_start, DEFAULT_END_LINE),
        min_value=eff_start,
        max_value=10_000_000,
    )
    eff_max_chars = _normalize_int(
        max_chars,
        default=DEFAULT_MAX_CHARS,
        min_value=1,
        max_value=HARD_MAX_CHARS,
    )

    all_lines, encoding = _open_text_lines(real_file)
    total_lines = len(all_lines)

    if total_lines == 0 or eff_start > total_lines:
        _audit_allow(
            audit_logger,
            event="readonly_read_file",
            target=str(real_file),
            reason=f"lines=0/{total_lines},start={eff_start}",
        )
        return {
            "path": str(real_file),
            "encoding": encoding,
            "start_line": eff_start,
            "end_line": eff_start - 1,
            "total_lines": total_lines,
            "file_size_bytes": file_size,
            "has_more": False,
            "truncated": False,
            "content": "",
        }

    clamped_end = min(eff_end, total_lines)
    # 对选定窗口整体先做多行敏感内容脱敏（覆盖跨行 PEM 私钥块与逐行凭证）
    selected_raw = "\n".join(all_lines[eff_start - 1 : clamped_end])
    selected_safe_lines = redact_sensitive_text(selected_raw).split("\n")

    formatted_lines: list[str] = []
    used_chars = 0
    truncated = False
    actual_end = eff_start - 1

    for offset_idx, safe_line in enumerate(selected_safe_lines):
        line_no = eff_start + offset_idx
        numbered = f"{line_no}: {safe_line}"
        extra = len(numbered) if not formatted_lines else len(numbered) + 1
        if used_chars + extra <= eff_max_chars:
            formatted_lines.append(numbered)
            used_chars += extra
            actual_end = line_no
        else:
            truncated = True
            if not formatted_lines:
                formatted_lines.append(numbered[:eff_max_chars])
                actual_end = line_no
            break

    has_more = truncated or (actual_end < total_lines)
    content = "\n".join(formatted_lines)

    _audit_allow(
        audit_logger,
        event="readonly_read_file",
        target=str(real_file),
        reason=f"range={eff_start}-{actual_end}/{total_lines},truncated={truncated}",
    )
    return {
        "path": str(real_file),
        "encoding": encoding,
        "start_line": eff_start,
        "end_line": actual_end,
        "total_lines": total_lines,
        "file_size_bytes": file_size,
        "has_more": has_more,
        "truncated": truncated,
        "content": content,
    }


def _validate_git_subpath(
    cfg: BridgeConfig,
    real_workspace: Path,
    rel_path: str,
    *,
    bridge_root: Path | None = None,
    audit_logger: SecurityAuditLogger | None = None,
) -> str:
    """严格校验 `agy_git_readonly` 的可选单文件相对路径，防御 `-` 参数注入与路径越界。"""
    if not isinstance(rel_path, str):
        _audit_block(
            audit_logger,
            event="readonly_git_blocked",
            target=str(rel_path),
            reason="agy_git_readonly:invalid_path_type",
        )
        raise ValueError("git path 参数必须为字符串。")

    cleaned = rel_path.strip()
    if not cleaned:
        return ""

    if "\x00" in cleaned or "\r" in cleaned or "\n" in cleaned:
        _audit_block(
            audit_logger,
            event="readonly_git_blocked",
            target=cleaned,
            reason="agy_git_readonly:control_chars_in_path",
        )
        raise ValueError("git path 包含非法控制字符。")

    if cleaned.startswith("-"):
        _audit_block(
            audit_logger,
            event="readonly_git_blocked",
            target=cleaned,
            reason="agy_git_readonly:flag_injection_blocked",
        )
        raise ValueError(f"禁止 path 参数以 '-' 开头（防参数注入）: {cleaned}")

    if (
        _is_unc_or_device_path(cleaned)
        or _has_path_traversal_segment(cleaned)
        or os.path.isabs(cleaned)
        or ":" in cleaned
    ):
        _audit_block(
            audit_logger,
            event="readonly_git_blocked",
            target=cleaned,
            reason="agy_git_readonly:unsafe_subpath",
        )
        raise ValueError(f"git path 必须为工作区内的安全相对路径: {cleaned}")

    joined = real_workspace / cleaned
    real_joined = Path(os.path.realpath(str(joined)))
    cmp_ws = _norm_path_for_compare(str(real_workspace))
    cmp_joined = _norm_path_for_compare(str(real_joined))
    if not (cmp_joined == cmp_ws or cmp_joined.is_relative_to(cmp_ws)):
        _audit_block(
            audit_logger,
            event="readonly_git_blocked",
            target=cleaned,
            reason="agy_git_readonly:symlink_escape_workspace",
        )
        raise ValueError(f"git path 解析后越出工作区边界: {cleaned}")

    if _hits_bridge_self_guard(real_joined, cfg, bridge_root=bridge_root):
        _audit_block(
            audit_logger,
            event="readonly_git_blocked",
            target=cleaned,
            reason="agy_git_readonly:block_self_dir",
        )
        raise ValueError(f"git path 命中自目录保护黑名单: {cleaned}")

    if is_sensitive_filename(cleaned) or is_sensitive_filename(real_joined):
        _audit_block(
            audit_logger,
            event="readonly_sensitive_file_blocked",
            target=cleaned,
            reason="agy_git_readonly:sensitive_filename",
        )
        raise ValueError(f"禁止通过 git 读取敏感文件: {cleaned}")

    return cleaned.replace("\\", "/")


def _build_git_env() -> dict[str, str]:
    """构建无交互提示、UTF-8 编码的 git 子进程环境。"""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def git_readonly(
    cfg: BridgeConfig,
    workspace: str,
    action: str = "status",
    path: str = "",
    staged: bool = False,
    offset: int = 0,
    max_chars: int = DEFAULT_MAX_CHARS,
    *,
    bridge_root: Path | None = None,
    audit_logger: SecurityAuditLogger | None = None,
) -> dict[str, Any]:
    """在白名单工作区内执行硬编码只读 git 命令（status / diff / log），支持 offset 分片补读。"""
    eff_action = action.strip().lower() if isinstance(action, str) else ""
    if eff_action not in ALLOWED_GIT_ACTIONS:
        _audit_block(
            audit_logger,
            event="readonly_git_blocked",
            target=str(workspace),
            reason=f"agy_git_readonly:disallowed_action={eff_action or type(action).__name__}",
        )
        raise ValueError(
            f"不支持的只读 git action: {action!r}，仅允许: {', '.join(sorted(ALLOWED_GIT_ACTIONS))}"
        )

    real_workspace = validate_readonly_path(
        cfg,
        workspace,
        expect_dir=True,
        bridge_root=bridge_root,
        audit_logger=audit_logger,
        tool_name="agy_git_readonly",
    )

    safe_rel_path = _validate_git_subpath(
        cfg,
        real_workspace,
        path or "",
        bridge_root=bridge_root,
        audit_logger=audit_logger,
    )

    eff_offset = _normalize_int(offset, default=0, min_value=0, max_value=100_000_000)
    eff_max_chars = _normalize_int(
        max_chars,
        default=DEFAULT_MAX_CHARS,
        min_value=1,
        max_value=HARD_MAX_CHARS,
    )

    # 硬编码只读子命令白名单，严禁外部 diff/textconv 驱动与 shell=True
    if eff_action == "status":
        cmd = ["git", "-c", "core.quotepath=false", "status", "--short", "--branch"]
    elif eff_action == "diff":
        cmd = [
            "git",
            "-c",
            "core.quotepath=false",
            "diff",
            "--no-ext-diff",
            "--no-textconv",
        ]
        if staged:
            cmd.append("--cached")
    else:  # log
        cmd = [
            "git",
            "-c",
            "core.quotepath=false",
            "log",
            "-n",
            str(GIT_LOG_MAX_COUNT),
            "--oneline",
            "--stat",
        ]

    if safe_rel_path:
        cmd.extend(["--", safe_rel_path])

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(real_workspace),
            env=_build_git_env(),
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_TIMEOUT_SEC,
            creationflags=_NO_WINDOW_FLAGS,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        _audit_block(
            audit_logger,
            event="readonly_git_timeout",
            target=str(real_workspace),
            reason=f"action={eff_action},timeout={GIT_TIMEOUT_SEC}s",
        )
        raise TimeoutError(
            f"git {eff_action} 执行超过 {GIT_TIMEOUT_SEC} 秒超时。"
        ) from exc
    except FileNotFoundError as exc:
        raise RuntimeError("本机未找到 git 可执行文件。") from exc

    # 先整体脱敏再分片，杜绝敏感凭证在分片边界被拆开而绕过打码
    full_stdout = redact_sensitive_text(proc.stdout or "")
    full_stderr = redact_sensitive_text((proc.stderr or "").strip())

    total_chars = len(full_stdout)
    chunk = full_stdout[eff_offset : eff_offset + eff_max_chars]
    next_offset = eff_offset + len(chunk)
    has_more = next_offset < total_chars
    truncated = has_more or (eff_offset > 0)

    _audit_allow(
        audit_logger,
        event="readonly_git_readonly",
        target=str(real_workspace),
        reason=(
            f"action={eff_action},staged={bool(staged)},"
            f"path={safe_rel_path or '-'},rc={proc.returncode}"
        ),
    )

    result: dict[str, Any] = {
        "ok": proc.returncode == 0,
        "workspace": str(real_workspace),
        "action": eff_action,
        "staged": bool(staged) if eff_action == "diff" else False,
        "path": safe_rel_path,
        "returncode": proc.returncode,
        "offset": eff_offset,
        "next_offset": next_offset,
        "total_chars": total_chars,
        "has_more": has_more,
        "truncated": truncated,
        "content": chunk,
    }
    if full_stderr:
        result["stderr"] = full_stderr[:2000]
    return result
