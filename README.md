# AGY MCP Bridge

把本机的 [Antigravity CLI](https://antigravity.google)（`agy`）默认 Agent 封装成一个**远程 MCP 服务**：让 Gemini 等支持自定义 MCP 连接器的客户端，通过 OAuth 2.1 安全授权后，异步驱动你本机的 `agy` 完成编码任务，并以零额度方式只读浏览你的代码仓库。

> 当前仅面向 **Windows**（依赖 PowerShell、计划任务与 tkinter 监控界面）。
>
> **让 AI 帮你部署**：直接把 [`AGENT.md`](AGENT.md) 发给你的 AI 助手（Antigravity / Gemini / Claude / Cursor 等），即可让它按标准步骤带你完成安装、Tailscale Funnel 配置、OAuth 绑定与排障。

## 核心特性

- **调用 `agy -p` 默认 Agent，避开 4x 倍率坑**：始终使用 1x 正常倍率的默认 Agent，绝不触发自定义 Agent 的 4x 配额消耗。
- **Streamable HTTP MCP + OAuth 2.1 / PKCE**：基于官方 `mcp` SDK（FastMCP），预注册 OAuth 客户端，同时兼容 `client_secret_post` 与 `client_secret_basic`；网页授权需输入本地口令。
- **Tailscale Funnel 公网穿透**：服务只监听 `127.0.0.1`，通过 Tailscale Funnel 暴露 HTTPS 地址，无需公网 IP 与端口映射。
- **零额度只读工具**：`agy_list_files` / `agy_read_file` / `agy_git_readonly` 为纯 Python 实现，不消耗模型额度、毫秒级响应。
- **自目录保护与安全审计**：默认禁止把桥接服务自身目录及其父/子目录当作工作区；敏感端点限流、口令连错冷却、独立安全审计日志、输出敏感凭证兜底脱敏。
- **脱离式防砖重启**：`agy_restart` 先对全部核心模块做 `py_compile` 与配置检查，通过后由独立进程延迟重启并健康回检，改坏代码不会把服务“重启死”。
- **桌面监控 UI**：零依赖 tkinter 本地上位机，实时查看任务、配额、日志与 Funnel 状态。

## 架构概览

```mermaid
flowchart LR
    C["Gemini / MCP 客户端"] -->|"HTTPS + OAuth 2.1"| F["Tailscale Funnel"]
    F -->|"127.0.0.1:8765"| S["server.py<br/>FastMCP + 安全中间件"]
    S --> O["oauth_provider.py<br/>授权 / 令牌"]
    S --> R["agy_runner.py<br/>异步任务 + 配额监控"]
    S --> T["readonly_tools.py<br/>只读文件 / Git"]
    S --> A["security_audit.py<br/>审计与日志脱敏"]
    R -->|"agy -p"| G["本机 agy CLI"]
    M["monitor_ui.py<br/>桌面监控"] -. "只读 state/" .-> ST[("state/")]
    S --> ST
```

| 路径 | 作用 |
| --- | --- |
| `src/agy_mcp_bridge/server.py` | ASGI 应用入口：MCP 工具注册、限流 / 审计 / 兼容中间件、重启调度 |
| `src/agy_mcp_bridge/oauth_provider.py` | OAuth 2.1 授权服务器（PKCE、令牌哈希存储、刷新令牌） |
| `src/agy_mcp_bridge/agy_runner.py` | 异步启动 `agy`、并发控制、超时 / 取消、`token_usage` 与配额差值统计 |
| `src/agy_mcp_bridge/readonly_tools.py` | 只读文件列举、按行读取、白名单 Git 查询 |
| `src/agy_mcp_bridge/security_audit.py` | 安全审计日志、日志轮转、凭证脱敏 |
| `src/agy_mcp_bridge/config.py` | 配置加载、工作区白名单与自目录校验 |
| `src/agy_mcp_bridge/start_daemon.py` / `scripts/install_autostart.ps1` | 无窗口后台启动与登录自启计划任务 |
| `src/agy_mcp_bridge/restart_worker.py` / `scripts/restart_bridge.ps1` | 脱离式防砖重启 |
| `src/agy_mcp_bridge/monitor_ui.py` / `scripts/open_monitor.ps1` | 桌面监控 UI |
| `scripts/start.ps1` | 前台一键启动并打印本地配置信息 |
| `tests/` | 单元与端到端测试（pytest） |

## 环境要求

- Windows 10/11，PowerShell 5.1+（推荐 PowerShell 7）
- Python ≥ 3.11（推荐使用 [uv](https://docs.astral.sh/uv/) 管理依赖）
- 已安装并登录 Antigravity CLI（命令行可执行 `agy`）
- [Tailscale](https://tailscale.com/) 并已启用 Funnel（需要公网访问时）

## 快速部署

```powershell
# 1. 克隆并安装依赖
git clone https://github.com/LariMar006/agy-mcp-bridge.git
cd agy-mcp-bridge
uv sync                      # 会创建 .venv 并安装依赖（含 dev 组：pytest）

# 2. 生成配置：复制示例并按需修改；留空 config.json 时首次启动会自动生成随机密钥
Copy-Item config.example.json config.json
notepad config.json          # 至少修改 public_base_url / default_workspace / allowed_roots / 两个密钥

# 3. 创建默认工作区（默认值为 ~/agy-workspace，也可在 config.json 中改成别的目录）
New-Item -ItemType Directory -Force "$HOME\agy-workspace" | Out-Null

# 4. 启动服务
.\scripts\start.ps1                  # 前台启动，并打印连接信息（含密钥，请勿截图外传）
# 或：注册登录自启（无需管理员权限）
.\scripts\install_autostart.ps1

# 5. 用 Tailscale Funnel 暴露本机端口
tailscale funnel --bg 8765

# 6. 验证
curl http://127.0.0.1:8765/health
```

然后在 Gemini 的自定义 MCP 连接器中填写：

| 项 | 值 |
| --- | --- |
| MCP URL | `https://<机器名>.<tailnet>.ts.net/mcp` |
| OAuth Client ID | `config.json` 中的 `oauth_client_id`（默认 `gemini-agy-client`） |
| OAuth Client Secret | `config.json` 中的 `oauth_client_secret` |

授权时浏览器会弹出本机授权页，输入 `approval_passcode` 即可完成连接。桌面监控：`.\scripts\open_monitor.ps1`。

### 主要配置项（`config.json`）

完整字段见 [`config.example.json`](config.example.json)，其中最重要的几项：

| 字段 | 说明 |
| --- | --- |
| `public_base_url` | 公网 HTTPS 基址（Funnel 域名），OAuth 发行者与 MCP URL 均由它生成 |
| `agy_exe` | `agy` 可执行文件路径；默认从 `PATH` 或 `%LOCALAPPDATA%\agy\bin` 推导 |
| `default_workspace` | `agy_start` 未指定工作区时使用的目录，默认 `~/agy-workspace` |
| `allowed_roots` | 工作区白名单；`["*"]` 放行全部本地目录，**建议收紧为具体目录** |
| `block_self_dir` | 自目录保护，默认 `true`，不建议关闭 |
| `skip_permissions` | 是否给 `agy` 加 `--dangerously-skip-permissions`，默认 `false` |
| `max_concurrent_tasks` | 后台 `agy` 最大并发数（1~10），默认 2 |
| `enable_dcr` | 是否开放动态客户端注册，默认 `false` |
| `allowed_redirect_hosts` | OAuth 回调域名白名单 |

## MCP 工具列表

| 工具 | 说明 | 消耗额度 |
| --- | --- | --- |
| `agy_start` | 异步启动 `agy -p` 任务，立即返回 `task_id`；支持 `workspace` / `conversation_id` / `mode`（`auto`、`accept-edits`、`plan`）/ `model` / `timeout_sec` | 是 |
| `agy_poll` | 长轮询任务状态与结果，支持 `offset` / `max_chars` 分片补读，返回 `token_usage` 与 `quota_delta_pct` | 否 |
| `agy_cancel` | 取消排队中或运行中的任务 | 否 |
| `agy_list_tasks` | 列出最近任务 | 否 |
| `agy_usage` | 查询 5 小时 / 每周剩余配额（`agy usage --json`） | 否 |
| `agy_list_files` | 只读列举白名单目录下的文件 | 否 |
| `agy_read_file` | 按行读取白名单内文本 / 源码文件 | 否 |
| `agy_git_readonly` | 只读 Git 查询，仅 `status` / `diff` / `log` | 否 |
| `agy_get_logs` | 拉取 `security` / `server` / `restart` 日志尾部（已脱敏） | 否 |
| `agy_restart` | 防砖检查后脱离式延迟重启服务，支持 `dry_run` | 否 |

## 安全设计说明

1. **最小暴露面**：服务只绑定 `127.0.0.1`；公网入口仅 Tailscale Funnel 的 HTTPS，并校验 Host / Origin。
2. **OAuth 2.1 + PKCE**：令牌以 `sha256` 哈希落盘，访问令牌 24 小时、刷新令牌 90 天；默认关闭 DCR；回调域名白名单。
3. **限流与口令保护**：`/authorize`、`/oauth/approve`、`/token`、`/register` 按 IP 限流，口令连续输错会触发冷却锁定。
4. **工作区隔离**：`allowed_roots` 白名单 + `block_self_dir` 自目录黑名单（含父 / 子目录），路径统一做 `realpath` 解析。
5. **只读工具加固**：拦截 UNC / 设备路径、`..` 穿越、NTFS 备用数据流、越界符号链接、二进制文件与敏感文件名（如密钥、`.env`、凭证文件）；Git 仅放行硬编码的只读子命令与受控环境变量。
6. **审计与脱敏**：所有放行 / 拦截写入 `state/security.log`；返回内容与日志统一做 Token、私钥、API Key 等兜底脱敏。
7. **本地敏感文件不入库**：`config.json` 与 `state/` 已在 `.gitignore` 中忽略，**请勿提交**。
8. **危险开关默认关闭**：`skip_permissions`、`enable_dcr` 默认均为 `false`。

> 重要：`agy_start` 会让本机 Agent 在工作区内读写文件、执行命令。请只把授权口令与 OAuth 密钥交给你信任的客户端，并尽量把 `allowed_roots` 收紧到具体项目目录。

## 运行测试

```powershell
.\.venv\Scripts\python.exe -m pytest
```

## 常见问题

**Q：为什么必须走 `agy -p` 默认 Agent？**
自定义 Agent 会按 4x 倍率消耗配额，桥接层固定使用默认 Agent 以保证 1x 计费。

**Q：授权页提示口令错误或被锁定？**
口令在 `config.json` 的 `approval_passcode`。连续输错会冷却 `oauth_fail_lockout_sec`（默认 300 秒），等待后重试即可。

**Q：提示“工作区命中自目录保护黑名单”？**
工作区不能是桥接目录本身、其子目录或其父目录。请把项目放到桥接目录之外的独立路径。

**Q：提示“工作区不在白名单 allowed_roots 内”？**
把目标目录加入 `config.json` 的 `allowed_roots`，然后调用 `agy_restart`（或重启服务）使其生效。

**Q：找不到 `agy`？**
确认命令行能执行 `agy`，或在 `config.json` 中把 `agy_exe` 设为完整路径。

**Q：修改代码后担心重启失败？**
使用 `agy_restart`（或 `scripts/restart_bridge.ps1`）：先 `py_compile` 全部核心模块，失败则中止且不触碰线上服务；成功后停旧启新并健康回检，日志见 `state/restart.log`。

**Q：编辑器里满屏红色但测试通过？**
多为语言服务器索引过期，重启语言服务器即可。

## 许可证

本项目采用 **MITNC-1.0（MIT + NO CLAUDE License）**，详见 [LICENSE](LICENSE)。
SPDX 标识：`LicenseRef-MITNC-1.0`；协议原文来自官方仓库 [the-shop/mitnc](https://github.com/the-shop/mitnc/tree/main/versions/MITNC-1.0)。

Copyright (c) 2026 LariMar
