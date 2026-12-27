# AGENT.md — AGY MCP Bridge AI 辅助部署指南

> **用途**：本文件是写给 **AI 助手**（如 Antigravity、Gemini、Claude、Codex、Cursor 等）的操作手册。当用户把本仓库或本文件发给你并说“帮我部署 agy-mcp-bridge”时，请严格按本指南分步引导或执行部署。

---

## 0. 给 AI 的执行原则

1. **先确认协助模式**：
   - **有本机终端权限**：按下方 Step 1 → Step 7 逐步执行只读检查与安装命令；但涉及**账号登录、开启公网 Funnel、写入/展示密钥、注册开机自启**时，先向用户说明并确认。
   - **纯对话模式（无终端权限）**：**每次只发 1 个步骤的命令**，等用户粘贴回显后再进入下一步，避免一次倾倒整篇文档导致用户迷失。
2. **平台边界**：本项目当前仅支持 **Windows 10/11**（依赖 PowerShell、Windows 计划任务与 tkinter）。若用户在 macOS/Linux 上，请先明确告知当前不原生支持，不要强行执行 `.ps1` 脚本。
3. **安全红线（严禁违反）**：
   - **绝不泄露密钥**：`config.json` 中的 `oauth_client_secret`、`approval_passcode` 以及 `state/` 下的运行态文件绝不可提交到 Git，也不要在公开场景截图或外传。
   - **绝不裸奔监听**：保持 `"host": "127.0.0.1"`，**严禁**改为 `"0.0.0.0"`；公网入口仅走 Tailscale Funnel HTTPS。
   - **绝不默认放宽危险开关**：除非用户明确理解风险并主动要求，否则保持 `"block_self_dir": true`、`"skip_permissions": false`、`"enable_dcr": false`。
   - **绝不暴力杀进程**：重启服务请使用 `scripts/restart_bridge.ps1`（内置 `py_compile` 防砖检查与进程名校验），不要执行 `Stop-Process -Name python` 误杀用户其他 Python 进程。
   - **严禁把桥接目录及其父/子目录设为工作区**：`block_self_dir` 会拦截桥接根目录自身、其子目录及所有父目录（例如桥接装在 `D:\agy-mcp-bridge`，则 `D:\` 也是父目录，不可作为工作区）。

---

## 1. 环境前置体检（Step 1）

先检查用户机器是否具备全部前置条件：

```powershell
# 检查系统、Git、uv、agy CLI、Tailscale
$PSVersionTable.PSVersion
git --version
uv --version
where.exe agy
tailscale version
```

### 检查项与缺项处理
| 检查项 | 预期结果 | 若缺失如何引导用户 |
| --- | --- | --- |
| Windows PowerShell / pwsh | Windows 10/11 | 非 Windows 环境请先停止并说明兼容性 |
| `git` | 返回版本号 | 引导安装 [Git for Windows](https://git-scm.com/download/win) |
| `uv` | 返回版本号 | `powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 \| iex"` |
| `agy` | 找到 `agy.exe` 路径 | 确认已安装 Antigravity CLI 并完成登录；可用 `agy usage --json` 验证登录是否有效 |
| `tailscale` | 返回版本号 | 引导安装 [Tailscale for Windows](https://tailscale.com/download/windows) 并登录 Tailnet（若仅本机测试可暂缓，但远程 MCP 客户端如 Gemini 必须使用 HTTPS 公网地址） |

> **验证 `agy` 登录状态**（可选但强烈推荐）：
> ```powershell
> agy usage --json
> ```
> 若能返回包含配额信息的 JSON，说明 `agy` 已正确登录且可调用。

---

## 2. 克隆仓库与安装依赖（Step 2）

建议将仓库克隆到独立目录（例如 `D:\agy-mcp-bridge` 或 `C:\tools\agy-mcp-bridge`），**不要放在用户打算让 Agent 操作的项目目录里面，也不要把它的父目录设为工作区**。

```powershell
git clone https://github.com/LariMar006/agy-mcp-bridge.git
cd agy-mcp-bridge
uv sync
```

### 环境自检（跑一遍测试）
```powershell
.\.venv\Scripts\python.exe -m pytest -q
```
预期结果：全部用例通过（`80 passed` 左右）。如果失败，先排查 Python 版本（需 ≥ 3.11）与 `uv sync` 是否完整。

---

## 3. 配置 Tailscale Funnel 公网 HTTPS 入口（Step 3）

MCP 远程客户端（如 Gemini 自定义 MCP 连接器）要求服务端具备受信任的 **HTTPS** 域名。本项目通过 Tailscale Funnel 实现零公网 IP 穿透。

1. **查看当前机器的 Tailscale 域名**：
   ```powershell
   tailscale status --json | ConvertFrom-Json | Select-Object -ExpandProperty Self | Select-Object DNSName
   ```
   输出的 `DNSName` 去掉末尾的点 `.`，即为你的公网域名，例如：`my-pc.tail12345.ts.net`，对应 `public_base_url` 为：
   `https://my-pc.tail12345.ts.net`

2. **后台开启 Funnel 映射到本机 8765 端口**：
   ```powershell
   tailscale funnel --bg 8765
   tailscale funnel status
   ```
   - 如果命令提示 **Funnel 未在 Tailnet 中启用**，命令行会打印一个 Tailscale Admin Console 链接，引导用户在浏览器打开该链接一键开启 HTTPS Certificates 与 Funnel 权限，然后再重新执行 `tailscale funnel --bg 8765`。
   - 此时本地服务尚未启动，访问公网地址返回 `502` 是正常的，下一步启动服务后即可恢复。

---

## 4. 生成与配置 `config.json`（Step 4）

### 推荐方式：让代码自动生成随机强密钥，再按需修改

执行以下单条命令：若 `config.json` 不存在，会自动生成含随机 `oauth_client_secret` 和 `approval_passcode` 的配置文件，且自动探测 `agy_exe`：

```powershell
.\.venv\Scripts\python.exe -c "import sys; sys.path.insert(0, 'src'); from agy_mcp_bridge.config import load_config; cfg = load_config(); print('config.json 已就绪:', cfg.agy_exe)"
```

然后引导用户（或经用户同意后由 AI）修改 `config.json` 中的关键字段：

| 字段 | 是否必填/必改 | 建议值与注意事项 |
| --- | --- | --- |
| `public_base_url` | **必改** | 改为 Step 3 获取的 `https://<机器名>.<tailnet>.ts.net`（**不要**带末尾 `/mcp` 或 `/`） |
| `default_workspace` | **建议修改** | 默认是 `C:\Users\<用户名>\agy-workspace`，可改为用户常用的独立项目目录 |
| `allowed_roots` | **强烈建议收紧** | 放行目录列表。默认是 `["*"]`（放行任意存在目录，仍受自目录黑名单保护）；**生产使用建议改为具体项目目录列表**，如 `["D:\\projects"]` |
| `agy_exe` | 自动推导 | 确认指向真实存在的 `agy.exe` 路径 |
| `allowed_redirect_hosts` | 按客户端调整 | 默认已允许 Google/Gemini（`google.com`, `.google.com`, `.googleusercontent.com`）与本机回环；若使用**其他第三方 MCP 客户端**，需把该客户端的 OAuth 回调域名加入此列表 |
| `oauth_client_id` | 可保持默认 | 默认 `gemini-agy-client` |
| `oauth_client_secret` | 保持随机生成 | 自动生成的强随机串，**勿使用占位符** |
| `approval_passcode` | 保持随机生成 | 网页授权时手动输入的口令，**勿使用弱口令** |
| `port` | 可保持默认 | 默认 `8765`；若修改了端口，需同步重新执行 `tailscale funnel --bg <新端口>` |

> **JSON 路径常见坑提醒**：Windows 路径在 JSON 中必须写成双反斜杠 `"D:\\projects\\demo"` 或正斜杠 `"D:/projects/demo"`，单反斜杠会导致 JSON 解析报错！

### 创建默认工作区目录
确保 `default_workspace` 指向的目录真实存在（且不是桥接目录或其父/子目录）：
```powershell
New-Item -ItemType Directory -Force "$HOME\agy-workspace" | Out-Null
```

---

## 5. 启动服务并验证（Step 5）

### 方式 A：先用前台模式试跑（首次部署推荐）
```powershell
.\scripts\start.ps1
```
启动后会打印本机监听地址、公网 MCP 地址、OAuth Client ID、Client Secret 和网页授权口令（提醒用户妥善保管，不要外传）。

### 方式 B：注册无黑框开机自启（稳定后推荐，无需管理员权限）
先按 `Ctrl+C` 停止前台进程，再运行：
```powershell
.\scripts\install_autostart.ps1
Start-ScheduledTask -TaskName 'AGY-MCP-Bridge'
```
如需卸载自启任务：
```powershell
.\scripts\install_autostart.ps1 -Uninstall
```

### 双端验证（新开一个 PowerShell 窗口执行）

1. **本机健康检查（预期 HTTP 200）**：
   ```powershell
   Invoke-RestMethod http://127.0.0.1:8765/health
   ```
   预期返回：`status: ok, service: agy-mcp-bridge`。

2. **公网 OAuth 元数据检查（预期 HTTP 200）**：
   ```powershell
   # 将 <你的域名> 替换为 config.json 中的 public_base_url
   Invoke-RestMethod "https://<你的域名>/.well-known/oauth-authorization-server"
   ```
   预期返回包含 `issuer`、`authorization_endpoint`、`token_endpoint` 的 JSON。

3. **公网 `/health` 隐身检查（预期 HTTP 404，安全特性）**：
   `/health` 故意仅允许本机直连，经 Tailscale Funnel 从公网访问 `/health` 返回 `404` 属于**正常安全设计**，请不要误判为服务故障！

---

## 6. 在 Gemini / MCP 客户端完成连接（Step 6）

引导用户在支持自定义 OAuth 2.1 MCP 连接器的客户端（如 Gemini）中新建连接，填写以下三项（均来自 `config.json`）：

| 客户端表单项 | 填写内容 |
| --- | --- |
| **MCP Server URL** | `https://<你的域名>/mcp`（注意末尾是 `/mcp`） |
| **OAuth Client ID** | `config.json` 中的 `oauth_client_id`（默认 `gemini-agy-client`） |
| **OAuth Client Secret** | `config.json` 中的 `oauth_client_secret` |

点击连接后：
1. 浏览器会跳转到 `https://<你的域名>/authorize`，显示本机授权确认页；
2. 输入 `config.json` 中的 `approval_passcode` 并提交；
3. 授权成功后，在客户端中先让 AI 调用只读工具 `agy_usage` 或 `agy_list_files` 做连通性测试（均不消耗模型额度）。

---

## 7. 桌面监控与日常运维（Step 7）

- **打开桌面监控上位机（无黑框）**：
  ```powershell
  .\scripts\open_monitor.ps1
  ```
  可实时查看服务在线状态、Tailscale Funnel 开关、任务列表、完整 Prompt、Token 用量、配额变化以及运行/安全/重启日志。

- **修改配置或代码后的安全重启**：
  ```powershell
  # 先演练（不中断服务）
  .\scripts\restart_bridge.ps1 -DryRun

  # 正式脱离式重启（先做 8 模块 py_compile 防砖检查，通过后停旧启新并回检 /health）
  .\scripts\restart_bridge.ps1
  ```

- **日志文件位置（位于 `state/` 目录，已自动轮转）**：
  - `state/server.log`：服务主日志与 Uvicorn 访问日志
  - `state/security.log`：OAuth 鉴权、限流、工作区与只读工具安全审计日志
  - `state/restart.log`：重启防砖检查与健康回检日志

---

## 8. 高频故障排查速查表

| 现象 / 报错 | 常见原因 | 给用户的排查与修复方法 |
| --- | --- | --- |
| `agy_start` 报找不到 `agy` | 计划任务启动时 PATH 未包含 `agy` 目录，或 `agy_exe` 路径不对 | 用 `where.exe agy` 找到绝对路径，写入 `config.json` 的 `agy_exe`（注意双反斜杠）并重启 |
| 公网访问 `/.well-known/...` 返回 `502` | 本机服务未启动，或 `config.json` 的 `port` 与 `tailscale funnel` 端口不一致 | 检查 `http://127.0.0.1:<port>/health` 与 `tailscale funnel status` 端口是否一致 |
| 公网访问 `/health` 返回 `404` | **正常行为**（`/health` 仅允许本机回环直连防公网探测） | 改测 `/.well-known/oauth-authorization-server` 验证公网连通性 |
| OAuth 授权报错 `redirect_uri not allowed` | 使用了非 Google 客户端，其回调域名不在白名单 | 查看 `state/security.log` 中被拒的域名，将其加入 `config.json` 的 `allowed_redirect_hosts` 后重启 |
| 网页授权提示口令错误或被锁定 | `approval_passcode` 输错，连续输错 5 次触发 300 秒冷却 | 核对 `config.json` 中的 `approval_passcode`，等待冷却结束（或重启服务清内存计数）后重试 |
| 报“工作区命中自目录保护黑名单” | 目标工作区等于桥接目录、或其子目录/父目录 | 将项目放到与桥接目录平级或完全独立的路径下 |
| 报“工作区不在白名单 allowed_roots 内” | 目标目录未包含在 `allowed_roots` 中 | 将目标目录加入 `config.json` 的 `allowed_roots`，再运行 `.\scripts\restart_bridge.ps1` |
| `config.json` 解析失败 | Windows 路径使用了单反斜杠 `\` 或多了尾随逗号 | 将路径改为 `\\` 或 `/`，可用 `.\.venv\Scripts\python.exe -m json.tool config.json` 校验语法 |

---

## 9. 部署完成验收清单

在告知用户“部署完成”前，请逐项核对：
- [ ] `.\.venv\Scripts\python.exe -m pytest -q` 全部通过
- [ ] `config.json` 已设置正确的 `public_base_url`、`default_workspace`、`allowed_roots` 与强随机密钥
- [ ] `http://127.0.0.1:8765/health` 返回 `200 OK`
- [ ] `https://<你的域名>/.well-known/oauth-authorization-server` 返回 `200 OK`
- [ ] 远程 MCP 客户端已完成 OAuth 授权，且调用 `agy_usage` 返回正常
- [ ] 如需开机自启，已执行 `.\scripts\install_autostart.ps1` 且确认 `Get-ScheduledTask -TaskName 'AGY-MCP-Bridge'` 为运行中/就绪状态
- [ ] 已提醒用户妥善保管 `config.json`，切勿上传或截图泄露密钥
