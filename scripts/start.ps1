# 一键启动 AGY MCP 桥接服务（Streamable HTTP + OAuth 2.1）
$ErrorActionPreference = "Stop"
$BaseDir = Split-Path -Parent $PSScriptRoot
Set-Location -Path $BaseDir

$cfgPath = Join-Path $BaseDir "config.json"
if (Test-Path $cfgPath) {
    $cfg = Get-Content -Path $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "AGY MCP Bridge 已配置信息：" -ForegroundColor Cyan
    Write-Host ("  公网 MCP 地址 : {0}/mcp" -f $cfg.public_base_url.TrimEnd('/'))
    Write-Host ("  OAuth 客户端 ID: {0}" -f $cfg.oauth_client_id)
    Write-Host ("  OAuth 密钥    : {0}" -f $cfg.oauth_client_secret)
    Write-Host ("  网页授权口令  : {0}" -f $cfg.approval_passcode)
    Write-Host ("  本地监听      : http://{0}:{1}" -f $cfg.host, $cfg.port)
    Write-Host "========================================" -ForegroundColor Cyan
}

uv run python -m agy_mcp_bridge.server
