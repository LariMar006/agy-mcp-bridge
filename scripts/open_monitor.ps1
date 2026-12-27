# 无黑框启动 AGY MCP Bridge 本地监控上位机
$ErrorActionPreference = 'Stop'

$BaseDir = Split-Path -Parent $PSScriptRoot
$PythonwExe = Join-Path $BaseDir '.venv\Scripts\pythonw.exe'
$UiScript = Join-Path $BaseDir 'src\agy_mcp_bridge\monitor_ui.py'

if (-not (Test-Path $PythonwExe)) {
    throw ("未找到无窗口 Python 解释器: {0}" -f $PythonwExe)
}
if (-not (Test-Path $UiScript)) {
    throw ("未找到监控上位机脚本: {0}" -f $UiScript)
}

Start-Process `
    -FilePath $PythonwExe `
    -ArgumentList ('"{0}"' -f $UiScript) `
    -WorkingDirectory $BaseDir
