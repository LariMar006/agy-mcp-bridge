# 注册或卸载 AGY MCP Bridge 的 Windows 当前用户登录自启计划任务（无需管理员权限）
param(
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$TaskName = 'AGY-MCP-Bridge'

if ($Uninstall) {
    $existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($existing) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
        Write-Host ("已停止并卸载计划任务: {0}" -f $TaskName) -ForegroundColor Green
    } else {
        Write-Host ("未找到计划任务: {0}（无需卸载）" -f $TaskName) -ForegroundColor Yellow
    }
    exit 0
}

$BaseDir = Split-Path -Parent $PSScriptRoot
$PythonwExe = Join-Path $BaseDir '.venv\Scripts\pythonw.exe'
$DaemonScript = Join-Path $BaseDir 'src\agy_mcp_bridge\start_daemon.py'
$LogPath = Join-Path $BaseDir 'state\server.log'

if (-not (Test-Path $PythonwExe)) {
    throw ("未找到无窗口 Python 解释器: {0}" -f $PythonwExe)
}
if (-not (Test-Path $DaemonScript)) {
    throw ("未找到后台启动脚本: {0}" -f $DaemonScript)
}

# 创建无黑框后台启动动作
$Action = New-ScheduledTaskAction `
    -Execute $PythonwExe `
    -Argument ('"{0}"' -f $DaemonScript) `
    -WorkingDirectory $BaseDir

# 当前用户登录后延迟 10 秒启动，等待网络与 Tailscale 服务就绪
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$Trigger.Delay = 'PT10S'

# 电源与容错策略：电池供电也运行、不限时、异常退出自动重试 3 次、防多实例并发
$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -StartWhenAvailable `
    -MultipleInstances IgnoreNew

# 仅以当前交互式用户普通权限运行，无需管理员提权
$Principal = New-ScheduledTaskPrincipal `
    -UserId $env:USERNAME `
    -LogonType Interactive `
    -RunLevel Limited

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -Principal $Principal `
    -Description 'AGY MCP Bridge 无窗口后台自启服务' `
    -Force | Out-Null

Write-Host "========================================" -ForegroundColor Cyan
Write-Host ("计划任务已注册成功: {0}" -f $TaskName) -ForegroundColor Green
Write-Host ("  触发时机 : 用户 {0} 登录后延迟 10 秒" -f $env:USERNAME)
Write-Host ("  启动程序 : {0}" -f $PythonwExe)
Write-Host ("  启动脚本 : {0}" -f $DaemonScript)
Write-Host ("  运行日志 : {0}" -f $LogPath)
Write-Host "常用管理命令：" -ForegroundColor Cyan
Write-Host ("  查看状态 : Get-ScheduledTask -TaskName {0}" -f $TaskName)
Write-Host ("  手动启动 : Start-ScheduledTask -TaskName {0}" -f $TaskName)
Write-Host ("  停止任务 : Stop-ScheduledTask -TaskName {0}" -f $TaskName)
Write-Host ("  卸载自启 : pwsh -NoProfile -File `"{0}`" -Uninstall" -f $PSCommandPath)
Write-Host "========================================" -ForegroundColor Cyan
