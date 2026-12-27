<#
.SYNOPSIS
    AGY MCP Bridge 应急脱离式安全重启脚本（防“拔网线后起不来”）。

.DESCRIPTION
    1. 前置防砖检查：先用 .venv Python 执行 py_compile 校验核心源码，失败则立即中止且不触碰线上服务。
    2. 脱离式延迟执行：主调用拉起隐藏的独立 powershell.exe -InternalWorker 进程后立即返回。
    3. 安全停旧启新：校验目标端口监听进程映像名属于 python/pythonw 后再终止，等待端口释放并重新拉起 start_daemon.py。
    4. 健康回检：绕过系统代理轮询 http://127.0.0.1:<port>/health 确认 200 OK，全程写入 state/restart.log。
#>
param(
    [ValidateRange(0, 300)]
    [int]$DelaySec = 3,

    [switch]$DryRun,

    [switch]$InternalWorker
)

$ErrorActionPreference = 'Stop'

$BaseDir = Split-Path -Parent $PSScriptRoot
$SrcDir = Join-Path $BaseDir 'src\agy_mcp_bridge'
$StateDir = Join-Path $BaseDir 'state'
$LogPath = Join-Path $StateDir 'restart.log'
$ConfigPath = Join-Path $BaseDir 'config.json'
$PythonExe = Join-Path $BaseDir '.venv\Scripts\python.exe'
$PythonwExe = Join-Path $BaseDir '.venv\Scripts\pythonw.exe'
$DaemonScript = Join-Path $SrcDir 'start_daemon.py'
$CoreFiles = @(
    'config.py',
    'security_audit.py',
    'readonly_tools.py',
    'agy_runner.py',
    'oauth_provider.py',
    'server.py',
    'start_daemon.py',
    'restart_worker.py'
)

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Write-RestartLog {
    param(
        [string]$Message,
        [string]$Level = 'INFO',
        [switch]$NoFile
    )
    $ts = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $line = "[{0}] [{1}] {2}" -f $ts, $Level, $Message
    if (-not $NoFile) {
        if (-not (Test-Path $StateDir)) {
            New-Item -ItemType Directory -Path $StateDir -Force | Out-Null
        }
        [System.IO.File]::AppendAllText($LogPath, ($line + [Environment]::NewLine), $Utf8NoBom)
    }
    if (-not $InternalWorker) {
        Write-Host $line
    }
}

function Read-BridgeConfig {
    if (-not (Test-Path $ConfigPath)) {
        throw ("未找到配置文件: {0}" -f $ConfigPath)
    }
    $raw = [System.IO.File]::ReadAllText($ConfigPath, [System.Text.Encoding]::UTF8)
    $cfg = $raw | ConvertFrom-Json
    $listenHost = if ($cfg.host) { [string]$cfg.host } else { '127.0.0.1' }
    $listenPort = if ($cfg.port) { [int]$cfg.port } else { 8765 }
    if ($listenPort -lt 1 -or $listenPort -gt 65535) {
        throw ("config.json 中的端口无效: {0}" -f $listenPort)
    }
    return [PSCustomObject]@{
        Host = $listenHost
        Port = $listenPort
    }
}

function Invoke-PreflightCheck {
    param([switch]$NoLogFile)

    foreach ($reqPath in @($PythonExe, $PythonwExe, $DaemonScript, $ConfigPath)) {
        if (-not (Test-Path $reqPath)) {
            throw ("前置检查失败，缺少关键文件: {0}" -f $reqPath)
        }
    }

    $cfgInfo = Read-BridgeConfig

    $targetPaths = @()
    foreach ($rel in $CoreFiles) {
        $full = Join-Path $SrcDir $rel
        if (-not (Test-Path $full)) {
            throw ("前置检查失败，缺少源码文件: {0}" -f $full)
        }
        $targetPaths += $full
    }

    $compileArgs = @('-m', 'py_compile') + $targetPaths
    $output = & $PythonExe @compileArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        $detail = ($output | Out-String).Trim()
        throw ("py_compile 语法检查未通过 (exit={0}): {1}" -f $LASTEXITCODE, $detail)
    }

    Write-RestartLog -Message ("前置防砖检查通过（{0} 个核心模块 py_compile OK，目标监听 {1}:{2}）" -f $CoreFiles.Count, $cfgInfo.Host, $cfgInfo.Port) -NoFile:$NoLogFile
    return $cfgInfo
}

function Get-ListeningPortProcesses {
    param([int]$Port)

    $pidSet = New-Object 'System.Collections.Generic.HashSet[int]'
    $usedNetTcp = $false

    if (Get-Command 'Get-NetTCPConnection' -ErrorAction SilentlyContinue) {
        try {
            $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
            foreach ($c in $conns) {
                $p = [int]$c.OwningProcess
                if ($p -gt 4 -and $p -ne $PID) {
                    [void]$pidSet.Add($p)
                }
            }
            $usedNetTcp = $true
        } catch {
            $usedNetTcp = $false
        }
    }

    if (-not $usedNetTcp) {
        $lines = & netstat.exe -ano -p TCP 2>$null
        $suffix = ":{0}" -f $Port
        foreach ($line in $lines) {
            $parts = ($line.Trim() -split '\s+')
            if ($parts.Length -lt 5) { continue }
            if ($parts[0].ToUpper() -eq 'TCP' -and $parts[3].ToUpper() -eq 'LISTENING' -and $parts[1].EndsWith($suffix)) {
                $parsedPid = 0
                if ([int]::TryParse($parts[4], [ref]$parsedPid) -and $parsedPid -gt 4 -and $parsedPid -ne $PID) {
                    [void]$pidSet.Add($parsedPid)
                }
            }
        }
    }

    $results = @()
    foreach ($procId in $pidSet) {
        $procObj = Get-Process -Id $procId -ErrorAction SilentlyContinue
        $imgName = if ($procObj) { [string]$procObj.ProcessName } else { '<unknown>' }
        $isPython = ($imgName -match '^pythonw?$')
        $results += [PSCustomObject]@{
            Pid         = $procId
            ProcessName = $imgName
            IsPython    = $isPython
        }
    }
    return $results
}

function Test-LocalPortListening {
    param(
        [string]$TargetHost = '127.0.0.1',
        [int]$Port = 8765
    )
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect($TargetHost, $Port, $null, $null)
        $connected = $async.AsyncWaitHandle.WaitOne(300, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($async)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Test-LocalHealthOk {
    param([int]$Port)

    $url = "http://127.0.0.1:{0}/health" -f $Port
    try {
        $req = [System.Net.HttpWebRequest]::Create($url)
        $req.Method = 'GET'
        $req.Timeout = 1500
        $req.ReadWriteTimeout = 1500
        # 显式绕过系统代理，确保本机回环直连
        $req.Proxy = $null
        $resp = $req.GetResponse()
        try {
            $statusCode = [int]$resp.StatusCode
            if ($statusCode -ne 200) {
                return $false
            }
            $reader = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
            try {
                $body = $reader.ReadToEnd()
            } finally {
                $reader.Close()
            }
            $parsed = $body | ConvertFrom-Json
            return ($parsed.status -eq 'ok')
        } finally {
            $resp.Close()
        }
    } catch {
        return $false
    }
}

# =========================
# 1. DryRun 模式（仅校验与打印计划，绝不杀进程或写停启动作）
# =========================
if ($DryRun) {
    try {
        $cfgInfo = Invoke-PreflightCheck -NoLogFile
        $listeners = @(Get-ListeningPortProcesses -Port $cfgInfo.Port)
        $healthNow = Test-LocalHealthOk -Port $cfgInfo.Port

        Write-Host '================ DryRun 重启演练计划 ================'
        Write-Host ("  目标监听地址 : {0}:{1}" -f $cfgInfo.Host, $cfgInfo.Port)
        Write-Host ("  当前健康状态 : {0}" -f ($(if ($healthNow) { '在线 (HTTP 200 ok)' } else { '未就绪 / 离线' })))
        Write-Host ("  脱离延迟秒数 : {0}s" -f $DelaySec)
        if ($listeners.Count -eq 0) {
            Write-Host '  当前端口监听 : 无监听进程（将直接启动新实例）'
        } else {
            foreach ($item in $listeners) {
                $tag = if ($item.IsPython) { '允许终止 (python/pythonw)' } else { '拒绝终止 (非 Python 进程)' }
                Write-Host ("  当前端口监听 : PID={0}, Name={1} -> {2}" -f $item.Pid, $item.ProcessName, $tag)
            }
        }
        Write-Host ("  拉起命令     : `"{0}`" `"{1}`"" -f $PythonwExe, $DaemonScript)
        Write-Host ("  健康回检地址 : http://127.0.0.1:{0}/health (最长 15s)" -f $cfgInfo.Port)
        Write-Host ("  重启日志路径 : {0}" -f $LogPath)
        Write-Host '  实际执行动作 : 无（DryRun 未停止或重启任何进程）'
        Write-Host '====================================================='
        exit 0
    } catch {
        Write-Error ("DryRun 前置检查失败: {0}" -f $_.Exception.Message)
        exit 1
    }
}

# =========================
# 2. 主入口：先做前置防砖检查，通过后拉起脱离式隐藏工作进程并立即返回
# =========================
if (-not $InternalWorker) {
    try {
        $cfgInfo = Invoke-PreflightCheck
    } catch {
        Write-RestartLog -Level 'ERROR' -Message ("前置防砖检查失败，已中止重启（原服务未受影响）: {0}" -f $_.Exception.Message)
        exit 1
    }

    $workerArgs = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', ('"{0}"' -f $PSCommandPath),
        '-InternalWorker',
        '-DelaySec', ([string]$DelaySec)
    )

    $workerProc = Start-Process `
        -FilePath 'powershell.exe' `
        -ArgumentList $workerArgs `
        -WorkingDirectory $BaseDir `
        -WindowStyle Hidden `
        -PassThru

    Write-RestartLog -Message ("已派发脱离式重启任务 (worker_pid={0}, delay={1}s, port={2})，主脚本立即返回。" -f $workerProc.Id, $DelaySec, $cfgInfo.Port)
    Write-Host ("重启日志请查看: {0}" -f $LogPath)
    exit 0
}

# =========================
# 3. 脱离式隐藏工作进程（-InternalWorker）
# =========================
try {
    Write-RestartLog -Message ("脱离工作进程启动 (worker_pid={0})，等待 {1} 秒后开始重启..." -f $PID, $DelaySec)
    if ($DelaySec -gt 0) {
        Start-Sleep -Seconds $DelaySec
    }

    $cfgInfo = Invoke-PreflightCheck
    $port = $cfgInfo.Port

    $listeners = @(Get-ListeningPortProcesses -Port $port)
    $nonPython = @($listeners | Where-Object { -not $_.IsPython })
    if ($nonPython.Count -gt 0) {
        $desc = ($nonPython | ForEach-Object { "PID=$($_.Pid)($($_.ProcessName))" }) -join ', '
        throw ("端口 {0} 被非 Python 进程占用 ({1})，为防误杀已中止重启。" -f $port, $desc)
    }

    $pythonTargets = @($listeners | Where-Object { $_.IsPython })
    if ($pythonTargets.Count -eq 0) {
        Write-RestartLog -Message ("未检测到监听端口 {0} 的旧 Python 进程，将直接启动新实例。" -f $port)
    } else {
        foreach ($target in $pythonTargets) {
            Write-RestartLog -Message ("正在终止旧桥接进程: PID={0}, Name={1}" -f $target.Pid, $target.ProcessName)
            Stop-Process -Id $target.Pid -Force -ErrorAction SilentlyContinue
        }

        # 等待端口释放（最多 10 秒）
        $released = $false
        $deadline = (Get-Date).AddSeconds(10)
        while ((Get-Date) -lt $deadline) {
            if (-not (Test-LocalPortListening -TargetHost '127.0.0.1' -Port $port)) {
                $released = $true
                break
            }
            Start-Sleep -Milliseconds 250
        }
        if (-not $released) {
            throw ("等待端口 {0} 释放超时（10s），中止启动以避免端口冲突。" -f $port)
        }
        Write-RestartLog -Message ("端口 {0} 已释放。" -f $port)
    }

    # 拉起新的无黑框守护进程
    $newProc = Start-Process `
        -FilePath $PythonwExe `
        -ArgumentList ('"{0}"' -f $DaemonScript) `
        -WorkingDirectory $BaseDir `
        -WindowStyle Hidden `
        -PassThru
    Write-RestartLog -Message ("已拉起新桥接守护进程 (launcher_pid={0})，开始健康回检..." -f $newProc.Id)

    # 轮询本机 /health（最多 15 秒）
    $healthy = $false
    $healthDeadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $healthDeadline) {
        if (Test-LocalHealthOk -Port $port) {
            $healthy = $true
            break
        }
        Start-Sleep -Milliseconds 500
    }

    if (-not $healthy) {
        throw ("新服务启动后 15 秒内健康检查未通过 (http://127.0.0.1:{0}/health)，请排查 state/server.log。" -f $port)
    }

    $newListeners = @(Get-ListeningPortProcesses -Port $port | Where-Object { $_.IsPython })
    $newPids = if ($newListeners.Count -gt 0) { ($newListeners | ForEach-Object { $_.Pid }) -join ',' } else { [string]$newProc.Id }
    Write-RestartLog -Message ("重启成功！http://127.0.0.1:{0}/health 返回 200 OK (active_pid={1})。" -f $port, $newPids)
    exit 0
} catch {
    Write-RestartLog -Level 'ERROR' -Message ("脱离重启流程失败: {0}" -f $_.Exception.Message)
    exit 1
}
