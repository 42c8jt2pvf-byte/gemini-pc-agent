# =============================================================================
#  Gemini PC Agent - start / stop / status / doctor
#
#  Usage:
#     powershell -ExecutionPolicy Bypass -File start.ps1
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Stop
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Status
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Doctor [-Json]
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Bundle [-Output path]
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Mode tailscale
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Mode cloudflare
#     powershell -ExecutionPolicy Bypass -File start.ps1 -Port 8790
#
#  Modes:
#     tailscale  (default) - permanent URL via Tailscale Funnel
#                          https://<host>.<tailnet>.ts.net  (never changes)
#     cloudflare           - temporary URL via Cloudflare Quick Tunnel
#                          https://<random>.trycloudflare.com  (changes each run)
#
#  The public URL is written to public-url.txt and copied to the clipboard.
# =============================================================================

param(
    [switch]$Stop,
    [switch]$Status,
    [switch]$Doctor,
    [switch]$Json,
    [switch]$Bundle,
    [string]$Output = "",
    [ValidateSet("tailscale", "cloudflare", "none")]
    [string]$Mode = "tailscale",
    [int]$Port = 8767,
    [int]$HttpsPort = 443
)

$ErrorActionPreference = "Continue"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

$PythonExe = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    # Fall back to the system Python when the venv has not been created yet.
    $PythonExe = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $PythonExe) { $PythonExe = Join-Path $env:LOCALAPPDATA "Programs\Python\Python312\python.exe" }
}

if ($Doctor) {
    if (-not $PythonExe -or -not (Test-Path $PythonExe)) {
        Write-Error "Python interpreter not found (.venv\Scripts\python.exe or system python)."
        exit 1
    }
    $docArgs = @((Join-Path $Root "doctor.py"), "--base-dir", $Root)
    if ($Json) { $docArgs += "--json" }
    & $PythonExe @docArgs
    exit $LASTEXITCODE
}

if ($Bundle) {
    if (-not $PythonExe -or -not (Test-Path $PythonExe)) {
        Write-Error "Python interpreter not found (.venv\Scripts\python.exe or system python)."
        exit 1
    }
    $docArgs = @((Join-Path $Root "doctor.py"), "--base-dir", $Root, "--bundle")
    if ($Output) { $docArgs += @("--output", $Output) }
    & $PythonExe @docArgs
    exit $LASTEXITCODE
}

$Logs = Join-Path $Root "logs"
New-Item -ItemType Directory -Force -Path $Logs | Out-Null

$StateFile = Join-Path $Logs "state.json"
$Heartbeat = Join-Path $Logs "heartbeat.json"
$UrlFile = Join-Path $Root "public-url.txt"
$TokenFile = Join-Path $Root "secret-token.txt"
$AdminTokenFile = Join-Path $Root "admin-token.txt"
$ConfigFile = Join-Path $Root "config.json"

# Load config.json as single source of truth; explicit CLI params override it.
$AdminEnabled = $true
$AdminPort = 8768
$Expose = "public"
$ForceOverwrite = $false
$AuthMode = "oauth"
if (Test-Path $ConfigFile) {
    try {
        $cfgJson = Get-Content $ConfigFile -Raw | ConvertFrom-Json
        if (-not $PSBoundParameters.ContainsKey("Port") -and $cfgJson.server.port) {
            $Port = [int]$cfgJson.server.port
        }
        if (-not $PSBoundParameters.ContainsKey("Mode") -and $cfgJson.tunnel.mode) {
            $Mode = [string]$cfgJson.tunnel.mode
        }
        if ($cfgJson.tunnel.expose -in @("public", "private")) {
            $Expose = [string]$cfgJson.tunnel.expose
        }
        if (-not $PSBoundParameters.ContainsKey("HttpsPort") -and $cfgJson.tunnel.https_port) {
            $HttpsPort = [int]$cfgJson.tunnel.https_port
        }
        if ($null -ne $cfgJson.tunnel.force_overwrite) {
            $ForceOverwrite = [bool]$cfgJson.tunnel.force_overwrite
        }
        if ($cfgJson.auth.mode -in @("oauth", "token")) {
            $AuthMode = [string]$cfgJson.auth.mode
        } elseif ($null -ne $cfgJson.auth -and $cfgJson.auth.token_file) {
            $AuthMode = "token"
        }
        if ($null -ne $cfgJson.admin.enabled) {
            $AdminEnabled = [bool]$cfgJson.admin.enabled
        }
        if ($cfgJson.admin.port) {
            $AdminPort = [int]$cfgJson.admin.port
        }
    } catch { }
}

if ($HttpsPort -notin @(443, 8443, 10000)) {
    Write-Error "INVALID CONFIG: tunnel.https_port must be 443, 8443, or 10000 (got $HttpsPort)."
    exit 1
}

if ($AdminEnabled -and ($AdminPort -eq $Port)) {
    Write-Error "SECURITY REFUSAL: admin.port ($AdminPort) must NOT equal MCP/tunnel port ($Port)."
    exit 1
}

# pythonw.exe has NO console attached. The watchdog must not share a console
# with the cmd.exe wrapper, otherwise a console control event (CTRL_C sent
# when the wrapper is torn down) kills the watchdog and leaves the agent
# running unsupervised.
$PythonwExe = Join-Path (Split-Path -Parent $PythonExe) "pythonw.exe"
if (-not (Test-Path $PythonwExe)) { $PythonwExe = $PythonExe }
$TailscaleExe = "C:\Program Files\Tailscale\tailscale.exe"
$CloudflaredExe = "C:\Program Files (x86)\cloudflared\cloudflared.exe"


function Get-PublicUrl {
    <# Returns the base HTTPS URL (no /mcp suffix) ONLY for verified agent-owned Tailscale mappings. #>
    if ($Mode -eq "tailscale" -and (Test-Path $TailscaleExe) -and $PythonExe) {
        try {
            $lines = & $PythonExe (Join-Path $Root "tailscale_manager.py") --public-url --https-port $HttpsPort --target-port $Port --expose $Expose --ts-bin $TailscaleExe 2>$null
            if ($LASTEXITCODE -eq 0 -and $lines) {
                $resolved = ($lines | Select-Object -First 1)
                if ($resolved) {
                    $trimmed = ([string]$resolved).Trim()
                    if ($trimmed) { return $trimmed }
                }
            }
        } catch { }
    }
    # Only fall back to public-url.txt for the cloudflare mode; in tailscale mode
    # a stale file would point at an old, dead quick-tunnel URL.
    if ($Mode -eq "cloudflare" -and (Test-Path $UrlFile)) {
        $raw = (Get-Content $UrlFile -Raw).Trim()
        if ($raw) { return ($raw -replace '/mcp$', '') }
    }
    return $null
}


function Stop-ProcessesGracefully {
    <# Stop agent processes, giving server.py a brief graceful sentinel drain window before force kill. #>
    param([switch]$IncludeTunnel, [switch]$VerboseOutput)

    $watchdogPids = New-Object 'System.Collections.Generic.HashSet[int]'
    $serverPids = New-Object 'System.Collections.Generic.HashSet[int]'
    $adminPids = New-Object 'System.Collections.Generic.HashSet[int]'
    $tunnelPids = New-Object 'System.Collections.Generic.HashSet[int]'

    if (Test-Path $StateFile) {
        try {
            $state = Get-Content $StateFile -Raw | ConvertFrom-Json
            if ($state.watchdog_pid) { [void]$watchdogPids.Add([int]$state.watchdog_pid) }
            if ($state.server_pid) { [void]$serverPids.Add([int]$state.server_pid) }
            if ($state.admin_pid) { [void]$adminPids.Add([int]$state.admin_pid) }
            if ($IncludeTunnel -and $state.tunnel_pid) { [void]$tunnelPids.Add([int]$state.tunnel_pid) }
        } catch { }
        Remove-Item $StateFile -Force -ErrorAction SilentlyContinue
    }

    Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
        ForEach-Object { if ($_.OwningProcess) { [void]$serverPids.Add([int]$_.OwningProcess) } }
    Get-NetTCPConnection -LocalPort $AdminPort -State Listen -ErrorAction SilentlyContinue |
        ForEach-Object { if ($_.OwningProcess) { [void]$adminPids.Add([int]$_.OwningProcess) } }

    Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue |
        ForEach-Object {
            $cl = $_.CommandLine
            if ($cl -like '*Gemini-PC-Agent*watchdog.py*') { [void]$watchdogPids.Add([int]$_.ProcessId) }
            elseif ($cl -like '*Gemini-PC-Agent*server.py*') { [void]$serverPids.Add([int]$_.ProcessId) }
            elseif ($cl -like '*Gemini-PC-Agent*admin.py*') { [void]$adminPids.Add([int]$_.ProcessId) }
        }

    if ($IncludeTunnel) {
        # Only the agent's own tunnels: quick tunnel (localhost:8767) or the named
        # tunnel token. Never touch unrelated connectors such as `access ssh`.
        Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -match 'localhost:8767|gemini-agent(-tunnel)?\.token' } |
            ForEach-Object { [void]$tunnelPids.Add([int]$_.ProcessId) }
    }

    # Stop watchdog first so it cannot respawn server.py while it is draining gracefully.
    foreach ($wpid in $watchdogPids) {
        if ($wpid -gt 0 -and (Get-Process -Id $wpid -ErrorAction SilentlyContinue)) {
            Stop-Process -Id $wpid -Force -ErrorAction SilentlyContinue
            if ($VerboseOutput) { Write-Output "  stopped watchdog PID $wpid" }
        }
    }

    # Trigger PID-scoped graceful drain on server.py so active keep-alive / SSE responses finish cleanly.
    $gracefulWaitPids = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($spid in $serverPids) {
        if ($spid -gt 0 -and (Get-Process -Id $spid -ErrorAction SilentlyContinue)) {
            [void]$gracefulWaitPids.Add($spid)
            $sentinelPath = Join-Path $Logs ".graceful-stop-$spid"
            try {
                [System.IO.File]::WriteAllText($sentinelPath, "", (New-Object System.Text.UTF8Encoding $false))
            } catch { }
        }
    }

    if ($gracefulWaitPids.Count -gt 0) {
        for ($i = 0; $i -lt 25; $i++) {
            $anyAlive = $false
            foreach ($spid in $gracefulWaitPids) {
                if (Get-Process -Id $spid -ErrorAction SilentlyContinue) {
                    $anyAlive = $true
                    break
                }
            }
            if (-not $anyAlive) { break }
            Start-Sleep -Milliseconds 150
        }
    }

    foreach ($pidSet in @($serverPids, $adminPids, $tunnelPids)) {
        foreach ($procId in $pidSet) {
            if ($procId -gt 0 -and (Get-Process -Id $procId -ErrorAction SilentlyContinue)) {
                Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
                if ($VerboseOutput) { Write-Output "  stopped PID $procId" }
            }
        }
    }

    Get-ChildItem -Path $Logs -Filter ".graceful-stop-*" -ErrorAction SilentlyContinue |
        Remove-Item -Force -ErrorAction SilentlyContinue
}


function Stop-Agent {
    Write-Output "Stopping Gemini PC Agent..."
    Stop-ProcessesGracefully -IncludeTunnel:($Mode -eq "cloudflare") -VerboseOutput

    if ($Mode -eq "tailscale" -and (Test-Path $TailscaleExe) -and $PythonExe) {
        $tdOut = & $PythonExe (Join-Path $Root "tailscale_manager.py") --teardown --https-port $HttpsPort --target-port $Port --ts-bin $TailscaleExe 2>&1
        Write-Output "  tailscale safe teardown (--https=$HttpsPort): $tdOut"
    }

    Remove-Item $Heartbeat -Force -ErrorAction SilentlyContinue
    Write-Output "Stopped."
    exit 0
}


if ($Stop) { Stop-Agent }

# -----------------------------------------------------------------------------
#  STATUS mode
# -----------------------------------------------------------------------------
if ($Status) {
    Write-Output "===SUMMARY==="

    $beat = $null
    if (Test-Path $Heartbeat) {
        try { $beat = Get-Content $Heartbeat -Raw | ConvertFrom-Json } catch { }
    }

    # A heartbeat file is NOT proof of life: it survives a crash. Only trust
    # it when it is fresh (the watchdog beats every 30 s).
    $HeartbeatMaxAge = 90
    $watchdogAlive = $false
    if ($beat -and $beat.alive) {
        $age = (Get-Date) - [datetime]$beat.timestamp
        $ageSec = [int]$age.TotalSeconds
        if ($ageSec -le $HeartbeatMaxAge) {
            $watchdogAlive = $true
            Write-Output "Watchdog: ALIVE (last beat $($beat.timestamp), ${ageSec}s ago)"
            Write-Output "Mode: $($beat.mode)  Port: $($beat.port)"
        } else {
            Write-Output "Watchdog: DEAD (heartbeat stale: $($beat.timestamp), ${ageSec}s ago)"
            Write-Output "  -> agent is running unsupervised; run start.ps1 to recover"
        }
    } else {
        Write-Output "Watchdog: STOPPED"
    }

    if (Test-Path $StateFile) {
        $st = Get-Content $StateFile -Raw | ConvertFrom-Json
        $sp = Get-Process -Id $st.watchdog_pid -ErrorAction SilentlyContinue
        if ($sp) { Write-Output "WatchdogPID: $($sp.Id) (running)" }
        else { Write-Output "WatchdogPID: not running" }
    }

    # The server can outlive the watchdog, so report that state explicitly.
    if (-not $watchdogAlive) {
        $srvProc = Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -like "*Gemini-PC-Agent*server.py*" } |
            Select-Object -First 1
        if ($srvProc) {
            Write-Output "MCPServer: running (UNSUPERVISED) PID=$($srvProc.ProcessId)"
        }
    }

    try {
        $local = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 5
        Write-Output "LocalHealth: OK (tools=$($local.tools), auth=$($local.auth))"
    } catch {
        Write-Output "LocalHealth: FAILED"
    }

    if ($AdminEnabled) {
        try {
            $adm = Invoke-RestMethod -Uri "http://127.0.0.1:$AdminPort/health" -TimeoutSec 5
            Write-Output "AdminHealth: OK (http://127.0.0.1:$AdminPort, auth=$($adm.auth))"
        } catch {
            Write-Output "AdminHealth: FAILED (http://127.0.0.1:$AdminPort)"
        }
    }

    $pub = Get-PublicUrl
    if ($pub) {
        Write-Output "PublicURL: $pub"
        $pubOk = $false
        for ($i = 0; $i -lt 3; $i++) {
            try {
                $ph = Invoke-RestMethod -Uri "$pub/health" -TimeoutSec 25
                Write-Output "PublicHealth: OK (tools=$($ph.tools))"
                $pubOk = $true
                break
            } catch {
                Start-Sleep -Seconds 3
            }
        }
        if (-not $pubOk) { Write-Output "PublicHealth: FAILED" }
    } else {
        Write-Output "PublicURL: (none)"
    }

    if ($AuthMode -eq "oauth") {
        Write-Output "Auth: OAuth 2.1 (PKCE + login required)"
    } elseif (Test-Path $TokenFile) {
        Write-Output "Auth: token required (secret-token.txt present)"
    } else {
        Write-Output "Auth: NONE (open endpoint)"
    }
    Write-Output "============="
    exit 0
}


# -----------------------------------------------------------------------------
#  START mode
# -----------------------------------------------------------------------------

# Ensure admin-token.txt exists when admin dashboard is enabled
if ($AdminEnabled -and (-not (Test-Path $AdminTokenFile))) {
    & (Join-Path $Root "new-token.ps1") -Admin | Out-Null
}

# --- token -------------------------------------------------------------------
# If secret-token.txt exists, the server requires it. Otherwise the endpoint is open.
$env:GEMINI_AGENT_TOKEN = ""
if (Test-Path $TokenFile) {
    $tok = (Get-Content $TokenFile -Raw).Trim()
    if ($tok) { $env:GEMINI_AGENT_TOKEN = $tok }
}

# --- tunnel preflight (BEFORE stopping any running agent) --------------------
$publicUrl = $null

if ($Mode -eq "tailscale") {
    if (-not (Test-Path $TailscaleExe)) {
        Write-Error "Tailscale not found at $TailscaleExe. Install it or use -Mode cloudflare."
        exit 1
    }
    # Tailscale must be logged in
    $tsState = (& $TailscaleExe status --json 2>$null | ConvertFrom-Json).BackendState
    if ($tsState -ne "Running") {
        Write-Output "Tailscale backend is '$tsState' - starting it..."
        & $TailscaleExe up 2>&1 | Out-Null
        Start-Sleep -Seconds 4
    }
    # Ensure port ownership / conflict-free isolation before touching Tailscale Serve/Funnel
    $tsArgs = @(
        (Join-Path $Root "tailscale_manager.py"),
        "--apply",
        "--https-port", "$HttpsPort",
        "--target-port", "$Port",
        "--expose", "$Expose",
        "--ts-bin", "$TailscaleExe"
    )
    if ($ForceOverwrite) { $tsArgs += "--force-overwrite" }
    $tsApplyRaw = & $PythonExe @tsArgs 2>&1
    $tsApplyText = ($tsApplyRaw -join "`n")
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Tailscale pre-flight conflict or apply failure on HTTPS port ${HttpsPort}:"
        Write-Output $tsApplyText
        exit 1
    }
    $alreadyConfigured = $false
    try {
        $tsApplyObj = $tsApplyText | ConvertFrom-Json
        if ($tsApplyObj.action -eq "already_configured") { $alreadyConfigured = $true }
        if ($tsApplyObj.public_url) { $publicUrl = [string]$tsApplyObj.public_url }
    } catch {
        if ($tsApplyText -match '"action"\s*:\s*"already_configured"') { $alreadyConfigured = $true }
    }
    if (-not $alreadyConfigured) {
        Start-Sleep -Seconds 2
    }
    if (-not $publicUrl) {
        $publicUrl = Get-PublicUrl
    }
    if (-not $publicUrl) {
        Write-Error "Could not determine the verified Tailscale ($Expose, --https=$HttpsPort) URL."
        & $TailscaleExe $(if ($Expose -eq "private") { "serve" } else { "funnel" }) status 2>&1 | Write-Output
        exit 1
    }
}
elseif ($Mode -eq "cloudflare") {
    if (-not (Test-Path $CloudflaredExe)) {
        Write-Error "cloudflared not found at $CloudflaredExe"
        exit 1
    }
    # Quick tunnel: the watchdog keeps it alive; the URL is read from its log.
    $publicUrl = $null
}

# --- preflight: the venv pins a known-good `mcp` version -------------------
# A system-wide pip upgrade once broke this agent (mcp 2.x renamed FastMCP).
# The project venv isolates us from that, but verify it before starting.
$VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
if (Test-Path $VenvPython) {
    try {
        $mcpVer = (& $VenvPython -c "import importlib.metadata as m; print(m.version('mcp'))" 2>$null | Select-Object -Last 1)
        if ($mcpVer) {
            $major = [int]($mcpVer -split '\.')[0]
            if ($major -ge 2) {
                Write-Error "The project venv has mcp $mcpVer, but this server needs mcp 1.x (FastMCP). Fix with:"
                Write-Error "  .\.venv\Scripts\python.exe -m pip install -r requirements.txt --force-reinstall"
                exit 1
            }
        }
    } catch {
        Write-Warning "Could not verify the mcp version in the venv."
    }
} else {
    Write-Warning "No project venv found at .venv - falling back to the system Python."
    Write-Warning "Create it to avoid dependency drift:"
    Write-Warning "  python -m venv .venv"
    Write-Warning "  .\.venv\Scripts\python.exe -m pip install -r requirements.txt"
}

# Stop previous instance ONLY after preflight & Tailscale checks succeed.
# Only tear down the agent's own quick tunnel in cloudflare mode; named tunnels
# are managed externally (companion + start-tunnel.ps1) and must survive a
# server restart, otherwise the public entry goes dark.
Stop-ProcessesGracefully -IncludeTunnel:($Mode -eq "cloudflare")

# --- watchdog ----------------------------------------------------------------
# Spawned via WMI so it is NOT tied to this script's job object and survives
# the shell closing. It keeps the MCP server + tunnel alive and restarts them.
function Start-Detached {
    param([string]$CommandLine, [string]$WorkingDirectory)
    $cmd = "cmd.exe /c `"pushd `"$WorkingDirectory`" && $CommandLine`""
    # WMI Win32_Process.Create gives the cmd wrapper a fresh console, which Windows
    # Terminal shows as a visible tab and keeps open for the watchdog's lifetime.
    # WScript.Shell.Run with window style 0 hides that console (same pattern as
    # companion.vbs / start-tunnel.ps1).
    $shell = New-Object -ComObject WScript.Shell
    $null = $shell.Run($cmd, 0, $false)
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 250
        $real = Get-CimInstance Win32_Process -Filter "Name='pythonw.exe' OR Name='python.exe'" -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -like "*Gemini-PC-Agent*watchdog.py*" } |
            Sort-Object CreationDate -Descending | Select-Object -First 1
        if ($real) { return [int]$real.ProcessId }
    }
    return 0
}

$watchdogOut = Join-Path $Logs "watchdog.out.log"
$watchdogErr = Join-Path $Logs "watchdog.err.log"

# Write the runtime config BEFORE spawning the watchdog.
# The watchdog reads this file at startup, and WMI-spawned processes do not
# inherit environment variables - so this file is the only way it learns the
# mode, the port and the token.
# `port` is the local MCP port; `target` is what the tunnel forwards to.
@{
    mode            = $Mode
    expose          = $Expose
    https_port      = $HttpsPort
    force_overwrite = $ForceOverwrite
    target          = $Port
    port            = $Port
    token           = $env:GEMINI_AGENT_TOKEN
    admin_enabled   = $AdminEnabled
    admin_port      = $AdminPort
} | ConvertTo-Json | Set-Content -Path (Join-Path $Logs "runtime.json") -Encoding UTF8

$watchdogCmd = "`"$PythonwExe`" `"$Root\watchdog.py`" >> `"$watchdogOut`" 2>> `"$watchdogErr`""
$watchdogPid = Start-Detached -CommandLine $watchdogCmd -WorkingDirectory $Root

# --- wait for the server -----------------------------------------------------
$ready = $false
for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 500
    if (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue) { $ready = $true; break }
}
if (-not $ready) {
    Write-Error "MCP server failed to start on port $Port."
    Get-Content (Join-Path $Logs "watchdog.err.log") -Tail 20 -ErrorAction SilentlyContinue
    exit 1
}

# --- resolve real PIDs -------------------------------------------------------
# WMI returns the PID of the cmd.exe wrapper, so resolve the real python PIDs
# by matching the command line (newest first).
$serverPid = (Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*Gemini-PC-Agent*server.py*" } |
    Sort-Object CreationDate -Descending | Select-Object -First 1).ProcessId

$adminPid = $null
if ($AdminEnabled) {
    for ($i = 0; $i -lt 20; $i++) {
        if (Get-NetTCPConnection -LocalPort $AdminPort -State Listen -ErrorAction SilentlyContinue) { break }
        Start-Sleep -Milliseconds 300
    }
    $adminPid = (Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*Gemini-PC-Agent*admin.py*" } |
        Sort-Object CreationDate -Descending | Select-Object -First 1).ProcessId
}

$watchdogRealPid = (Get-CimInstance Win32_Process -Filter "Name='python.exe' OR Name='pythonw.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*Gemini-PC-Agent*watchdog.py*" } |
    Sort-Object CreationDate -Descending | Select-Object -First 1).ProcessId
if ($watchdogRealPid) { $watchdogPid = $watchdogRealPid }

$tunnelPid = $null
if ($Mode -eq "cloudflare") {
    $tunnelPid = (Get-CimInstance Win32_Process -Filter "Name='cloudflared.exe'" -ErrorAction SilentlyContinue |
        Sort-Object CreationDate -Descending | Select-Object -First 1).ProcessId
}

# --- resolve the cloudflare quick-tunnel URL from the log --------------------
if ($Mode -eq "cloudflare") {
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Seconds 1
        $content = @()
        foreach ($f in @((Join-Path $Logs "tunnel.log"), (Join-Path $Logs "tunnel.err.log"))) {
            if (Test-Path $f) { $content += Get-Content $f -ErrorAction SilentlyContinue }
        }
        $match = $content | Select-String -Pattern 'https://[a-z0-9-]+\.trycloudflare\.com' | Select-Object -Last 1
        if ($match) {
            $publicUrl = ([regex]::Match($match.Line, 'https://[a-z0-9-]+\.trycloudflare\.com')).Value
            break
        }
    }
}

# --- write the URL -----------------------------------------------------------
$mcpUrl = $null
if ($publicUrl) {
    if ($AuthMode -eq "oauth") {
        # OAuth 2.1 mode: non-secret canonical /mcp URL (never embed static tokens in URL)
        $mcpUrl = "$publicUrl/mcp"
    } elseif ($env:GEMINI_AGENT_TOKEN) {
        # token as path prefix: works even when the client drops headers/query
        $mcpUrl = "$publicUrl/$($env:GEMINI_AGENT_TOKEN)/mcp"
    } else {
        $mcpUrl = "$publicUrl/mcp"
    }
    # UTF8 without BOM so the URL pastes cleanly into Gemini
    [System.IO.File]::WriteAllText($UrlFile, $mcpUrl, (New-Object System.Text.UTF8Encoding $false))
    # Clipboard: Set-Clipboard in PowerShell 5.1 uses delayed OLE rendering and
    # loses the data when this process exits. Use the native clip.exe instead.
    # Piping appends CRLF, so redirect a BOM-less temp file for an exact copy.
    try {
        $clipTmp = Join-Path $env:TEMP "gemini_clip_$([guid]::NewGuid().ToString('N')).txt"
        [System.IO.File]::WriteAllText($clipTmp, $mcpUrl, (New-Object System.Text.UTF8Encoding $false))
        cmd /c "clip < `"$clipTmp`"" | Out-Null
        Remove-Item $clipTmp -Force -ErrorAction SilentlyContinue
    } catch { }
}

@{ watchdog_pid = $watchdogPid; server_pid = $serverPid; admin_pid = $adminPid; tunnel_pid = $tunnelPid;
   port = $Port; admin_port = $AdminPort; mode = $Mode; url = $publicUrl } |
    ConvertTo-Json | Set-Content -Path $StateFile -Encoding UTF8

Write-Output "===SUMMARY==="
Write-Output "Mode: $Mode"
Write-Output "Watchdog: running  PID=$watchdogPid"
Write-Output "MCP_Server: running  PID=$serverPid  port=$Port"
if ($AdminEnabled) { Write-Output "Admin_UI: running  PID=$adminPid  http://127.0.0.1:$AdminPort (localhost only)" }
if ($Mode -eq "cloudflare") { Write-Output "Tunnel: running  PID=$tunnelPid" }
Write-Output "PublicURL: $publicUrl"
Write-Output "MCP_Endpoint: $mcpUrl"
Write-Output "Health: $publicUrl/health"
Write-Output "Auth: $(if ($AuthMode -eq 'oauth') { 'OAuth 2.1 (PKCE + login)' } elseif ($env:GEMINI_AGENT_TOKEN) { 'token required' } else { 'NONE (open endpoint)' })"
Write-Output "Clipboard: MCP URL copied"
Write-Output "StateFile: $StateFile"
Write-Output "============="
