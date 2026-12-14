<#
.SYNOPSIS
    SentinelAI Windows Endpoint Log & Telemetry Collector
.DESCRIPTION
    Collects real Windows Security Event Logs (when elevated), PowerShell Operational logs,
    System Service/Warning logs, active external TCP connections, and LOLBin/script process snapshots,
    streaming them over HTTPS to SentinelAI /api/collectors/endpoint.
    Use -Loop for continuous real-time agent streaming.
#>
param(
    [string]$EndpointUrl = "https://aegis-ai-soc-production.up.railway.app",
    [string]$TenantId = "acme-corp",
    [string]$CollectorToken = "",
    [int]$LookbackMinutes = 60,
    [int]$MaxEvents = 20,
    [switch]$Loop,
    [int]$IntervalSeconds = 30
)

$hostname = $env:COMPUTERNAME
$ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | Select-Object -First 1 -ExpandProperty IPAddress)
if (-not $ip) { $ip = "127.0.0.1" }
$seen = @{}

function Collect-And-Send {
    $since = (Get-Date).AddMinutes(-$LookbackMinutes)
    $events = @()

    # 1. Windows Security Event Log (requires Administrator privileges on most systems)
    $secIds = @(4625, 4624, 4672, 4688, 4697, 4698, 4720)
    try {
        $winEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $secIds; StartTime = $since } -MaxEvents $MaxEvents -ErrorAction Stop
        foreach ($ev in $winEvents) {
            $k = "sec:$($ev.RecordId)"
            if ($seen.ContainsKey($k)) { continue }
            $seen[$k] = $true
            $msgLines = ($ev.Message -split "`r?`n") | Where-Object { $_.Trim() -ne "" } | Select-Object -First 4
            $events += @{
                source = "WinEventLog:Security"
                EventID = $ev.Id
                TimeCreated = $ev.TimeCreated.ToUniversalTime().ToString("o")
                host = $hostname
                message = ($msgLines -join " | ")
                provider = $ev.ProviderName
            }
        }
    } catch {}

    # 2. PowerShell Operational Log (4104 ScriptBlock, 4103 Module)
    try {
        $psEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = @(4104, 4103); StartTime = $since } -MaxEvents 10 -ErrorAction SilentlyContinue
        foreach ($ev in $psEvents) {
            $k = "ps:$($ev.RecordId)"
            if ($seen.ContainsKey($k)) { continue }
            $seen[$k] = $true
            $msg = if ($ev.Message) { $ev.Message.Substring(0, [Math]::Min(500, $ev.Message.Length)) } else { "PowerShell Operational Event" }
            $events += @{
                source = "WinEventLog:PowerShell"
                EventID = $ev.Id
                TimeCreated = $ev.TimeCreated.ToUniversalTime().ToString("o")
                host = $hostname
                process = "powershell.exe"
                message = $msg
            }
        }
    } catch {}

    # 3. System Event Log (EventID 7045 Service Installed, 7040, 1074)
    try {
        $sysEvents = Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = @(7045, 7040, 1074); StartTime = $since } -MaxEvents 10 -ErrorAction SilentlyContinue
        foreach ($ev in $sysEvents) {
            $k = "sys:$($ev.RecordId)"
            if ($seen.ContainsKey($k)) { continue }
            $seen[$k] = $true
            $msgLines = ($ev.Message -split "`r?`n") | Where-Object { $_.Trim() -ne "" } | Select-Object -First 3
            $events += @{
                source = "WinEventLog:System"
                EventID = $ev.Id
                TimeCreated = $ev.TimeCreated.ToUniversalTime().ToString("o")
                host = $hostname
                provider = $ev.ProviderName
                message = ($msgLines -join " | ")
            }
        }
    } catch {}

    # 4. Active External TCP Connections
    try {
        $conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
            Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1|0\.0\.0\.0|::)' } |
            Select-Object -First 10
        foreach ($c in $conns) {
            $k = "tcp:$($c.RemoteAddress):$($c.RemotePort):$($c.OwningProcess)"
            if ($Loop -and $seen.ContainsKey($k)) { continue }
            $seen[$k] = $true
            $events += @{
                source = "endpoint:netstat"
                event_type = "network_connection"
                host = $hostname
                src_ip = $c.LocalAddress
                dst_ip = $c.RemoteAddress
                dst_port = $c.RemotePort
                pid = $c.OwningProcess
            }
        }
    } catch {}

    # 5. Suspicious LOLBin / Script Process Snapshot
    $watchProcs = @("powershell.exe", "pwsh.exe", "cmd.exe", "wmic.exe", "certutil.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
    try {
        $procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $watchProcs -contains $_.Name.ToLower() } | Select-Object -First 10
        foreach ($p in $procs) {
            $k = "proc:$($p.ProcessId):$($p.Name)"
            if ($Loop -and $seen.ContainsKey($k)) { continue }
            $seen[$k] = $true
            $cmd = if ($p.CommandLine) { $p.CommandLine.Substring(0, [Math]::Min(400, $p.CommandLine.Length)) } else { $p.Name }
            $events += @{
                source = "endpoint:process_snapshot"
                event_type = "process_observation"
                host = $hostname
                user = $env:USERNAME
                process = $cmd
                process_name = $p.Name
                pid = $p.ProcessId
                ppid = $p.ParentProcessId
            }
        }
    } catch {}

    if ($events.Count -eq 0) {
        $events += @{
            source = "endpoint:heartbeat"
            event_type = "agent_heartbeat"
            host = $hostname
            user = $env:USERNAME
            message = "SentinelAI Windows endpoint agent heartbeat"
        }
    }

    $payload = @{
        hostname = $hostname
        os_type = "Windows"
        ip_address = $ip
        agent_version = "1.2.0"
        tenant_id = $TenantId
        events = $events
    } | ConvertTo-Json -Depth 6

    $headers = @{ "Content-Type" = "application/json" }
    if ($CollectorToken) { $headers["X-Collector-Token"] = $CollectorToken }

    $resp = Invoke-RestMethod -Uri "$($EndpointUrl.TrimEnd('/'))/api/collectors/endpoint" -Method Post -Headers $headers -Body $payload
    Write-Output ("[" + (Get-Date -Format "HH:mm:ss") + "] Shipped " + $events.Count + " event(s) from " + $hostname + " (" + $ip + ") | status=" + $resp.device_status + " | alerts_created=" + $resp.alerts_created)
    if ($resp.device_status -eq "isolated") {
        Write-Warning ("ISOLATION_DIRECTIVE_RECEIVED for host " + $hostname + ". Control plane marked host isolated; enable local quarantine only via explicit operator host policy.")
    }
}

do {
    try { Collect-And-Send } catch { Write-Warning "Collector push failed: $_" }
    if ($Loop) { Start-Sleep -Seconds $IntervalSeconds }
} while ($Loop)
