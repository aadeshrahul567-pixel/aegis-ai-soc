<#
.SYNOPSIS
    SentinelAI Lightweight Windows Endpoint Log Collector
.DESCRIPTION
    Collects real Windows Security Event Logs (4625, 4624, 4672, 4688, 4697, 4698, 4720),
    PowerShell ScriptBlock logs (4104), and active suspicious processes, and streams them
    over HTTPS to SentinelAI's /api/collectors/endpoint ingestion API.
.EXAMPLE
    .\windows_endpoint_collector.ps1 -EndpointUrl "https://aegis-ai-soc-production.up.railway.app" -TenantId "acme-corp"
#>
param(
    [string]$EndpointUrl = "https://aegis-ai-soc-production.up.railway.app",
    [string]$TenantId = "acme-corp",
    [string]$CollectorToken = "",
    [int]$LookbackMinutes = 30,
    [int]$MaxEvents = 25
)

$hostname = $env:COMPUTERNAME
$ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notmatch '^(127\.|169\.254\.)' } | Select-Object -First 1 -ExpandProperty IPAddress)
if (-not $ip) { $ip = "127.0.0.1" }

$since = (Get-Date).AddMinutes(-$LookbackMinutes)
$events = @()

# 1. Collect real Windows Security Event Logs (authentication, process creation, persistence)
$targetIds = @(4625, 4624, 4672, 4688, 4697, 4698, 4720)
try {
    $winEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $targetIds; StartTime = $since } -MaxEvents $MaxEvents -ErrorAction SilentlyContinue
    foreach ($ev in $winEvents) {
        $events += @{
            source = "WinEventLog:Security"
            EventID = $ev.Id
            TimeCreated = $ev.TimeCreated.ToUniversalTime().ToString("o")
            host = $hostname
            message = ($ev.Message -split "`r?`n")[0..3] -join " | "
            provider = $ev.ProviderName
        }
    }
} catch {
    Write-Warning "Security log requires elevated privileges or is unavailable: $_"
}

# 2. Collect real PowerShell ScriptBlock / Operational events
try {
    $psEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = @(4104, 4103); StartTime = $since } -MaxEvents 10 -ErrorAction SilentlyContinue
    foreach ($ev in $psEvents) {
        $events += @{
            source = "WinEventLog:PowerShell"
            EventID = $ev.Id
            TimeCreated = $ev.TimeCreated.ToUniversalTime().ToString("o")
            host = $hostname
            process = "powershell.exe"
            message = ($ev.Message.Substring(0, [Math]::Min(600, $ev.Message.Length)))
        }
    }
} catch {}

# 3. Snapshot potentially suspicious LOLBin / script processes currently running
$watchProcs = @("powershell.exe", "pwsh.exe", "cmd.exe", "wmic.exe", "certutil.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe")
$procs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $watchProcs -contains $_.Name.ToLower() } | Select-Object -First 15
foreach ($p in $procs) {
    $events += @{
        source = "endpoint:process_snapshot"
        event_type = "process_observation"
        host = $hostname
        user = $env:USERNAME
        process = $p.CommandLine
        process_name = $p.Name
        pid = $p.ProcessId
        ppid = $p.ParentProcessId
    }
}

if ($events.Count -eq 0) {
    $events += @{
        source = "endpoint:heartbeat"
        event_type = "agent_heartbeat"
        host = $hostname
        user = $env:USERNAME
        message = "SentinelAI Windows endpoint agent heartbeat (0 security events in lookback window)"
    }
}

$payload = @{
    hostname = $hostname
    os_type = "Windows"
    ip_address = $ip
    agent_version = "1.0.0"
    tenant_id = $TenantId
    events = $events
} | ConvertTo-Json -Depth 6

$headers = @{ "Content-Type" = "application/json" }
if ($CollectorToken) { $headers["X-Collector-Token"] = $CollectorToken }

$resp = Invoke-RestMethod -Uri "$($EndpointUrl.TrimEnd('/'))/api/collectors/endpoint" -Method Post -Headers $headers -Body $payload
Write-Output ("Shipped " + $events.Count + " real endpoint event(s) from " + $hostname + " -> alerts_created=" + $resp.alerts_created + " incidents=" + ($resp.incident_ids -join ","))
