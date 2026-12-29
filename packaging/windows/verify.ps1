#Requires -Version 7.0
<#
.SYNOPSIS
Check a built nacre AgentHub executable on a clean Windows machine.

.DESCRIPTION
Run as a standard user on a machine without Node, a system Bare, Visual Studio
or a developer PATH. Every check prints one "status=<pass|fail|not run> check=<name>"
line, and the script ends with a JSON summary line. Any failed check exits 1.

- clean-machine: no node, npm, bare, cl, link, cargo or rustc on PATH
- size:          strictly below 200 MiB (209,715,199 passes, 209,715,200 fails)
- image:         a PE image for the target machine (ARM64 0xAA64 or x64 0x8664)
- manifest:      the embedded application manifest declares longPathAware
- payload:       exactly one valid embedded runtime payload
- version, inventory, mcp: the executable runs and serves a detached MCP session
- lifecycle:     with -Data (a data directory already approved with
                 nacre approve-dir --data), foreground start, JSON status, a
                 dashboard ticket, stop and the stopped status. Without -Data it
                 is reported "not run", which keeps the AgentHub cell open.

.EXAMPLE
pwsh -File packaging/windows/verify.ps1 -Target aarch64-pc-windows-msvc -Artifact $env:NACRE_TEST_APP -Revision (git rev-parse HEAD)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('aarch64-pc-windows-msvc', 'x86_64-pc-windows-msvc')]
    [string] $Target,

    [Parameter(Mandatory)]
    [string] $Artifact,

    # An approved, owner-only data directory for the lifecycle check.
    [string] $Data,

    # Seconds to wait for this child to report successful startup.
    [ValidateRange(1, 2147483)]
    [int] $StartSeconds = 600,

    # The full commit id the artifact was built from. It is printed as
    # revision=<sha> for tools/windows/collect.py and must match the
    # artifact's own build receipt line in the windows_bundle test log.
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9a-f]{40}$')]
    [string] $Revision
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$SizeLimit = 209715200
$results = [ordered]@{}

function Record([string] $Name, [string] $Status, [string] $Detail = '') {
    $results[$Name] = $Status
    $line = "status=$Status check=$Name"
    if ($Detail) { $line += " detail=$Detail" }
    Write-Output $line
}

function Run([string[]] $Arguments, [string] $InputText = $null) {
    $info = [System.Diagnostics.ProcessStartInfo]::new($app)
    foreach ($argument in $Arguments) { $info.ArgumentList.Add($argument) }
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.RedirectStandardInput = $true
    $info.UseShellExecute = $false
    $process = [System.Diagnostics.Process]::Start($info)
    if ($null -ne $InputText) { $process.StandardInput.Write($InputText) }
    $process.StandardInput.Close()
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(120000)) { $process.Kill($true); throw "timed out: $Arguments" }
    [pscustomobject]@{ Code = $process.ExitCode; Out = $stdout.Result; Err = $stderr.Result }
}

function Get-PayloadCount([byte[]] $Bytes, [string] $Text) {
    $marker = "NACRE-BUNDLE-V1" + [char]10
    $count = 0
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $index = $Text.IndexOf($marker, [StringComparison]::Ordinal)
        while ($index -ge 0) {
            $lengthAt = $index + $marker.Length
            $index = $Text.IndexOf($marker, $index + 1, [StringComparison]::Ordinal)
            if ($lengthAt + 4 -gt $Bytes.Length) { continue }
            $length = [BitConverter]::ToUInt32($Bytes, $lengthAt)
            $start = $lengthAt + 4
            if ($length -eq 0 -or $length -gt 8MB -or $length -gt $Bytes.Length - $start) { continue }
            try {
                $header = [System.Text.Encoding]::UTF8.GetString($Bytes, $start, $length) | ConvertFrom-Json -AsHashtable
                if ($header.format -ne 1 -or $header.version -cnotmatch '^[0-9][A-Za-z0-9.+-]{0,63}$' -or
                    $header.platform -cnotmatch '^(darwin|linux|win32)-(arm64|x64)$' -or $header.files -isnot [array] -or
                    $header.files.Count -eq 0 -or $header.files.Count -gt 50000) { continue }
                $position = $start + $length
                $valid = $true
                foreach ($file in $header.files) {
                    if (($file.size -isnot [int] -and $file.size -isnot [long]) -or
                        $file.size -lt 0 -or $file.size -gt $Bytes.Length - $position -or
                        $file.kind -cnotin 'file', 'image' -or
                        $file.path -isnot [string] -or $file.path.Length -gt 400 -or
                        $file.path -cnotmatch '^[A-Za-z0-9_@+][A-Za-z0-9._@+-]{0,127}(/[A-Za-z0-9_@+][A-Za-z0-9._@+-]{0,127}){0,23}$' -or
                        $file.path -match '(^|/)(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])(\.|/|$)|\.(?=/|$)' -or
                        $file.sha256 -cnotmatch '^[0-9a-f]{64}$') {
                        $valid = $false
                        break
                    }
                    $digest = [BitConverter]::ToString($sha.ComputeHash($Bytes, $position, $file.size)).Replace('-', '')
                    if ($digest -ine $file.sha256) { $valid = $false; break }
                    $position += $file.size
                }
                if ($valid) { $count++ }
            } catch {
                # The marker can also occur in ordinary executable data.
            }
        }
    } finally {
        $sha.Dispose()
    }
    return $count
}

function Start-Node([string] $DataPath) {
    $info = [System.Diagnostics.ProcessStartInfo]::new($app)
    foreach ($argument in 'node', 'start', '--json', '--data', $DataPath) { $info.ArgumentList.Add($argument) }
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    return [System.Diagnostics.Process]::Start($info)
}

function Test-Status([string] $Output, [bool] $Running) {
    try {
        $reply = $Output | ConvertFrom-Json -AsHashtable
        if ($Running) { return $reply.ok -is [bool] -and $reply.ok -and $reply.data -is [System.Collections.IDictionary] }
        return $reply.ok -is [bool] -and -not $reply.ok -and
            $reply.error.code -ceq 'unavailable' -and $reply.error.message -ceq 'The local daemon is unavailable.'
    } catch { return $false }
}

function Verify-Lifecycle([string] $DataPath) {
    $node = Start-Node $DataPath
    try {
        $startup = $node.StandardOutput.ReadLineAsync()
        $null = $node.StandardError.ReadToEndAsync()
        $running = $startup.Wait($StartSeconds * 1000) -and -not $node.HasExited -and
            (Test-Status $startup.Result $true)
        if ($running) {
            $null = $node.StandardOutput.ReadToEndAsync()
            $status = Run @('node', 'status', '--json', '--data', $DataPath)
            $running = $status.Code -eq 0 -and (Test-Status $status.Out $true) -and -not $node.HasExited
        }
        Record 'start-status' ($running ? 'pass' : 'fail')
        if (-not $running) {
            Record 'dashboard-ticket' 'not run'
            Record 'stop' 'not run'
            return
        }

        $ticket = Run @('dashboard', '--ticket', '--json', '--data', $DataPath)
        $ticketOk = $false
        try {
            # AgentHub reads the top-level url and expiresIn fields.
            $reply = $ticket.Out | ConvertFrom-Json -AsHashtable
            $url = $reply.url
            $ticketOk = $ticket.Code -eq 0 -and $url -is [string] -and
                $url -match '^http://(127\.0\.0\.1|localhost|\[::1\]):\d+/' -and $url.Length -le 4096 -and
                ($reply.expiresIn -is [int] -or $reply.expiresIn -is [long]) -and $reply.expiresIn -gt 0
        } catch { $ticketOk = $false }
        Record 'dashboard-ticket' ($ticketOk ? 'pass' : 'fail')
        if ($node.HasExited) {
            Record 'stop' 'fail'
            return
        }

        $stop = Run @('node', 'stop', '--data', $DataPath)
        $stopped = $node.WaitForExit(60000) -and $node.ExitCode -eq 0
        $after = Run @('node', 'status', '--json', '--data', $DataPath)
        $down = $after.Code -eq 2 -and (Test-Status $after.Out $false)
        Record 'stop' ($stop.Code -eq 0 -and $stopped -and $down ? 'pass' : 'fail')
    } finally {
        if (-not $node.HasExited) { $node.Kill($true) }
    }
}

$app = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Artifact)
if (-not [System.IO.Path]::IsPathRooted($app) -or -not (Test-Path -LiteralPath $app -PathType Leaf)) {
    throw "The artifact must be an existing absolute file: $Artifact"
}

$tools = 'node', 'npm', 'bare', 'cl', 'link', 'cargo', 'rustc' |
    ForEach-Object { Get-Command -Name $_ -CommandType Application -ErrorAction SilentlyContinue } |
    Where-Object { $_ }
if ($tools) { Record 'clean-machine' 'fail' (($tools.Name | Sort-Object -Unique) -join ',') } else { Record 'clean-machine' 'pass' }

$bytes = [System.IO.File]::ReadAllBytes($app)
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    $sha256 = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '').ToLowerInvariant()
} finally {
    $sha.Dispose()
}
Write-Output "revision=$Revision target=$Target sha256=$sha256"
$size = $bytes.LongLength
if ($size -lt $SizeLimit) { Record 'size' 'pass' "$size" } else { Record 'size' 'fail' "$size" }

$machine = if ($Target -like 'aarch64-*') { 0xAA64 } else { 0x8664 }
$pe = [BitConverter]::ToInt32($bytes, 60)
$imageOk = $bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A -and $bytes[$pe] -eq 0x50 -and $bytes[$pe + 1] -eq 0x45 -and
    [BitConverter]::ToUInt16($bytes, $pe + 4) -eq $machine
Record 'image' ($imageOk ? 'pass' : 'fail')

$text = [System.Text.Encoding]::ASCII.GetString($bytes)
Record 'manifest' ($text.Contains('<longPathAware') -and $text.Contains('>true</longPathAware>') ? 'pass' : 'fail')
$payloads = Get-PayloadCount $bytes $text
Record 'payload' ($payloads -eq 1 ? 'pass' : 'fail') "payloads=$payloads"

$version = Run @('--version')
Record 'version' ($version.Code -eq 0 -and $version.Out -match '^nacre \d+\.\d+\.\d+' ? 'pass' : 'fail') $version.Out.Trim()

$inventory = Run @('interface', 'inventory', '--json')
$inventoryOk = $false
if ($inventory.Code -eq 0) {
    $reply = $inventory.Out | ConvertFrom-Json -AsHashtable
    $money = @($reply.data.registries.mcp.operations | Where-Object { $_.money_sensitive } | ForEach-Object { $_.spelling } | Sort-Object)
    $declared = @((Get-Content -Raw (Join-Path $PSScriptRoot '..\..\agenthub.json') | ConvertFrom-Json).permissions.moneyTools)
    $inventoryOk = $reply.ok -and (($money -join ',') -ceq ($declared -join ','))
}
Record 'inventory' ($inventoryOk ? 'pass' : 'fail')

$scratch = Join-Path ([System.IO.Path]::GetTempPath()) ("nacre-verify-" + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Path $scratch | Out-Null
try {
    $session = @(
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"nacre-windows-verify","version":"0"}}}',
        '{"jsonrpc":"2.0","method":"notifications/initialized"}',
        '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
    ) -join "`n"
    $mcp = Run @('mcp', '--data', $scratch) ($session + "`n")
    $lines = @($mcp.Out -split "`n" | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json -AsHashtable })
    $listed = $lines | Where-Object { $_.id -eq 2 } | Select-Object -First 1
    $mcpOk = ($lines | Where-Object { $_.id -eq 1 -and $_.result.serverInfo.name -eq 'nacre' }) -and $listed -and $listed.result.tools.Count -gt 0
    Record 'mcp' ($mcpOk ? 'pass' : 'fail')
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}

if ($Data) {
    $data = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Data)
    Verify-Lifecycle $data
} else {
    Record 'lifecycle' 'not run' 'pass -Data with an approved data directory'
}

$failed = @($results.Keys | Where-Object { $results[$_] -eq 'fail' })
$summary = [ordered]@{
    target = $Target; artifact = $app; size = $size; sha256 = $sha256
    checks = $results; failed = $failed.Count
}
Write-Output ($summary | ConvertTo-Json -Compress -Depth 4)
exit ($failed.Count -eq 0 ? 0 : 1)
