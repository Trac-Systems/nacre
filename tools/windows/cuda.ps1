#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')]
    [string] $Target,

    [string] $Log
)

$ErrorActionPreference = 'Stop'
# Capture both streams and check the exit code of every native invocation.
$PSNativeCommandUseErrorActionPreference = $false
if (-not $IsWindows) { throw 'CUDA qualification requires a native Windows machine.' }

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
if (-not $Log) {
    $Log = Join-Path $root ".local/cuda-$Target-$([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'))-$PID.log"
}
$Log = [IO.Path]::GetFullPath($Log)
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Log) | Out-Null
New-Item -ItemType File -Path $Log | Out-Null

function Write-Evidence([string] $Line) {
    Add-Content -LiteralPath $Log -Value $Line -Encoding utf8
    Write-Host $Line
}

function Invoke-Logged([string] $Executable, [string[]] $Arguments, [switch] $KeepOutput) {
    Write-Evidence ("`n> $Executable " + ($Arguments -join ' '))
    $lines = [Collections.Generic.List[string]]::new()
    & $Executable @Arguments 2>&1 | ForEach-Object {
        $line = "$_"
        if ($KeepOutput) { $lines.Add($line) }
        Write-Evidence $line
    }
    $status = $LASTEXITCODE
    Write-Evidence "Exit code $status"
    [pscustomobject]@{ Status = $status; Lines = $lines.ToArray() }
}

function Assert-DeviceRun($Run, [string] $Name) {
    if ($Run.Status -ne 0) { throw "$Name failed with exit code $($Run.Status)." }
    if ($Run.Lines -match '"skipped"\s*:|^test .* \.\.\. ignored\b|\b[1-9][0-9]* ignored\b|\b[Nn]o tests to run\b') {
        throw "$Name reported a skipped or ignored case."
    }
    if (-not ($Run.Lines -match 'test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored;')) {
        throw "$Name did not report passing tests."
    }
}

function Read-TestRecords([string[]] $Lines) {
    foreach ($line in $Lines) {
        if ($line -match '^\s*\{\s*"(?:test|measurements)"\s*:') {
            $record = ConvertFrom-Json -InputObject $line
            if ($record.PSObject.Properties['test']) { $record }
        }
    }
}

$previousTarget = $env:CARGO_BUILD_TARGET
$previousColor = $env:CARGO_TERM_COLOR
$previousQualify = $env:NACRE_CUDA_QUALIFY
Push-Location -LiteralPath $root
try {
    $env:CARGO_BUILD_TARGET = $Target
    $env:CARGO_TERM_COLOR = 'never'
    $env:NACRE_CUDA_QUALIFY = '1'
    Write-Evidence "CUDA device qualification for $Target"
    $revision = Invoke-Logged git @('rev-parse', 'HEAD')
    if ($revision.Status -ne 0) { throw 'Cannot identify the checkout revision.' }

    $expectedArch, $machine, $binArch = switch ($Target) {
        'x86_64-pc-windows-msvc' { 'X64', '8664', 'x64' }
        'aarch64-pc-windows-msvc' { 'Arm64', 'AA64', 'arm64' }
    }
    $osArch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    $processArch = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()
    if ($osArch -ne $expectedArch -or $processArch -ne $expectedArch) {
        throw "The requested $expectedArch qualification requires a matching native OS and PowerShell. Observed $osArch and $processArch."
    }
    $inventory = Invoke-Logged nvidia-smi.exe @('--query-gpu=index,name,driver_version,compute_cap', '--format=csv')
    if ($inventory.Status -ne 0) { throw 'nvidia-smi could not enumerate a CUDA device.' }

    $programFiles = [Environment]::GetFolderPath('ProgramFiles')
    $toolkitRoot = Join-Path $programFiles 'NVIDIA GPU Computing Toolkit/CUDA'
    $toolkit = if ($env:CUDA_PATH) { $env:CUDA_PATH } else { Join-Path $toolkitRoot 'v13.0' }
    if ((Split-Path -Leaf $toolkit) -notmatch '^v13\.(0|[1-9][0-9]*)$') {
        throw "Cannot identify a CUDA 13 toolkit version at $toolkit."
    }
    $minor = $Matches[1]
    $bin = Join-Path $toolkit 'bin'
    $nvrtcName = 'nvrtc64_130_0.dll'
    $archBin = Join-Path $bin $binArch
    if (Test-Path -LiteralPath (Join-Path $archBin $nvrtcName) -PathType Leaf) { $bin = $archBin }

    foreach ($path in @(
        (Join-Path ([Environment]::SystemDirectory) 'nvcuda.dll')
        (Join-Path $bin $nvrtcName)
        (Join-Path $bin "nvrtc-builtins64_13$minor.dll")
    )) {
        $dll = Get-Item -LiteralPath $path
        Write-Evidence "DLL $($dll.FullName) file version $($dll.VersionInfo.FileVersion)"
        $dump = Invoke-Logged dumpbin.exe @('/headers', '/exports', $dll.FullName) -KeepOutput
        if ($dump.Status -ne 0 -or -not ($dump.Lines -match "^\s*$machine\s+machine\b")) {
            throw "Could not verify machine $machine for $($dll.FullName)."
        }
    }

    $suite = Invoke-Logged cargo @('test', '--locked', '--release', '-p', 'nacre-scorer-cuda',
        '--', '--include-ignored', '--test-threads=1', '--nocapture') -KeepOutput
    $oracle = Invoke-Logged cargo @('test', '--locked', '--release', '-p', 'nacre-bench',
        '--test', 'pilot_oracle', '--', '--ignored', '--exact', 'perf_warm_cuda', '--nocapture') -KeepOutput

    Assert-DeviceRun $suite 'CUDA scorer suite'
    Assert-DeviceRun $oracle 'Warm CUDA oracle'
    $suiteText = $suite.Lines -join "`n"
    $rustArch = $Target.Split('-')[0]
    if ($suiteText -cnotmatch "CUDA EVIDENCE process architecture $rustArch(?:\r?\n|$)") {
        throw "Missing runtime evidence for a $rustArch CUDA test process."
    }
    foreach ($field in @('device', 'compute capability', 'driver API', 'NVRTC', 'module driver', 'module nvrtc', 'module builtins')) {
        if ($suiteText -cnotmatch "CUDA EVIDENCE $field [^\r\n]+") {
            throw "Missing runtime evidence for $field."
        }
    }

    $records = @(Read-TestRecords $suite.Lines)
    $compute75 = @($records | Where-Object { $_.test -eq 'nvrtc_compile_compute_75' -and $_.target -eq 'compute_75' -and $_.ptx_bytes -gt 0 })
    $nativePtx = @($records | Where-Object { $_.test -eq 'nvrtc_native_mma_ptx' -and $_.native_k16 -eq $true -and $_.native_k32 -eq $true })
    if ($compute75.Count -ne 1 -or $nativePtx.Count -ne 1) {
        throw 'Missing PTX compilation or native MMA instruction evidence.'
    }
    foreach ($case in @(
        'loader_first_launch_and_reopen'
        'randomized_projection_equality_and_rounding'
        'shared_projection_widths_match_cpu'
        'packed_carries_across_stages'
        'saturation_cutoff_neighbors_and_shared_rounding'
        'repeated_transfer_sizes_match_cpu'
        'resident_layer_equality'
        'tiled_projection_and_snapshot_identity'
        'windows_launch_token_and_transfer_boundaries'
        'tiny_genesis_patch_and_dense_score_equality'
    )) {
        $matched = @($records | Where-Object { $_.test -eq $case -and $_.passed -eq $true })
        if ($matched.Count -ne 1) { throw "Missing exact CPU comparison record for $case." }
    }

    $warm = @(Read-TestRecords $oracle.Lines | Where-Object { $_.test -eq 'perf_warm_cuda' })
    if ($warm.Count -ne 1) { throw 'Missing warm CUDA oracle measurements.' }
    $scorings = @($warm[0].measurements | Where-Object { $_.stage -eq 'warm_scoring' })
    $configurations = @($scorings | Group-Object -Property { "$($_.result.cuda_mixing)/$($_.result.workers)" })
    foreach ($configuration in @('upload/1', 'resident/1', 'upload/4', 'resident/4')) {
        $passes = @($configurations | Where-Object { $_.Name -eq $configuration } | ForEach-Object { $_.Group })
        if ($passes.Count -ne 2) { throw "Missing two warm oracle passes for $configuration." }
        foreach ($pass in $passes) {
            $result = $pass.result
            if ($result.results_compared -ne 4 -or $result.targets_scored -ne 36 -or -not $result.device_stages) {
                throw "Missing warm CUDA comparisons or device counters for $configuration."
            }
        }
    }
    Write-Evidence "$Target CUDA device qualification passed."
} catch {
    Write-Evidence "$Target CUDA qualification failed. $_"
    throw
} finally {
    $env:CARGO_BUILD_TARGET = $previousTarget
    $env:CARGO_TERM_COLOR = $previousColor
    $env:NACRE_CUDA_QUALIFY = $previousQualify
    Pop-Location
    Write-Host "CUDA qualification log $Log"
}
