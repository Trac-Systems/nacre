#Requires -Version 7.0
param(
    [Parameter(Mandatory)]
    [ValidateSet('x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')]
    [string] $Target,
    [switch] $UseProvisionedSidecar,
    [switch] $RemoteObserver,
    [string] $ColdEvidence
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($ColdEvidence) { $ColdEvidence = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ColdEvidence) }
$root = Split-Path -Parent $PSScriptRoot
$arch = if ($Target -eq 'x86_64-pc-windows-msvc') { 'x64' } else { 'arm64' }
$otherTarget = if ($arch -eq 'x64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
$runner = if ($arch -eq 'x64') { 'windows-2025' } else { 'windows-11-arm' }
$sdkVersion = '10.0.26100.0'
$verifier = Join-Path $PSScriptRoot 'verify-windows.py'
$loaderAudit = Join-Path $PSScriptRoot 'tests/audit-sidecar-loader.py'
$fixtureScript = Join-Path $PSScriptRoot 'windows-fixtures.ps1'
$suiteManifest = Join-Path $root 'tools/windows/fixtures/suites.psd1'
. $fixtureScript
$fixtureState = @{
    Images = [Collections.Generic.List[string]]::new()
    Mounts = [Collections.Generic.List[string]]::new()
    Tasks = [Collections.Generic.List[string]]::new()
}
$fixtureNames = @(
    'NACRE_TEST_FILE_ROOT', 'NACRE_TEST_FILE_OTHER_ROOT', 'NACRE_TEST_FILE_UNSUPPORTED_ROOT',
    'NACRE_TEST_CRASH_ROOT', 'NACRE_TEST_QUOTA_ROOT', 'NACRE_TEST_PIPE_EXCHANGE',
    'NACRE_TEST_ACL_EXCHANGE', 'NACRE_TEST_STORE_ROOT', 'NACRE_TEST_STORE_SHORT_ROOT',
    'NACRE_TEST_STORE_CASE_ROOT', 'NACRE_TEST_STORE_POWER_ROOT', 'NACRE_TEST_FIXTURE_ROOT',
    'NACRE_TEST_NTFS_ROOT', 'NACRE_TEST_BARE', 'NACRE_TEST_SIDECAR_PACKAGE', 'NACRE_TEST_PYTHON'
)
$childInputs = @(
    'NACRE_TEST_CAPACITY_CHILD', 'NACRE_TEST_STORE_CRASH_ROOT', 'NACRE_TEST_STORE_CRASH_STEP',
    'NACRE_TEST_STORE_CRASH_PATCH', 'NACRE_TEST_STORE_CRASH_REMOTE', 'NACRE_TEST_STORE_POWER_STEP',
    'NACRE_TEST_STORE_POWER_ACTION', 'NACRE_TEST_STORE_POWER_DIRECTION', 'NACRE_TEST_STORE_POWER_ACK',
    'LEDGER_CRASH_PHASE', 'LEDGER_CRASH_CASE', 'LEDGER_CRASH_BARRIER', 'LEDGER_CRASH_OCCURRENCE',
    'LEDGER_CRASH_SEED', 'LEDGER_CRASH_ACK', 'NACRE_TEST_STARTUP_CLI', 'NACRE_TEST_SIDECAR_CLI',
    'NACRE_TEST_WALLET_EXCHANGE', 'NACRE_TEST_WALLET_EXCHANGE_PHASE', 'NACRE_JOB_FENCE_HANDLES'
)
$scratchParent = $env:NACRE_TEST_NTFS_ROOT
$originalEnvironment = [Environment]::GetEnvironmentVariables()

$resultsRoot = if ($env:NACRE_CI_RESULTS) { $env:NACRE_CI_RESULTS } else { '.local/ci-results' }
$resultsRoot = [IO.Path]::GetFullPath($resultsRoot, $root)
$results = Join-Path $resultsRoot "native-$runner-$Target"
if (Test-Path -LiteralPath $results) { throw "Results already exist at $results. Use a fresh results directory." }
$null = New-Item -ItemType Directory -Path $results

function Write-CheckoutRevision {
    param([string] $Name)
    $revisions = @(& git -C $root rev-parse --verify HEAD)
    if ($LASTEXITCODE -ne 0 -or $revisions.Count -ne 1 -or $revisions[0] -cnotmatch '^(?:[0-9a-f]{40}|[0-9a-f]{64})$') {
        throw "git_failure: Could not record HEAD in $Name."
    }
    $headRevision = $revisions[0]
    [IO.File]::WriteAllText((Join-Path $results $Name), "$headRevision`n")
    $headRevision
}

function Assert-CleanCheckout {
    param([string] $Name)
    $status = @(& git -C $root --no-optional-locks -c core.fsmonitor=false status --porcelain=v1 --untracked-files=all --ignore-submodules=none)
    if ($LASTEXITCODE -ne 0) { throw "git_failure: Could not record Git status in $Name." }
    $content = if ($status.Count) { ($status -join "`n") + "`n" } else { '' }
    [IO.File]::WriteAllText((Join-Path $results $Name), $content)
    if ($status.Count) { throw "dirty_tree: The checkout has changes. See $Name." }
}

$revision = Write-CheckoutRevision 'revision-before.log'
Assert-CleanCheckout 'tree-before.log'

$steps = [ordered]@{}
$result = [ordered]@{kind = 'native'; runner = $runner; target = $Target; revision = $revision; steps = $steps }
$recordCompletion = @(
    'inputs', 'tokenizer-inputs', 'rust-setup', 'toolchain', 'python-setup', 'sidecar-setup', 'fetch',
    'format', 'clippy', 'test-build', 'traces', 'rust-evidence', 'owners', 'daemon',
    'sidecar-fixtures', 'bare-loader', 'node-loader', 'sidecar-loader', 'ledger-cold-power', 'archive-cold-power'
)

function Invoke-Tool {
    param([string] $Program, [string[]] $ToolArgs)
    & $Program @ToolArgs
    if ($LASTEXITCODE -ne 0) {
        $errorDetail = [InvalidOperationException]::new("$Program exited $LASTEXITCODE")
        $errorDetail.Data['exit'] = $LASTEXITCODE
        throw $errorDetail
    }
}

function Invoke-Step {
    param([string] $Name, [scriptblock] $Body, [string[]] $Needs = @())
    $log = Join-Path $results "$Name.log"
    foreach ($dependency in $Needs) {
        if (!$steps.Contains($dependency) -or $steps[$dependency] -ne 0) {
            $steps[$Name] = "blocked by $dependency"
            $steps[$Name] | Tee-Object -FilePath $log | Write-Host
            Save-Result
            return
        }
    }
    $steps[$Name] = 0
    Write-Host "::group::$Name"
    try {
        & $Body *>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $log | Write-Host
        if ($Name -in $recordCompletion) {
            "CI phase completed: $Name" | Tee-Object -FilePath $log -Append | Write-Host
        }
    } catch {
        $code = $_.Exception.Data['exit']
        $steps[$Name] = if ($null -ne $code) { [int]$code } else { 1 }
        "$_" | Tee-Object -FilePath $log -Append | Write-Host
    } finally {
        Write-Host '::endgroup::'
        Save-Result
    }
}

function Save-Result {
    $result | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 (Join-Path $results 'result.json')
}

function Invoke-CargoTest {
    param([string[]] $CargoArgs, [string[]] $TestArgs)
    # Keep Cargo diagnostics and libtest on one stream in the receipt.
    $capture = 'import subprocess, sys; sys.exit(subprocess.call([''cargo'', *sys.argv[1:]], stderr=subprocess.STDOUT))'
    $command = @('test', '--locked', '--target', $Target) + $CargoArgs + @('--') + $TestArgs
    "cargo $($command -join ' ')"
    Invoke-Tool $script:basePython (@('-B', '-c', $capture) + $command)
}

function Assert-TestNames {
    param([string[]] $Observed, [string[]] $Expected, [string] $Label)
    if (!$Expected.Count) { throw "${Label}: expected a nonempty case set" }
    if (!$Observed.Count) { throw "${Label}: collected zero cases, expected $($Expected -join ', ')" }
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($name in $Observed) {
        if (!$seen.Add($name)) { throw "${Label}: duplicate case $name" }
    }
    $diff = @(Compare-Object -ReferenceObject $Expected -DifferenceObject $Observed -CaseSensitive)
    if ($diff.Count) {
        $details = ($diff | ForEach-Object { "$($_.InputObject) $($_.SideIndicator)" }) -join ', '
        throw "${Label}: case set differs (<= expected, => observed): $details"
    }
}

function Assert-IntegrationListing {
    param([string[]] $Lines, [string[]] $Expected)
    $names = @($Lines | ForEach-Object { if ($_ -cmatch '^(.+): test$') { $Matches[1] } })
    $last = @($Lines | Where-Object { $_ -match '\S' } | Select-Object -Last 1)
    $summaries = @($Lines | Where-Object { $_ -cmatch '^\d+ tests?, \d+ benchmarks?$' })
    Assert-TestNames $names $Expected 'Integration listing'
    if ($summaries.Count -ne 1 -or $last[0] -cnotmatch '^(\d+) tests?, 0 benchmarks?$' -or
        [int]$Matches[1] -ne $names.Count) {
        throw "Expected one final listing with $($Expected.Count) tests and zero benchmarks. Last line: $last"
    }
}

function Assert-RustTestResult {
    param([string[]] $Lines, [string[]] $Passed, [string[]] $Ignored = @(), [int] $Filtered = -1)
    $passNames = [Collections.Generic.List[string]]::new()
    $ignoreNames = [Collections.Generic.List[string]]::new()
    $summaries = @($Lines | Where-Object { $_ -cmatch '^test result:' })
    $last = @($Lines | Where-Object { $_ -match '\S' } | Select-Object -Last 1)
    foreach ($line in $Lines) {
        if ($line -match '^\s*(?:skipping\b|skipped:|bind skipped:|error(?:\[.*\])?:)|Socket bind unavailable|sandbox bind skip|NACRE_TEST_ALLOW_BIND_SKIP=1|"status"\s*:\s*"skip"') {
            throw "Unexpected test diagnostic: $line"
        }
        if ($line -cnotmatch '^test (\S+) \.\.\. (.+)$') { continue }
        $name, $outcome = $Matches[1], $Matches[2]
        if ($outcome -ceq 'ok') { $passNames.Add($name) }
        elseif ($outcome -cmatch '^ignored(?:, .+)?$') { $ignoreNames.Add($name) }
        else { throw "Unexpected result for ${name}: $outcome" }
    }
    Assert-TestNames ($passNames.ToArray()) $Passed 'Passing tests'
    if ($Ignored.Count) { Assert-TestNames ($ignoreNames.ToArray()) $Ignored 'Ignored tests' }
    elseif ($ignoreNames.Count) { throw "Unexpected ignored tests: $($ignoreNames -join ', ')" }
    if ($summaries.Count -ne 1 -or $last[0] -cnotmatch '^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; 0 measured; (\d+) filtered out; finished in [\d.]+s$' -or
        [int]$Matches[1] -ne $Passed.Count -or [int]$Matches[2] -ne $Ignored.Count -or
        ($Filtered -ge 0 -and [int]$Matches[3] -ne $Filtered)) {
        $filterDetail = if ($Filtered -ge 0) { " and $Filtered filtered out" } else { '' }
        throw "Expected one final result with $($Passed.Count) passes, $($Ignored.Count) ignores$filterDetail. Last line: $last"
    }
}

function Invoke-FocusedTest {
    param([string[]] $CargoArgs, [string] $Case)
    Invoke-CargoTest $CargoArgs @($Case, '--exact', '--test-threads=1', '--show-output') |
        Tee-Object -Variable lines
    Assert-RustTestResult $lines @($Case)
}

function Invoke-RustCapture {
    param([string] $Mode, [string] $RequiredLine)
    Invoke-Tool $script:basePython @('-B', $verifier, '--capture-cargo', $Mode, '--target', $Target) |
        Tee-Object -Variable lines
    if (!($lines -cmatch $RequiredLine)) { throw "$Mode collected zero required Rust tests" }
}

function Get-LocalVolume {
    param([string] $Path)
    $driveRoot = [IO.Path]::GetPathRoot($Path)
    if ($driveRoot -notmatch '^[A-Za-z]:\\$') { throw "Expected a local drive for $Path" }
    $volume = Get-Volume -FilePath $Path
    if ($volume.DriveType -ne 'Fixed') { throw "Expected a fixed local volume for $Path" }
    "volume=$($volume.DriveLetter): filesystem=$($volume.FileSystem) freeBytes=$($volume.SizeRemaining)" | Write-Host
    return $volume
}

function Initialize-Paths {
    if (!$IsWindows) { throw 'Native setup requires Windows' }
    $osArch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    $processArch = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()
    "revision=$revision image=$env:ImageVersion runner=$runner target=$Target PowerShell=$($PSVersionTable.PSVersion)"
    "OS architecture=$osArch PowerShell architecture=$processArch"
    if ($osArch -ne $arch -or $processArch -ne $arch) {
        throw "Expected native $arch OS and PowerShell, observed $osArch and $processArch"
    }
    $longPaths = Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' LongPathsEnabled -ErrorAction SilentlyContinue
    "LongPathsEnabled=$longPaths"
    if ($longPaths -ne 1) { throw 'Native setup requires Windows LongPathsEnabled=1' }
    $checkoutVolume = Get-LocalVolume (Join-Path $root 'Cargo.toml')
    if ($checkoutVolume.FileSystem -notin @('NTFS', 'ReFS')) {
        throw "Checkout filesystem requires qualification: $($checkoutVolume.FileSystem)"
    }
    $base = if ($scratchParent) { $scratchParent } else { $env:LOCALAPPDATA }
    $base = [IO.Path]::GetFullPath($base)
    if ([IO.Path]::GetPathRoot($base) -notmatch '^[A-Za-z]:\\$') { throw "Expected a local scratch drive for $base" }
    $path = Join-Path $base ('nacre-ci-' + [Guid]::NewGuid().ToString('N'))
    if (Test-Path -LiteralPath $path) { throw "Scratch path already exists at $path" }
    $script:work = $path
    $null = New-FixtureDirectory $work ([Security.Principal.WindowsIdentity]::GetCurrent().User)
    $volumeProbe = Join-Path $work 'volume-probe.txt'
    'volume probe' | Set-Content -LiteralPath $volumeProbe
    $scratchVolume = Get-LocalVolume $volumeProbe
    if ($scratchVolume.FileSystem -ne 'NTFS') {
        throw "Set NACRE_TEST_NTFS_ROOT to a writable local NTFS directory. Observed $($scratchVolume.FileSystem) at $base."
    }
    $env:CARGO_TARGET_DIR = Join-Path $work 'target'
    $env:TEMP = Join-Path $work 'tmp'
    $env:TMP = $env:TEMP
    $env:npm_config_cache = Join-Path $work 'npm-cache'
    $env:NPM_CONFIG_USERCONFIG = Join-Path $work 'npmrc'
    $null = New-Item -ItemType File -Path $env:NPM_CONFIG_USERCONFIG
    $null = New-Item -ItemType Directory -Path $env:TEMP
    "Scratch and Cargo target volume verified as NTFS at $base"
}

function Initialize-VisualStudio {
    Invoke-Tool $script:basePython @('-B', $verifier, '--check-compiler-env')
    $finder = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio/Installer/vswhere.exe'
    $sdk = Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' KitsRoot10
    $instances = @(Invoke-Tool $finder @('-products', '*', '-property', 'installationPath'))
    $hostArch = if ($arch -eq 'x64') { 'Hostx64' } else { 'HostARM64' }
    foreach ($vs in $instances) {
        $versionFile = Join-Path $vs 'VC/Auxiliary/Build/Microsoft.VCToolsVersion.default.txt'
        if (!(Test-Path -LiteralPath $versionFile)) { continue }
        $version = (Get-Content -LiteralPath $versionFile -Raw).Trim()
        $candidate = Join-Path $vs "VC/Tools/MSVC/$version"
        if ((Test-Path -LiteralPath "$candidate/bin/$hostArch/$arch/cl.exe") -and
            (Test-Path -LiteralPath "$candidate/lib/$arch/vcruntime.lib")) {
            $vc = $candidate
            break
        }
    }
    if (!$vc) { throw "No Visual Studio instance with $hostArch/$arch tools and matching CRT" }
    $sdkBin = Join-Path $sdk "bin/$sdkVersion/$arch"
    $includes = @("$vc/include", "$sdk/Include/$sdkVersion/ucrt", "$sdk/Include/$sdkVersion/shared",
        "$sdk/Include/$sdkVersion/um", "$sdk/Include/$sdkVersion/winrt")
    $libraries = @("$vc/lib/$arch", "$sdk/Lib/$sdkVersion/ucrt/$arch", "$sdk/Lib/$sdkVersion/um/$arch")
    foreach ($path in ($includes + $libraries + $sdkBin)) {
        if (!(Test-Path -LiteralPath $path -PathType Container)) { throw "Missing MSVC/SDK directory $path" }
    }
    "Visual Studio=$vs MSVC=$version SDK=$sdkVersion"
    $env:VCToolsInstallDir = "$vc\"
    $env:WindowsSdkDir = $sdk
    $env:WindowsSDKVersion = "$sdkVersion\"
    $env:INCLUDE = $includes -join ';'
    $env:LIB = $libraries -join ';'
    $env:VSCMD_ARG_HOST_ARCH = $arch
    $env:VSCMD_ARG_TGT_ARCH = $arch
    $env:CMAKE_GENERATOR = 'Ninja'
    $vsCmake = Join-Path $vs 'Common7/IDE/CommonExtensions/Microsoft/CMake'
    $toolDirs = @("$vc/bin/$hostArch/$arch", $sdkBin, "$vs/VC/Tools/Llvm/$arch/bin",
        "$vs/VC/Tools/Llvm/bin", "$vsCmake/CMake/bin", "$vsCmake/Ninja")
    $env:PATH = (($toolDirs | Where-Object { Test-Path -LiteralPath $_ }) -join ';') + ";$env:PATH"
    if ($arch -eq 'x64' -and !(Get-Command nasm.exe -CommandType Application -ErrorAction SilentlyContinue)) {
        $zip = Join-Path $work 'nasm-2.16.01-win64.zip'
        $hash = '029eed31faf0d2c5f95783294432cbea6c15bf633430f254bb3c1f195c67ca3a'
        Invoke-WebRequest 'https://www.nasm.us/pub/nasm/releasebuilds/2.16.01/win64/nasm-2.16.01-win64.zip' -OutFile $zip
        $observed = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        if ($observed -ne $hash) { throw "NASM SHA-256 expected $hash, observed $observed" }
        Expand-Archive -LiteralPath $zip -DestinationPath $work
        $nasm = @(Get-ChildItem "$work/nasm-2.16.01" -Filter 'nasm.exe' -File -Recurse)
        if ($nasm.Count -ne 1) { throw 'Expected one nasm.exe in the pinned NASM archive' }
        $env:PATH = "$($nasm[0].DirectoryName);$env:PATH"
    }
    $commands = @('cl.exe', 'link.exe', 'lib.exe', 'dumpbin.exe', 'rc.exe', 'mt.exe',
        'clang.exe', 'clang-cl.exe', 'cmake.exe', 'ninja.exe')
    if ($arch -eq 'x64') { $commands += @('nasm.exe', 'ml64.exe') }
    $executables = @{}
    foreach ($command in $commands) {
        # The first match on PATH is the toolset the developer environment put first; a second install must not be joined in.
        $info = Get-Command $command -CommandType Application -TotalCount 1
        $executables[$command] = $info.Source
        "$command $($info.Source) $($info.Version)"
    }
    $clang = $executables['clang.exe']
    $clangCl = $executables['clang-cl.exe']
    $link = $executables['link.exe']
    $lib = $executables['lib.exe']
    $dumpbin = $executables['dumpbin.exe']
    $clangInfo = Invoke-Tool $clang @('--version')
    $clangClInfo = Invoke-Tool $clangCl @('--version')
    $clangInfo
    $clangClInfo
    $versionPattern = 'clang version ([0-9]+\.[0-9]+\.[0-9]+)'
    $clangVersion = [regex]::Match(($clangInfo -join "`n"), $versionPattern).Groups[1].Value
    $clangClVersion = [regex]::Match(($clangClInfo -join "`n"), $versionPattern).Groups[1].Value
    if (!$clangVersion -or $clangVersion -ne $clangClVersion) {
        throw "Select matching native LLVM releases. clang=$clangVersion clang-cl=$clangClVersion"
    }

    $env:CC = $clangCl
    $env:CXX = $clangCl
    $env:AR = $lib
    $key = $Target.Replace('-', '_')
    foreach ($suffix in @($Target, $key)) {
        [Environment]::SetEnvironmentVariable("CC_$suffix", $clangCl)
        [Environment]::SetEnvironmentVariable("CXX_$suffix", $clangCl)
        [Environment]::SetEnvironmentVariable("AR_$suffix", $lib)
    }
    [Environment]::SetEnvironmentVariable("AWS_LC_SYS_CMAKE_BUILDER_$key", '1')
    $script:selectedClangCl = $clangCl
    "AWS-LC selected compiler: $clangCl"
    [Environment]::SetEnvironmentVariable("CARGO_TARGET_$($key.ToUpperInvariant())_LINKER", $link)
    Invoke-Tool cmake.exe @('--version')
    Invoke-Tool ninja.exe @('--version')
    if ($arch -eq 'x64') { Invoke-Tool nasm.exe @('-v') }

    @'
#include <windows.h>
#ifndef _DLL
#error Expected the dynamic CRT
#endif
__declspec(dllexport) unsigned long nacre_ci_probe(void) { return GetCurrentProcessId(); }
'@ | Set-Content -Encoding ascii "$work/probe.c"
    @'
#include <windows.h>
#include <vector>
#ifndef _DLL
#error Expected the dynamic CRT
#endif
size_t nacre_ci_cpp_probe(void) { return std::vector<DWORD>{GetCurrentProcessId()}.size(); }
'@ | Set-Content -Encoding ascii "$work/probe.cpp"
    foreach ($source in @('probe.c', 'probe.cpp')) {
        $object = "$work/$source.obj"
        Invoke-Tool $clangCl @("--target=$Target", '/nologo', '/MD', '/EHsc', '/c', "$work/$source", "/Fo$object")
        Invoke-Tool $dumpbin @('/headers', '/directives', $object)
        Invoke-Tool $script:basePython @('-B', $verifier, '--machine', $object, '--target', $Target)
    }
    # /noentry bypasses the CRT startup object, so name the dynamic CRT imports explicitly.
    Invoke-Tool $link @('/nologo', '/dll', '/noentry', "/out:$work/probe.dll",
        "$work/probe.c.obj", "$work/probe.cpp.obj", 'kernel32.lib', 'vcruntime.lib', 'ucrt.lib')
    Invoke-Tool $script:basePython @('-B', $verifier, '--machine', "$work/probe.dll", '--target', $Target)

    'int nacre_ci_probe(void) { return 0; }' | Set-Content -Encoding ascii "$work/wrong.c"
    Invoke-Tool $clang @("--target=$otherTarget", '-c', "$work/wrong.c", '-o', "$work/wrong.obj")
    Invoke-Tool $dumpbin @('/headers', "$work/wrong.obj")
    Invoke-Tool $script:basePython @('-B', $verifier, '--machine', "$work/wrong.obj", '--target', $otherTarget)
    $output = & $script:basePython -B $verifier --machine "$work/wrong.obj" --target $Target 2>&1
    $code = $LASTEXITCODE
    "$output"
    if ($code -ne 1 -or "$output" -notmatch 'expected COFF machine 0x[0-9A-F]+, observed 0x[0-9A-F]+') {
        throw 'Opposite-machine object did not produce the expected refusal'
    }
}

function Initialize-Python {
    $platform = if ($arch -eq 'x64') { 'win-amd64' } else { 'win-arm64' }
    Invoke-Tool $script:basePython @('-c', "import sys,sysconfig; print(sys.version,sysconfig.get_platform()); sys.exit(sys.version_info[:3] != (3,13,17) or sysconfig.get_platform() != '$platform')")
    Invoke-Tool $script:basePython @('-m', 'venv', "$work/venv")
    $env:PATH = "$work/venv/Scripts;$env:PATH"
    $env:NACRE_TEST_PYTHON = Join-Path $work 'venv/Scripts/python.exe'
    Invoke-Tool $env:NACRE_TEST_PYTHON @('-m', 'pip', '--disable-pip-version-check', 'install',
        '--require-hashes', '--no-deps', '-r', 'ci/requirements-ci.txt')
    Invoke-Tool $env:NACRE_TEST_PYTHON @('-m', 'pip', 'check')
    Invoke-Tool $env:NACRE_TEST_PYTHON @('-c', 'import blake3,dilithium_py,cryptography; print("Python reference imports passed")')
}

function Initialize-Sidecar {
    # The Rust supervisors resolve sidecar entry points under this checkout.
    # npm ci removes existing modules, so require a fresh checkout for this run.
    if (!$UseProvisionedSidecar -and (Test-Path 'sidecar/node_modules')) {
        throw 'Use an isolated checkout without sidecar/node_modules, or use -UseProvisionedSidecar with the locked modules'
    }
    $stem = "node-v22.24.0-win-$arch"
    $hashes = @{
        arm64 = '05f458a6f16a9f035b1ee8e007416892b081fc3e3ce89f8f60feba99a8efae61'
        x64 = '4263b6f719b291ceec663d4416100e745429f3981e76eb97d362409e635e3366'
    }
    $zip = Join-Path $work "$stem.zip"
    Invoke-WebRequest "https://nodejs.org/dist/v22.24.0/$stem.zip" -OutFile $zip
    $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    if ($actual -ne $hashes[$arch]) { throw "Node SHA-256 expected $($hashes[$arch]), observed $actual" }
    Expand-Archive -LiteralPath $zip -DestinationPath $work
    $env:PATH = "$work/$stem;$env:PATH"
    $nodeArch = Invoke-Tool node.exe @('-p', 'process.arch')
    "Node architecture=$nodeArch"
    if ($nodeArch -ne $arch) { throw "Expected Node $arch, observed $nodeArch" }
    Invoke-Tool node.exe @('--version')
    Invoke-Tool npm.cmd @('--version')
    if (!$UseProvisionedSidecar) {
        $fixtureState.SidecarModules = Join-Path $root 'sidecar/node_modules'
        Invoke-Tool npm.cmd @('--prefix', 'sidecar', 'ci', '--include=optional')
    }
    Invoke-Tool git @('diff', '--exit-code', 'HEAD', '--', 'sidecar/package-lock.json')
    $env:NACRE_TEST_BARE = (Resolve-Path "sidecar/node_modules/bare-runtime-win32-$arch/bin/bare.exe").Path
    Invoke-Tool $script:basePython @('-B', $verifier, '--machine', $env:NACRE_TEST_BARE, '--target', $Target)
    Invoke-Tool $env:NACRE_TEST_BARE @('--version')

    $package = Join-Path $work 'sidecar-package'
    $null = New-Item -ItemType Directory -Path $package
    $bundle = 'sidecar/main.js', 'sidecar/package.json', 'sidecar/src', 'sidecar/vendor', 'sidecar/test',
        'sidecar/node_modules'
    Copy-Item -LiteralPath $bundle -Destination $package -Recurse
    Copy-Item -LiteralPath $env:NACRE_TEST_BARE -Destination (Join-Path $package 'bare.exe')
    $env:NACRE_TEST_SIDECAR_PACKAGE = $package
}

function Invoke-RemotePipeTest {
    if (!$RemoteObserver) { throw 'Open gate for NACRE_TEST_PIPE_EXCHANGE: pass -RemoteObserver and connect the second Windows host' }
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent()
    $fixtureState.Share = 'nacre-' + [Guid]::NewGuid().ToString('N')
    $null = New-SmbShare -Name $fixtureState.Share -Path $env:NACRE_TEST_PIPE_EXCHANGE -ChangeAccess $owner.Name
    $unc = "\\$env:COMPUTERNAME\$($fixtureState.Share)"
    "On the second host, authenticate to $unc as $($owner.Name), then run:"
    "pwsh -NoProfile -File ci/windows-fixtures.ps1 -Observer Remote -Exchange '$unc' -Server '$env:COMPUTERNAME'"
    $ready = Wait-FixtureMarker (Join-Path $env:NACRE_TEST_PIPE_EXCHANGE 'remote.ready') 300
    $peer = ($ready -split ' ', 2)[1]
    if (!$peer -or $peer -eq $env:COMPUTERNAME) { throw 'Expected a separate Windows observer host' }
    Invoke-RustCapture 'remote-pipe' '^test win_pipe_remote_rejection_with_same_owner_control \.\.\. ok$'
}

Push-Location -LiteralPath $root
try {
    $env:CARGO_TERM_COLOR = 'never'
    $env:CARGO_BUILD_TARGET = $Target
    $env:NACRE_TEST_ALLOW_BIND_SKIP = '0'
    $env:PYTHONUTF8 = '1'
    foreach ($name in $fixtureNames + $childInputs) { [Environment]::SetEnvironmentVariable($name, $null) }
    Remove-Item Env:RUST_TEST_NOCAPTURE -ErrorAction SilentlyContinue

    Invoke-Step inputs {
        $script:basePython = if ($env:pythonLocation) { Join-Path $env:pythonLocation 'python.exe' } else { (Get-Command python.exe -CommandType Application | Select-Object -First 1).Source }
        if (-not (Test-Path -LiteralPath $script:basePython -PathType Leaf)) { throw "Base Python not found at '$script:basePython'." }
        $helpers = New-Item -ItemType Directory -Path (Join-Path $results 'audit-helpers')
        Copy-Item -LiteralPath $verifier, $loaderAudit, $fixtureScript, $suiteManifest, (Join-Path $PSScriptRoot 'windows.ps1') -Destination $helpers.FullName
        Initialize-Paths
        Invoke-Tool $script:basePython @('--version')
        Invoke-Tool $script:basePython @('-B', $verifier, '--raw-pins')
        Invoke-Tool $script:basePython @('-B', $verifier, '--self-test')
    }
    Invoke-Step tokenizer-inputs {
        $env:NACRE_TEXT_TOKENIZER_DIR = Join-Path $root '.local/inputs/tokenizer'
        Invoke-Tool $script:basePython @('-B', $verifier, '--tokenizer-inputs', $env:NACRE_TEXT_TOKENIZER_DIR, '--fetch')
        $env:NACRE_TOKENIZER_JSON = Join-Path $env:NACRE_TEXT_TOKENIZER_DIR 'tokenizer.json'
        # Some reference readers resolve tokenizer 0 relative to the virtual environment's parent.
        $stagedTokenizer = Join-Path $work '.local/inputs/tokenizer'
        $null = [IO.Directory]::CreateDirectory($stagedTokenizer)
        foreach ($name in @('tokenizer.json', 'tokenizer_config.json', 'chat_template.jinja')) {
            Copy-Item -LiteralPath (Join-Path $env:NACRE_TEXT_TOKENIZER_DIR $name) -Destination $stagedTokenizer
        }
        Copy-Item -LiteralPath (Join-Path $root '.local/inputs/ZAI-LICENSE') -Destination (Split-Path -Parent $stagedTokenizer)
        Invoke-Tool $script:basePython @('-B', $verifier, '--tokenizer-inputs', $stagedTokenizer)
    } @('inputs')
    Invoke-Step rust-setup {
        Invoke-Tool rustup @('toolchain', 'install', '1.99.1', '--profile', 'minimal', '--component', 'rustfmt', '--component', 'clippy')
        Invoke-Tool rustup @('target', 'add', '--toolchain', '1.99.1', 'x86_64-pc-windows-msvc', 'aarch64-pc-windows-msvc')
        Invoke-Tool rustup @('target', 'list', '--installed', '--toolchain', '1.99.1')
        $env:RUSTUP_TOOLCHAIN = '1.99.1'
        $rustInfo = Invoke-Tool rustc @('-vV')
        $rustInfo
        if ($rustInfo -notcontains "host: $Target") { throw "Expected rustc host: $Target" }
        Invoke-Tool cargo @('-V')
        Invoke-Tool rustc @('--print', 'cfg', '--target', $Target)
    } @('inputs')
    Invoke-Step toolchain { Initialize-VisualStudio } @('inputs')
    Invoke-Step python-setup {
        try { Initialize-Python } catch { throw "Open gate for NACRE_TEST_PYTHON: $_" }
    } @('inputs')
    Invoke-Step sidecar-setup {
        try { Initialize-Sidecar } catch { throw "Open gate for NACRE_TEST_BARE: $_" }
    } @('inputs')
    Invoke-Step fetch {
        $env:CARGO_NET_OFFLINE = 'false'
        Invoke-Tool cargo @('fetch', '--locked')
    } @('rust-setup')
    $env:CARGO_NET_OFFLINE = 'true'
    $rustBuild = @('inputs', 'rust-setup', 'toolchain', 'fetch')
    $workspace = @('--locked', '--workspace', '--target', $Target)
    Invoke-Step test-list {
        Invoke-Tool $script:basePython @('-B', $verifier, '--rust-metadata', (Join-Path $results 'rust-doctests.json'))
        Invoke-RustCapture 'test-list' ': test$'
    } $rustBuild
    Invoke-Step ignored-list {
        Invoke-RustCapture 'ignored-list' ': test$'
    } $rustBuild
    Invoke-Step format {
        $caseFiles = @(Get-ChildItem 'crates/nacre/tests/cases/*.rs' -File)
        if ($caseFiles.Count -eq 0) { throw 'Expected a nonempty interface case set' }
        "Discovered $($caseFiles.Count) interface case files"
        Invoke-Tool cargo @('fmt', '--all', '--check')
        foreach ($file in $caseFiles) {
            Invoke-Tool rustfmt @('--edition', '2024', '--check', $file.FullName)
        }
    } @('rust-setup')
    Invoke-Step clippy { Invoke-Tool cargo (@('clippy') + $workspace + @('--all-targets', '--', '-D', 'warnings')) } $rustBuild
    Invoke-Step build {
        Invoke-Tool cargo (@('build') + $workspace)
        Invoke-Tool $script:basePython @('-B', $verifier, '--machine',
            "$env:CARGO_TARGET_DIR/$Target/debug/nacre.exe", '--target', $Target)
        Invoke-Tool $script:basePython @('-B', $verifier, '--aws-lc-cmake',
            "$env:CARGO_TARGET_DIR/$Target/debug/build", '--compiler', $script:selectedClangCl,
            '--output', (Join-Path $results 'aws-lc-cmake.log'))
    } $rustBuild
    Invoke-Step test-build { Invoke-Tool cargo (@('build') + $workspace + @('--tests')) } $rustBuild
    Invoke-Step randomx-dll {
        $env:NACRE_RANDOMX_LIB = (Resolve-Path "$env:CARGO_TARGET_DIR/$Target/debug/nacre_randomx.dll").Path
        Invoke-Tool dumpbin.exe @('/headers', $env:NACRE_RANDOMX_LIB)
        Invoke-Tool $script:basePython @('-B', $verifier, '--machine', $env:NACRE_RANDOMX_LIB, '--target', $Target)
    } @('build')
    Invoke-Step traces {
        Invoke-Tool $env:NACRE_TEST_PYTHON @('-B', 'reference/py/make_traces.py', '--check')
    } @('randomx-dll', 'python-setup')
    Invoke-Step python-tests {
        $output = Join-Path $results 'python-output.log'
        # unittest writes outcomes to stderr. Append child stdout after the result lines.
        $capture = @'
import shutil
import subprocess
import sys
import tempfile

with tempfile.TemporaryFile() as child_stdout:
    status = subprocess.call(
        [sys.executable, '-B', '-m', 'unittest', 'discover', '-v', 'reference/py/tests'],
        stdout=child_stdout, stderr=sys.stdout,
    )
    child_stdout.seek(0)
    shutil.copyfileobj(child_stdout, sys.stdout.buffer)
sys.exit(status)
'@
        Invoke-Tool $env:NACRE_TEST_PYTHON @('-B', '-c', $capture) | Tee-Object -FilePath $output
        Invoke-Tool $script:basePython @('-B', $verifier, '--python-tests', $output) | Out-Null
    } @('randomx-dll', 'python-setup', 'tokenizer-inputs')
    Invoke-Step fixture-setup {
        Initialize-WindowsFixtures $fixtureState $work $results $revision $Target
    } @('inputs', 'python-setup', 'sidecar-setup')
    Invoke-Step tests {
        Invoke-RustCapture 'tests' '^test \S+ \.\.\. ok$'
    } ($rustBuild + @('tokenizer-inputs', 'fixture-setup'))
    Invoke-Step host-crash-child {
        Invoke-RustCapture 'host-crash-child' '^test win_guest_crash_replays_without_drop \.\.\. ok$'
    } ($rustBuild + @('fixture-setup', 'test-list'))
    Invoke-Step store-crash-child {
        Invoke-RustCapture 'store-crash-child' '^test disk::tests::reopen_after_every_install_and_rollback_io_boundary \.\.\. ok$'
    } ($rustBuild + @('fixture-setup', 'test-list'))
    Invoke-Step remote-pipe { Invoke-RemotePipeTest } ($rustBuild + @('fixture-setup', 'test-list'))
    Invoke-Step rust-evidence {
        Invoke-Tool $script:basePython @('-B', $verifier, '--rust-evidence', $results, '--require-store-aliases', '--target', $Target)
    } @('test-list', 'ignored-list')
    Invoke-Step owners {
        $binary = "$env:CARGO_TARGET_DIR/$Target/debug/nacre.exe"
        Invoke-Tool $binary @('interface', 'inventory', '--json') |
            Set-Content -Encoding utf8 (Join-Path $results 'owners.json')
        Get-Item -LiteralPath (Join-Path $results 'owners.json') | Select-Object -ExpandProperty Length
    } @('build')
    Invoke-Step shipping-cli {
        Invoke-FocusedTest @('-p', 'nacre', '--test', 'cli') 'shipping_cli_refuses_the_fixture_verifier'
    } ($rustBuild + @('fixture-setup'))
    Invoke-Step fixture-verifier {
        $shippingTargetDir = $env:CARGO_TARGET_DIR
        try {
            $env:CARGO_TARGET_DIR = Join-Path $work 'fixture-target'
            Invoke-FocusedTest @('-p', 'nacre', '--features', 'fixture-verifier', '--test', 'cli') 'fixture_verification_reports_completed_checks'
        } finally {
            $env:CARGO_TARGET_DIR = $shippingTargetDir
        }
    } ($rustBuild + @('fixture-setup'))
    Invoke-Step daemon-cli {
        Invoke-FocusedTest @('-p', 'nacre', '--test', 'cli') 'unavailable_daemon_uses_the_temporary_home'
    } ($rustBuild + @('fixture-setup'))
    Invoke-Step daemon {
        throw 'Open native daemon gate: the daemon and its named foreground CLI and authorized MCP startup tests are unavailable. The five Unix cases and two macOS additions run in unix-release.'
    } @('test-list')
    Invoke-Step bare-runtime {
        $output = Join-Path $results 'bare-runtime-output.log'
        Invoke-Tool $env:NACRE_TEST_BARE @('sidecar/test/runtime.test.js') *>&1 |
            ForEach-Object { "$_" } | Tee-Object -FilePath $output
        Invoke-Tool $script:basePython @('-B', $verifier, '--bare-runtime', $output) | Out-Null
    } @('sidecar-setup')
    Invoke-Step sidecar-machines {
        Invoke-Tool $script:basePython @('-B', $verifier, '--sidecar-machines', 'sidecar/node_modules', '--target', $Target)
    } @('sidecar-setup')
    Invoke-Step sidecar-tests {
        $output = Join-Path $results 'sidecar-output.log'
        Invoke-Tool npm.cmd @('--prefix', 'sidecar', 'test') *>&1 |
            ForEach-Object { "$_" } | Tee-Object -FilePath $output
        Invoke-Tool $script:basePython @('-B', $verifier, '--sidecar-tests', $output)
    } @('sidecar-setup', 'fixture-setup')
    Invoke-Step sidecar-fixtures {
        $output = Join-Path $results 'sidecar-fixtures-output.log'
        Invoke-Tool $env:NACRE_TEST_BARE @('sidecar/test/windows.test.js') *>&1 |
            ForEach-Object { "$_" } | Tee-Object -FilePath $output
        Invoke-Tool $script:basePython @('-B', $verifier, '--sidecar-fixtures', $output)
    } @('sidecar-setup', 'fixture-setup')
    Invoke-Step bare-loader {
        Invoke-Tool $script:basePython @('-B', $loaderAudit, 'Bare', $env:NACRE_TEST_BARE, $results)
    } @('sidecar-setup', 'fixture-setup')
    Invoke-Step node-loader {
        $node = (Get-Command node.exe -CommandType Application -TotalCount 1).Source
        Invoke-Tool $script:basePython @('-B', $loaderAudit, 'Node', $node, $results)
    } @('sidecar-setup', 'fixture-setup')
    Invoke-Step sidecar-loader {
        Invoke-Tool $script:basePython @('-B', $verifier, '--sidecar-loader', $results, '--target', $Target)
    } @('bare-loader', 'node-loader', 'sidecar-machines')
    $p2pHarness = @('-p', 'nacre-p2p', '--test', 'integration')
    Invoke-Step p2p-list {
        $manifest = Import-PowerShellDataFile -LiteralPath $suiteManifest
        $suite = @($manifest.Suites | Where-Object { $_.Package -ceq 'nacre-p2p' -and $_.Target -ceq 'integration' })
        if ($suite.Count -ne 1) { throw 'Expected one P2P integration suite in the fixture manifest' }
        $script:p2pOrdinary = @($suite[0].Expected | Where-Object { $_ -clike 'windows::*' })
        $script:p2pIgnored = @($suite[0].Expected | Where-Object { $_ -cnotlike 'windows::*' })
        if ($script:p2pOrdinary.Count -ne 4 -or $script:p2pIgnored.Count -ne 11) {
            throw "Expected 4 ordinary and 11 ignored P2P cases. Observed $($script:p2pOrdinary.Count) ordinary and $($script:p2pIgnored.Count) ignored."
        }
        Invoke-CargoTest $p2pHarness @('--list') | Tee-Object -Variable lines
        Assert-IntegrationListing $lines $suite[0].Expected
    } $rustBuild
    Invoke-Step p2p-ignored-list {
        Invoke-CargoTest $p2pHarness @('--ignored', '--list') | Tee-Object -Variable lines
        Assert-IntegrationListing $lines $script:p2pIgnored
    } @('p2p-list')
    Invoke-Step p2p-ordinary {
        Invoke-CargoTest $p2pHarness @('--test-threads=1', '--show-output') | Tee-Object -Variable lines
        Assert-RustTestResult $lines $script:p2pOrdinary $script:p2pIgnored -Filtered 0
    } @('fixture-setup', 'p2p-list', 'p2p-ignored-list')
    Invoke-Step p2p-integration {
        Invoke-CargoTest $p2pHarness @('--ignored', '--test-threads=1', '--show-output') |
            Tee-Object -FilePath (Join-Path $results 'integration-output.log') | Tee-Object -Variable lines
        # All listed tests outside the ignored listing are filtered by --ignored.
        Assert-RustTestResult $lines $script:p2pIgnored -Filtered $script:p2pOrdinary.Count
    } @('fixture-setup', 'p2p-list', 'p2p-ignored-list')
    $supervisor = [ordered]@{
        'p2p-supervisor-rollover' = 'win_supervisor_final_request_restarts'
        'p2p-supervisor-seed-pins' = 'win_supervisor_seed_boundaries_and_path_pins'
        'p2p-supervisor-cleanup' = 'win_supervisor_cleanup_deadline_holds_owner'
    }
    foreach ($phase in $supervisor.Keys) {
        Invoke-Step $phase {
            Invoke-FocusedTest @('-p', 'nacre-p2p', '--lib') "supervisor::windows::tests::$($supervisor[$phase])"
        } ($rustBuild + @('fixture-setup'))
    }
    foreach ($gate in @('ledger-cold-power', 'archive-cold-power')) {
        Invoke-Step $gate {
            if (!$ColdEvidence) { throw "Open gate: supply $gate.log via -ColdEvidence from the same revision and native target." }
            $log = Join-Path $ColdEvidence "$gate.log"
            if (!(Test-Path -LiteralPath $log -PathType Leaf)) { throw "Open gate: missing $log" }
            $destination = Join-Path $results "$gate-evidence.log"
            Copy-Item -LiteralPath $log -Destination $destination
            Invoke-Tool $script:basePython @('-B', $verifier, '--cold-evidence', $destination,
                '--target', $Target, '--revision', $revision)
        } @('inputs')
    }
} finally {
    try {
        Invoke-Step fixture-cleanup {
            try {
                $names = @([Environment]::GetEnvironmentVariables().Keys) + @($originalEnvironment.Keys)
                foreach ($name in ($names | Select-Object -Unique)) {
                    [Environment]::SetEnvironmentVariable($name, $originalEnvironment[$name])
                }
            } finally {
                Remove-WindowsFixtures $fixtureState $work
            }
        }
    } finally {
        Pop-Location
    }
}
$steps['tree'] = 0
try {
    $afterRevision = Write-CheckoutRevision 'revision-after.log'
    Assert-CleanCheckout 'tree.log'
    if ($afterRevision -cne $revision) {
        throw "revision_changed: Expected HEAD $revision. See revision-after.log."
    }
} catch {
    $steps['tree'] = 1
    "$_" | Tee-Object -FilePath (Join-Path $results 'tree-error.log') | Write-Host
}
Save-Result
if ($script:basePython -and (Test-Path -LiteralPath $verifier -PathType Leaf)) {
    Invoke-Tool $script:basePython @('-B', $verifier, '--junit', $results)
}
foreach ($step in $steps.Keys) {
    if ($steps[$step] -eq 0) { continue }
    $logName = if ($step -eq 'tree') { 'tree-error.log' } else { "$step.log" }
    $diagnostic = Get-Content -LiteralPath (Join-Path $results $logName) -Tail 1
    Write-Host "Open gate $step ($($steps[$step])). $diagnostic See $step.log."
}
Write-Host "Native evidence: $results"
if (@($steps.Values | Where-Object { $_ -ne 0 }).Count -ne 0) { exit 1 }
