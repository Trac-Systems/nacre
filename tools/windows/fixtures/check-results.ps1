#Requires -Version 7.0
param([string] $ProbeInterruptedBroker)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version 3

function Find-FixtureAutomaticVariableWrite {
    param([Management.Automation.Language.Ast] $Tree)
    $nodes = $Tree.FindAll({
        param($node)
        $node -is [Management.Automation.Language.AssignmentStatementAst] -or
            $node -is [Management.Automation.Language.ParameterAst] -or
            $node -is [Management.Automation.Language.ForEachStatementAst] -or
            ($node -is [Management.Automation.Language.UnaryExpressionAst] -and
                $node.TokenKind -in @('PlusPlus', 'MinusMinus', 'PostfixPlusPlus', 'PostfixMinusMinus'))
    }, $true)
    foreach ($node in $nodes) {
        $target = switch ($node) {
            { $_ -is [Management.Automation.Language.AssignmentStatementAst] } { $_.Left; break }
            { $_ -is [Management.Automation.Language.ParameterAst] } { $_.Name; break }
            { $_ -is [Management.Automation.Language.ForEachStatementAst] } { $_.Variable; break }
            default { $_.Child }
        }
        $targets = [Collections.Generic.Stack[object]]::new()
        $targets.Push($target)
        while ($targets.Count) {
            $element = $targets.Pop()
            if ($element -is [Management.Automation.Language.ConvertExpressionAst]) {
                $targets.Push($element.Child)
            } elseif ($element -is [Management.Automation.Language.ArrayLiteralAst]) {
                foreach ($item in $element.Elements) { $targets.Push($item) }
            } elseif ($element -is [Management.Automation.Language.IndexExpressionAst]) {
                $targets.Push($element.Target)
            } elseif ($element -is [Management.Automation.Language.VariableExpressionAst] -and
                ($element.VariablePath.UserPath -replace '^(global|local|script|private|variable):', '') -in
                    @('profile', 'input', 'args', 'host', 'error', 'matches', 'event', 'sender', 'this', '_', 'PSItem')) {
                $element.Extent
            }
        }
    }
}

$ciScript = Join-Path $PSScriptRoot '../../../ci/windows-fixtures.ps1'
$scripts = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File -Recurse)
foreach ($scriptFile in $scripts.FullName + @($ciScript)) {
    $parseErrors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile($scriptFile, [ref]$null, [ref]$parseErrors)
    if ($parseErrors) { throw "Parse errors in '$scriptFile'. $parseErrors" }
    $writes = @(Find-FixtureAutomaticVariableWrite $tree)
    if ($writes.Count) {
        throw "Automatic variable write in '$scriptFile'. $($writes | ForEach-Object { "line $($_.StartLineNumber) $($_.Text)" })"
    }
}
$negativeSource = 'param($PROFILE); foreach ($script:args in 1) { [int]$matches = 2; $x, $_ = 1, 2 }; $value = $Error[0]'
$negativeTree = [Management.Automation.Language.Parser]::ParseInput($negativeSource, [ref]$null, [ref]$null)
if (@(Find-FixtureAutomaticVariableWrite $negativeTree).Count -ne 4) {
    throw 'Automatic variable check missed an assignment or rejected a read.'
}

. $ciScript
. (Join-Path $PSScriptRoot 'run.ps1')
. (Join-Path $PSScriptRoot 'provision.ps1')
. (Join-Path $PSScriptRoot 'legacy-cleanup.ps1')
$script:observerProcesses = @{}

& {
    $scratch = Join-Path ([IO.Path]::GetTempPath()) ("Nacre observer's " + [Guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($scratch)
    try {
        $stagedScript = Join-Path $scratch 'observer.ps1'
        [IO.File]::Copy((Join-Path $PSScriptRoot 'observer.ps1'), $stagedScript)
        [IO.File]::Copy($ciScript, (Join-Path $scratch 'windows-fixtures.ps1'))
        $configPath = Join-Path $scratch 'missing-config.json'
        $diagnostic = Join-Path $scratch 'observer.error'
        $pwsh = (Get-Process -Id $PID).Path
        & $pwsh -NoLogo -NoProfile -NonInteractive -File $stagedScript -Configuration $configPath -FailurePath $diagnostic
        if ($LASTEXITCODE -ne 1) { throw "Missing observer configuration exited $LASTEXITCODE." }
        $receipt = [IO.File]::ReadAllText($diagnostic)
        if (!$receipt.Contains("Read observer configuration '$configPath'") -or $receipt -notmatch 'HRESULT 0x80070002') {
            throw "Observer bootstrap failure did not retain operation, path and code. $receipt"
        }
        try {
            $null = Wait-FixtureMarker (Join-Path $scratch 'started') 0 $diagnostic
            throw 'Controller ignored the observer startup failure.'
        } catch { if ($_.Exception.Message -cne $receipt) { throw } }
    } finally { [IO.Directory]::Delete($scratch, $true) }
}

& {
    $leaf = 'agent-0123456789abcdef0123456789abcdef.vhdx'
    $legacy = @{ version = 1; images = @($leaf, 'other.vhdx', 'foreign.vhdx', "../$leaf") }
    if (!(Test-AgentFixtureLegacyImageName $leaf $legacy) -or !(Test-AgentFixtureLegacyImageName 'other.vhdx' $legacy) -or
        (Test-AgentFixtureLegacyImageName 'foreign.vhdx' $legacy) -or (Test-AgentFixtureLegacyImageName "../$leaf" $legacy) -or
        (Test-AgentFixtureLegacyImageName 'main.vhdx' $legacy) -or
        (Test-AgentFixtureLegacyImageName $leaf @{ version = 2; images = @($leaf) })) {
        throw 'Legacy image selection escaped recorded, generated version-1 names.'
    }
}

$pass = 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 8 filtered out; finished in 0.02s'
$empty = 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 9 filtered out; finished in 0.00s'
$failed = 'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 8 filtered out; finished in 0.02s'
$nested = "running 1 test`r`ntest parent ... running 1 test`r`ntest child ... ok`r`n$pass`r`nok`r`n"
foreach ($case in @(
    @{ text = "test parent ... ok`n$pass`n"; exit = 0; expected = $true }
    @{ text = "$nested$pass`r`n"; exit = 0; expected = $true }
    @{ text = "$nested$failed`r`n"; exit = 101; expected = $false }
    @{ text = "$nested$empty`r`n"; exit = 0; expected = $false }
    @{ text = $empty; exit = 0; expected = $false }
    @{ text = $nested; exit = 0; expected = $false }
    @{ text = $pass; exit = 101; expected = $false }
    @{ text = $pass.Replace('1 passed', '2 passed'); exit = 0; expected = $false }
)) {
    if ((Test-AgentFixtureExactPass $case) -ne $case.expected) {
        throw "Unexpected fixture result for exit $($case.exit) and output $($case.text)"
    }
}

& {
    $observerSid = 'S-1-5-21-1-2-3-1000'
    $packageSid = 'S-1-15-2-1-2-3-4-5-6-7'
    $capability = 'S-1-15-3-1024-1-2-3-4-5-6-7-8'
    $secondCapability = 'S-1-15-3-1024-8-7-6-5-4-3-2-1'
    $observations = "Observer SID $observerSid, package SID $packageSid, worker 'X:\view\probe.exe' (PID 42) exited 0 after suspended access checks.`r`n" +
        "Non-interactive window station 'Service-0x0-123$'; inherited worker desktop 'Service-0x0-123$\Default'.`r`n" +
        "Suspended worker job has kill on close, active process limit 1 and no breakaway.`r`n" +
        "Ordinary launch child-process policy attribute: False.`r`n" +
        "for ancestor traverse,`r`nfor output add file,`r`n" +
        "CreateFileW 'X:\view\input\token' for input write, mask 0x00000002, package SID ${packageSid}: expected denial (Win32 5).`r`n" +
        "CreateFileW 'X:\view\input\token' for input execute, mask 0x00000020, package SID ${packageSid}: expected denial (Win32 5).`r`n" +
        "CreateFileW 'X:\view\output' for output delete child, mask 0x00000040, package SID ${packageSid}: expected denial (Win32 5).`r`n" +
        "Read receipt owner, group and protected DACL for 'X:\view\output\receipt' using FILE_GENERIC_READ. " +
        "SDDL O:${observerSid}G:${observerSid}D:P(A;;FR;;;$observerSid)`r`n" +
        "Receipt mandatory label SDDL S:(ML;ID;NW;;;LW)`r`n" +
        "Before broker grant, CreateFileW for fixture security descriptor 'X:\view\output\receipt' (mask 0x00020000) failed with Win32 5.`r`n" +
        "Broker verified the exact worker receipt bytes.`r`n"
    foreach ($case in @(
        @{ Mode = 'AppContainer'; Capabilities = 'none' }
        @{ Mode = 'Lpac'; Capabilities = 'none' }
        @{ Mode = 'LpacRegistryRead'; Capabilities = $capability }
        @{ Mode = 'LpacRegistryReadCom'; Capabilities = "$capability, $secondCapability" }
    )) {
        $mode = $case.Mode
        $proof = $observations + "Suspended worker token $mode, capabilities $($case.Capabilities)."
        if (!(Test-AgentFixtureAgentWorkerProof $proof $observerSid $packageSid $mode)) {
            throw "Agent proof refused the verified $mode token."
        }
    }
    $mode = 'LpacRegistryRead'
    $proof = $observations + "Suspended worker token $mode, capabilities $capability."
    $previousOpenSucceeded = $proof.Replace(
        "CreateFileW for fixture security descriptor 'X:\view\output\receipt' (mask 0x00020000) failed with Win32 5.",
        "CreateFileW 'X:\view\output\receipt' mask 0x00020000: Win32 0.")
    if (!(Test-AgentFixtureAgentWorkerProof $previousOpenSucceeded $observerSid $packageSid $mode)) {
        throw 'Agent qualification refused a successful original Win32 open.'
    }
    foreach ($invalid in @(
        $proof.Replace('exited 0', 'exited 1')
        $proof.Replace('active process limit 1', 'active process limit 2')
        $proof.Replace('and no breakaway', 'and breakaway')
        $proof.Replace('policy attribute: False', 'policy attribute: True')
        $proof.Replace('for input write,', '')
        $proof.Replace('expected denial (Win32 5)', 'Win32 0')
        $proof.Replace('expected denial (Win32 5)', 'expected denial (Win32 32)')
        $proof.Replace("${packageSid}: expected denial", 'S-1-15-2-9-9-9-9-9-9-9: expected denial')
        $proof.Replace('for input execute,', '')
        $proof.Replace('for output delete child,', '')
        $proof.Replace('Read receipt owner, group and protected DACL', 'Read file attributes')
        $proof.Replace('D:P(A;;', 'D:(A;;')
        $proof.Replace('Broker verified the exact worker receipt bytes.', '')
        $proof.Replace('Receipt mandatory label SDDL', 'Missing mandatory label evidence')
        $proof.Replace('failed with Win32 5', 'failed without a Win32 code')
        $proof.Replace('Non-interactive window station', 'Window station')
        $proof.Replace('$\Default', '2$\Default')
        $proof.Replace($mode, 'Lpac')
        $proof.Replace($capability, 'none')
        $proof.Replace($capability, "$capability, $secondCapability")
    )) {
        if (Test-AgentFixtureAgentWorkerProof $invalid $observerSid $packageSid $mode) {
            throw 'Agent qualification accepted mismatched token, desktop, access or exit evidence.'
        }
    }
}

$lines = (1..100) -join "`n"
$tail = Get-AgentFixtureOutputTail $lines "`nerror: original panic`n"
if ($tail -notmatch '(?m)^100\r?$' -or $tail -notmatch 'error: original panic' -or $tail -match '(?m)^1\r?$') {
    throw "Failure output did not retain the last lines of both streams. $tail"
}

& {
    $proof = "WALLET ConPTY expected one phrase display, observed 1" + [Environment]::NewLine +
        'WALLET ConPTY expected one complete receipt, observed 1'
    if (!(Test-AgentFixtureConptyProof $proof) -or (Test-AgentFixtureConptyProof $pass) -or
        (Test-AgentFixtureConptyProof ($proof + [Environment]::NewLine + $proof)) -or
        (Test-AgentFixtureConptyProof $proof.Replace('observed 1', 'observed 0'))) {
        throw 'ConPTY requires one outer phrase count and one outer receipt count.'
    }
    $repo = $PSScriptRoot
    $old = $env:WALLET_CONPTY_FIXTURE_MODE
    try {
        $env:WALLET_CONPTY_FIXTURE_MODE = 'console'
        $info = New-AgentFixtureProcessInfo 'probe.exe' @('--exact', 'windows_wallet_conpty') @{}
        if ($info.Environment.ContainsKey('WALLET_CONPTY_FIXTURE_MODE')) { throw 'ConPTY child selector was inherited.' }
    } finally { $env:WALLET_CONPTY_FIXTURE_MODE = $old }
}

& {
    $action = @{ Execute = 'pwsh.exe'; Arguments = 'observer command'; WorkingDirectory = 'fixture directory' }
    $sid = 'S-1-5-21-1-2-3-1000'
    $record = New-AgentFixtureTaskRecord 'fixture' 'run/fixture' $sid $action 'Password' 'Limited'
    $box = @{
        task = [pscustomobject]@{
            TaskPath = '\'; TaskName = 'fixture'; State = 'Running'; Description = $record.description
            Principal = @{ UserId = $sid; LogonType = 'Password'; RunLevel = 'Limited' }
            Actions = @($action.Clone())
        }
        reads = 0; removed = 0
    }
    function Get-ScheduledTask {
        if ($box.task) {
            $box.reads++
            if ($box.reads -eq 2) { $box.task.State = 'Ready' }
            $box.task
        }
    }
    function Stop-ScheduledTask { throw 'A task already exiting should never be stopped.' }
    function Unregister-ScheduledTask {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param($InputObject)
        if ($InputObject.State -ne 'Ready') { throw 'Task was unregistered before exit.' }
        $box.removed++
        $box.task = $null
    }
    $owned = $box.task
    foreach ($change in @('Description', 'Principal', 'Actions')) {
        $before = $owned.$change
        $owned.$change = switch ($change) {
            Description { 'different run' }
            Principal { @{ UserId = 'S-1-5-21-1-2-3-1001'; LogonType = 'Password'; RunLevel = 'Limited' } }
            Actions { @{ Execute = 'different.exe'; Arguments = $action.Arguments; WorkingDirectory = $action.WorkingDirectory } }
        }
        try {
            Remove-FixtureTask $record
            throw 'Accepted a same-named foreign task.'
        } catch { if ($_.Exception.Message -notmatch 'does not match the recorded run, principal or action') { throw } }
        $owned.$change = $before
        if (!$box.task -or $box.removed) { throw 'The foreign task was unregistered.' }
    }
    $box.reads = 0
    $box.task.State = 'Running'
    Remove-FixtureTask $record -ExitGraceSeconds 2
    if ($box.removed -ne 1 -or $box.task) { throw 'Expected the exited task to be unregistered.' }
}

$manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $PSScriptRoot 'suites.psd1')
$jobFreeTests = @($manifest.Cases.Keys | Where-Object { 'job-free' -in $manifest.Cases[$_]['Needs'] })
$results = [Collections.Generic.List[object]]::new()
$suite = @{ Package = 'nacre'; Target = 'windows_wallet'; Needs = @() }
$jobFreeCommand = 'Register-ScheduledTask test-command'
$available = @{ 'job-free' = $false }
$runIssues = @{}
Invoke-AgentFixtureCase $suite @{} 'windows_wallet_conpty' $false $manifest.Cases.windows_wallet_conpty
Invoke-AgentFixtureCase $suite @{} 'windows_wallet_private_console' $false $manifest.Cases.windows_wallet_private_console
if ($results[0].required_context -cne 'job-free' -or $results[0].scheduled_task_command -cne $jobFreeCommand -or
    $results[1].Contains('required_context') -or $results[1].Contains('scheduled_task_command') -or
    !$results[0].documented_skip -or !$results[1].documented_skip) {
    throw 'Only the ConPTY row should require a job-free controller.'
}

& {
    function Assert-Incomplete($Summary, [string] $Reason) {
        try {
            Assert-AgentFixtureRunComplete $Summary
            throw 'The result check accepted an incomplete run.'
        } catch { if (!$_.Exception.Message.Contains($Reason)) { throw } }
    }

    Add-AgentFixtureResult $suite 'required' 'passed'
    Invoke-AgentFixtureCase $suite @{} 'wallet_file_exchange' $false $manifest.Cases.wallet_file_exchange
    $summary = @{ setup_issues = @{}; tests = $results }
    Assert-AgentFixtureRunComplete $summary
    Assert-AgentFixtureRunComplete (ConvertFrom-Json -AsHashtable (ConvertTo-Json $summary -Depth 8))

    $summary.setup_issues['observer'] = 'The account setup failed.'
    Assert-Incomplete $summary 'setup or cleanup'
    $summary.setup_issues.Clear()
    $summary.cleanup_issues = @('Observer profile cleanup timed out.')
    Assert-Incomplete $summary 'setup or cleanup'
    $summary.Remove('cleanup_issues')

    foreach ($qualification in @('startup-only', 'child-creation')) {
        $summary.tests.Add(@{ package = 'nacre-agent'; harness = 'pilot_agent'
            test = 'pilot_agent_native_isolation'; status = 'passed'; reason = ''
            qualification = $qualification })
        Assert-Incomplete $summary 'ordinary Rust harness'
        $summary.tests.RemoveAt($summary.tests.Count - 1)
    }

    $last = $results.Count
    Add-AgentFixtureResult $suite 'required failure' 'failed' 'The harness exited 1.'
    Assert-Incomplete $summary 'failed or remain open'
    $results.RemoveAt($last)
    Add-AgentFixtureResult $suite 'unlisted' 'not run' 'The harness did not list this named test.'
    Assert-Incomplete $summary 'failed or remain open'
    $results.RemoveAt($last)
    Add-AgentFixtureResult $suite 'undocumented skip' 'not run' -DocumentedSkip
    Assert-Incomplete $summary 'failed or remain open'
    $results.RemoveAt($last)
    $results[0]['cleanup_error'] = 'Task cleanup failed.'
    Assert-Incomplete $summary 'failed or remain open'
    $results[0].Remove('cleanup_error')

    $suite = @{ Package = 'nacre'; Target = 'windows_wallet'; Needs = @('NACRE_TEST_FILE_ROOT') }
    Invoke-AgentFixtureCase $suite @{} 'windows_wallet_conpty' $false $manifest.Cases.windows_wallet_conpty
    Assert-Incomplete $summary 'failed or remain open'
    $results.RemoveAt($last)
    Assert-Incomplete @{ setup_issues = @{}; tests = @() } 'no test rows'
    Write-Host 'Fixture run completion checks passed.'
}

& {
    $fallback = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '../../../ci/tests/host-platform-tests.json') |
        ConvertFrom-Json -AsHashtable
    $suite = $manifest.Suites | Where-Object Target -CEQ 'windows_files'
    $required = 'win_component_and_legacy_path_boundaries'
    $listed = @('win_child_inherits_initialized_default_owner')
    $missing = @(Get-AgentFixtureRequiredTests $suite $fallback.windows | Where-Object { $_ -cnotin $listed })
    $filtered = @(Get-AgentFixtureRequiredTests $suite $fallback.windows $required)
    if ($required -cnotin $missing -or $filtered.Count -ne 1 -or $filtered[0] -cne $required) {
        throw 'Both fixture run modes must require the platform inventory row.'
    }
}

& {
    # Exercise the actual comparison against saved-shaped fixture receipts, with no Windows launch.
    $scratch = Join-Path ([IO.Path]::GetTempPath()) ('nacre-comparison-' + [Guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($scratch)
    try {
        $scriptPath = Join-Path $scratch 'test-agent-comparison.ps1'
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'test-agent-comparison.ps1') -Destination $scriptPath
        $suitePath = Join-Path $PSScriptRoot 'agent-results.ps1'
        if ([IO.File]::Exists($suitePath)) { Copy-Item -LiteralPath $suitePath -Destination $scratch }
        Set-Content -LiteralPath (Join-Path $scratch 'test-agent-noninteractive.ps1') -Value @'
param($StateDirectory, $BuildDirectory, $SummaryPath)
@{ in_job = $false; tests = @(@{ test = 'pilot_agent_native_isolation'; status = 'passed'
    reason = ''; output = ''; harness_pass = $true }) } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $SummaryPath
'@
        Set-Content -LiteralPath (Join-Path $scratch 'fixtures.ps1') -Value @'
param($StateDirectory, $BuildDirectory, $SummaryPath, $Phase, $Test, [switch]$AgentLoaderSnaps, $AgentStartupTrial)
$job = $AgentStartupTrial -cin @('Baseline', 'ObserverToken', 'DefaultHandles', 'NoPolicies', 'JobChildControl', 'JobChildDenial')
$policy = $AgentStartupTrial -cnotin @('NoPolicies', 'NoAttributes', 'JobChildControl', 'JobChildDenial')
$count = switch ($AgentStartupTrial) {
    'Baseline' { 4 }
    'NoAttributes' { 0 }
    { $_ -in @('ChildPolicyOnly', 'WindowlessChildPolicy') } { 1 }
    { $_ -in @('ChildPolicyHandles', 'ChildPolicyContainer') } { 2 }
    default { 3 }
}
$flags = if ($AgentStartupTrial -ceq 'WindowlessChildPolicy') { '0x08080406' }
    elseif ($count) { '0x0008040E' } else { '0x0000040E' }
$child = $AgentStartupTrial -cin @('JobChildControl', 'JobChildDenial')
$mode = if ($child) { 'LpacRegistryRead' }
    elseif ($AgentStartupTrial -cin @('ObserverToken', 'NoAttributes', 'ChildPolicyOnly', 'ChildPolicyHandles', 'WindowlessChildPolicy')) { 'ObserverToken' }
    else { 'AppContainer' }
$controller = $AgentStartupTrial -ceq 'NoJobController'
$label = $AgentStartupTrial
$callerJob = $false
if ($controller -and $StateDirectory -ceq 'swap') { $label = 'NoJob'; $controller = $false }
if ($controller -and $StateDirectory -ceq 'wrong-caller') { $controller = $false }
if ($AgentStartupTrial -ceq 'NoJobController' -and $StateDirectory -ceq 'caller-job') { $callerJob = $true }
$caller = if ($controller) { 'Controller' } else { 'Observer' }
$native = "Startup trial $label. Caller: $caller. Caller job: $callerJob. Fixture job: $job. Handle list: True. Child policy: $policy. AppContainer: True. Attribute count: $count."
if ($AgentStartupTrial -ceq 'NoJobController' -and $StateDirectory -ceq 'missing') { $native = '' }
if ($AgentStartupTrial -ceq 'NoJobController' -and $StateDirectory -ceq 'duplicate') { $native = "$native`n$native" }
$exitStatus = if ($AgentStartupTrial -ceq 'JobChildDenial') { '0x00000005' } else { '0x00000000' }
$output = @(
    "Agent image SHA256 $('A' * 64)."
    "Suspended worker token $mode, capabilities none."
    "Suspended worker in any job: $job."
    $native
    "Worker CreateProcessW flags $flags, lpDesktop NULL, explicit Unicode environment."
    "PID 123 exit status $exitStatus."
)
if ($policy) { $output += 'Child-process policy DWORD 0x00000001, cbSize 4.', 'Suspended worker child-process creation is restricted.' }
if ($AgentStartupTrial -ceq 'JobChildControl') {
    $output += 'Suspended worker job has kill on close, no active process limit and no breakaway.',
        'Worker CreateProcessW succeeded and the suspended child was terminated.'
} elseif ($AgentStartupTrial -ceq 'JobChildDenial') {
    $output += 'Suspended worker job has kill on close, active process limit 1 and no breakaway.',
        'Worker CreateProcessW denied (Win32 5).'
}
# The legacy row lets this fixture exercise the original comparison too.
$qualification = if ($child) { 'child-creation' } else { 'startup-only' }
$row = @{ test = 'pilot_agent_native_isolation'; status = 'passed'; reason = ''
    output = $output -join "`n"; qualification = $qualification }
$diagnostic = $row.Clone()
$diagnostic.test = "pilot_agent_native_isolation ($AgentStartupTrial)"
$rows = @(if ([IO.File]::Exists((Join-Path $PSScriptRoot 'agent-results.ps1'))) { $diagnostic } else { $row })
if ($AgentStartupTrial -ceq 'NoJobController' -and $StateDirectory -ceq 'duplicate-row') { $rows += $diagnostic }
$inJob = $AgentStartupTrial -ceq 'Baseline' -and $StateDirectory -ceq 'early-failure'
@{ in_job = $inJob; tests = $rows } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $SummaryPath
'@
        foreach ($variant in @('valid', 'swap', 'wrong-caller', 'caller-job', 'missing', 'duplicate', 'duplicate-row', 'early-failure')) {
            $destination = Join-Path $scratch $variant
            $null = [IO.Directory]::CreateDirectory($destination)
            $completed = $false
            try {
                & $scriptPath -Context Task -StateDirectory $variant -BuildDirectory $scratch -SummaryDirectory $destination
                $completed = $true
            } catch {
                if ($variant -ceq 'valid') { throw }
            }
            $path = (Get-ChildItem -LiteralPath $destination -Filter 'comparison.json' -Recurse).FullName
            $comparison = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            $valid = $variant -ceq 'valid'
            if ($completed -ne $valid -or $comparison.StartupControlsVerified -ne $valid -or
                ($comparison.JobFreeStartupVerified -eq $true) -ne $valid) {
                throw "Comparison accepted incorrect or incomplete trial evidence for '$variant'."
            }
        }
    } finally { [IO.Directory]::Delete($scratch, $true) }
}

& {
    $repo = "C:\Nacre's checkout"
    $owner = @{ Value = 'S-1-5-21-1-2-3-1000' }
    $Target = 'aarch64-pc-windows-msvc'
    $StateDirectory = 'C:\Fixture state'
    $BuildDirectory = 'D:\'
    $BuildReserveBytes = 17GB + 9
    $ProfileUnloadTimeoutSeconds = 61
    $SummaryPath = "C:\Nacre's checkout\results.json"
    function New-ScheduledTaskAction($Execute, $Argument, $WorkingDirectory) {
        @{ Execute = $Execute; Arguments = $Argument; WorkingDirectory = $WorkingDirectory }
    }
    foreach ($Phase in @('All', 'Run')) {
        $command = Get-AgentFixtureJobFreeCommand
        if ($command -cnotmatch " -Request '([A-Za-z0-9+/=]+)'$") { throw "Invalid generated command '$command'." }
        $encoded = $Matches[1]
        $plan = ConvertFrom-Json -AsHashtable ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded)))
        $action = New-AgentFixtureRerunAction "$repo\job-free.ps1" $encoded $plan.repo
        $record = New-AgentFixtureTaskRecord "Nacre-W23F-job-free-$($plan.id)" $plan.id $plan.owner $action 'S4U' 'Highest'
        if ($plan.options.Phase -cne $Phase -or $plan.options.Target -cne $Target -or
            $plan.options.BuildDirectory -cne $BuildDirectory -or $plan.options.BuildReserveBytes -ne $BuildReserveBytes -or
            $plan.options.ProfileUnloadTimeoutSeconds -ne $ProfileUnloadTimeoutSeconds -or
            $plan.options.StateDirectory -cne $StateDirectory -or
            $plan.options.SummaryPath -cne "C:\Nacre's checkout\results.job-free.json" -or
            $record.sid -cne $owner.Value -or $record.directory -cne $repo -or
            !$record.arguments.EndsWith(" -ExecuteRun -Request $encoded")) {
            throw "Scheduled action lost a controller option. $command"
        }
    }
}

& {
    $steps = [Collections.Generic.List[string]]::new()
    $lease = [pscustomobject]@{ steps = $steps; fail_close = $false }
    Add-Member -InputObject $lease -MemberType ScriptMethod -Name Close -Value {
        param($GraceMs)
        $this.steps.Add("close $GraceMs")
        if ($this.fail_close) { throw 'observer drain failed' }
    }
    Add-Member -InputObject $lease -MemberType ScriptMethod -Name Dispose -Value {
        $this.steps.Add('dispose')
    }
    $record = @{ name = 'observer'; direct_observer = $true }
    $script:observerProcesses[$record.name] = $lease
    Stop-AgentFixtureObserverLaunch $record 10
    if ($script:observerProcesses.ContainsKey($record.name) -or ($steps -join ',') -cne 'close 10000') {
        throw 'Graceful observer close did not release its lease.'
    }
    $script:observerProcesses[$record.name] = $lease
    $lease.fail_close = $true
    try {
        Stop-AgentFixtureObserverLaunch $record 0
        throw 'Accepted an unsuccessful release.'
    } catch { if ($_.Exception.Message -notmatch 'observer drain failed') { throw } }
    if (!$script:observerProcesses.ContainsKey($record.name)) { throw 'Lost the lease needed to retry the drain.' }
    function Close-AgentFixtureObserverTaskCore($Name) { throw 'AppContainer receipt failed' }
    try {
        Close-AgentFixtureObserverTask $record.name
        throw 'Accepted an unsuccessful AppContainer cleanup.'
    } catch { if ($_.Exception.Message -cne 'AppContainer receipt failed') { throw } }
    if ($script:observerProcesses.ContainsKey($record.name) -or ($steps -join ',') -cne 'close 10000,close 0,dispose') {
        throw 'AppContainer cleanup failure skipped observer profile release.'
    }
}

& {
    $started = [DateTime]::FromFileTimeUtc(134424978077133242)
    function Get-CimInstance($ClassName, $Filter, $OperationTimeoutSec) {
        if ($ClassName -cne 'Win32_Service' -or $Filter -cne 'ProcessId=1900') { throw 'Wrong service query.' }
        @{ Name = 'ProfSvc' }
    }
    function Get-Process($Id, $ErrorAction) {
        if ($Id -ne 1900) { throw 'Wrong process ID.' }
        $process = [pscustomobject]@{ StartTime = $started }
        Add-Member -InputObject $process -MemberType ScriptMethod -Name Dispose -Value {}
        $process
    }
    $holder = ConvertFrom-Json -AsHashtable '{"pid":1900,"created_filetime":134424978077133242,"image":"svchost.exe"}'
    function Get-AgentFixtureHiveHandles($Sid, $TimeoutMs) { @{ matches = @($holder) } }
    $attempt = @{ sid = 'S-1-5-21-1-2-3-1000'; diagnostics = @{ hku_sid_mounted = $true } }
    Add-AgentFixtureHiveHandleEvidence $attempt
    if (($holder.services -join ',') -cne 'ProfSvc' -or
        $attempt.diagnostics.hive_hold_reason -cnotmatch '^Unreleased fixture observer profile reference') {
        throw 'Profile Service lookup did not enrich the matching handle.'
    }
    $holder.created_filetime += 1
    $servicesByPid = Get-AgentFixtureHolderServices @($holder)
    if ($servicesByPid.ContainsKey(1900)) { throw 'Attributed a service to a reused process ID.' }
}

& {
    $sid = 'S-1-5-21-1-2-3-1000'
    $mockProfile = [pscustomobject]@{ SID = $sid; LocalPath = 'C:\Users\fixture'; Loaded = $true; RefCount = 1 }
    $pending = @{ sid = $sid; path = $mockProfile.LocalPath }
    $condition = @{ account = $true; disk = $true; removals = 0; sleep = ''; waits = 0; mounted = @(); processes = @()
        refCount = 2; state = 8 }
    $diagnostics = [Collections.Generic.List[object]]::new()
    function Get-LocalUser {
        if ($condition.account) { @{ SID = @{ Value = $sid }; Name = 'renamed-fixture' } }
    }
    function Get-AgentFixtureObserverProfile($Sid) {
        if ($Sid -cne $mockProfile.SID) { throw 'Looked up a SID outside the pending journal.' }
        if ($mockProfile.LocalPath) { $mockProfile }
    }
    function Get-AgentFixtureProfilePath($Sid, $userProfile) {
        if ($userProfile) { $userProfile.LocalPath }
    }
    function Get-AgentFixtureMountedProfileHives($Sid) {
        if ($Sid -cne $mockProfile.SID) { throw 'Looked up hives outside the pending journal.' }
        $condition.mounted
    }
    function Get-AgentFixtureProfileListState($Sid) { @{ present = $true; RefCount = $condition.refCount; State = $condition.state } }
    function Get-AgentFixtureLogonSessions($Sid) {
        @{ matches = @(@{ logon_id = '0x000000000000002A'; logon_type = 4 }); unreadable = 0 }
    }
    function Get-AgentFixtureObserverProcesses($Sid) {
        if ($Sid -cne $mockProfile.SID) { throw 'Looked up processes outside the pending journal.' }
        @{ matches = $condition.processes; unreadable = 0 }
    }
    function Get-AgentFixtureHiveHandles($Sid, $TimeoutMs) {
        @{ budget_ms = $TimeoutMs; matches = @(@{ pid = 123; created_filetime = 42; image = 'profile-service.exe' }) }
    }
    function Get-AgentFixtureHolderServices($Holders) { @{ 123 = @('ProfSvc') } }
    function Test-AgentFixturePathPresent($Path) {
        if ($Path -cne $pending.path) { throw 'Probed a path outside the pending journal.' }
        $condition.disk
    }
    function Remove-CimInstance($InputObject) {
        if ($condition.account -or $InputObject.Loaded -or $condition.mounted.Count -or $condition.processes.Count -or
            $condition.refCount -gt 0 -or
            $InputObject.LocalPath -cne $pending.path) {
            throw 'Tried to remove a live, loaded or different profile.'
        }
        $condition.removals++
        $mockProfile.LocalPath = $null
    }
    function Start-Sleep($Milliseconds) {
        if (!$condition.sleep -or $Milliseconds -le 0 -or $Milliseconds -gt 250) { throw 'Unexpected profile unload wait.' }
        $condition.waits++
        if ($condition.sleep -ceq 'expire') {
            # Keep the mock holder in place until the measured deadline.
            [Threading.Thread]::Sleep($Milliseconds)
            return
        }
        $mockProfile.Loaded = $false
        $condition.mounted = @()
        $condition.processes = @()
        $condition.refCount = 0
        $condition.state = 512
    }
    function Expect-ProfileRefusal([string] $Reason) {
        try {
            Remove-AgentFixturePendingProfile $pending $diagnostics
            throw 'Profile removal accepted an unfulfilled condition.'
        } catch { if (!$_.Exception.Message.Contains($Reason)) { throw } }
    }
    Expect-ProfileRefusal 'still exists'
    $condition.account = $false
    Expect-ProfileRefusal '"RefCount":2'
    $facts = $diagnostics[-1].diagnostics
    if (!$facts.cim_loaded -or $facts.cim_ref_count -ne 1 -or $facts.profile_list.State -ne 8 -or
        $facts.logon_sessions.matches[0].logon_id -cne '0x000000000000002A') {
        throw 'Missing profile or logon evidence from the cleanup summary.'
    }
    $mockProfile.LocalPath = 'C:\Users\different'
    Expect-ProfileRefusal 'changed from'
    $mockProfile.LocalPath = $pending.path
    $mockProfile.Loaded = $false
    $condition.mounted = @("${sid}_Classes")
    Expect-ProfileRefusal '"hku_classes_mounted":true'
    if ($diagnostics[-1].diagnostics.hku_sid_mounted) { throw 'Confused the SID hive with the Classes hive.' }
    $condition.sleep = 'expire'
    $timeout = [timespan]::FromMilliseconds(250)
    try {
        $null = Wait-AgentFixtureProfileUnload $pending $timeout $diagnostics
        throw 'The profile wait accepted a permanently mounted hive.'
    } catch [TimeoutException] {
        if ($diagnostics[-1].elapsed_ms -lt $timeout.TotalMilliseconds -or $condition.waits -lt 1 -or
            !$_.Exception.Message.Contains('"hku_classes_mounted":true') -or $condition.removals) { throw }
    }
    $condition.mounted = @()
    Expect-ProfileRefusal '"RefCount":2'
    $condition.refCount = 0
    $condition.processes = @(@{ pid = 123; logon_id = '0x000000000000002A' })
    Expect-ProfileRefusal '"pid":123'
    $condition.refCount = 2
    $condition.sleep = 'release'
    $condition.waits = 0
    $condition.mounted = @($sid)
    $null = Wait-AgentFixtureProfileUnload $pending ([timespan]::FromSeconds(5)) $diagnostics
    $attempt = $diagnostics[-1]
    $initialScan = $attempt.first_mounted.diagnostics.hive_handles
    if ($attempt.status -cne 'unloaded' -or $attempt.diagnostics.profile_list.State -ne 512 -or
        $initialScan.budget_ms -le 0 -or $initialScan.budget_ms -gt 5000 -or
        $initialScan.matches[0].services[0] -cne 'ProfSvc') {
        throw 'Missing the original hive holder or the ProfileList observation at unload.'
    }
    try {
        Remove-AgentFixturePendingProfile $pending $diagnostics
        throw 'Removing the CIM profile concealed the retained directory.'
    } catch { if (!$_.Exception.Message.Contains('on disk')) { throw } }
    Expect-ProfileRefusal 'on disk'
    $condition.disk = $false
    Remove-AgentFixturePendingProfile $pending
    if ($condition.waits -ne 1 -or $condition.removals -ne 1) {
        throw 'Expected one wait for unload and one removal for the original SID and path.'
    }
}

& {
    $sid = 'S-1-5-21-1-2-3-1000'
    $holder = @{ pid = 123; image = 'svchost.exe'; key_name = "\REGISTRY\USER\${sid}_Classes"; services = @('Schedule') }
    $scan = @{ matches = @($holder); unexamined = 0; unresolved = 0 }
    $attempt = @{ sid = $sid; path = 'C:\Users\fixture'; diagnostics = @{
        hive_handles = $scan; processes = @{ matches = @() }; logon_sessions = @{ matches = @() }
    } }
    $journal = "C:\pending\$sid.json"
    $row = Get-AgentFixtureHostProfileDeferral $attempt $journal @(456)
    if ($row.status -cne 'host deferred' -or $row.journal -cne $journal -or
        $row.holders[0].pid -ne 123 -or $row.holders[0].key_name -cne $holder.key_name) {
        throw 'A service-only handle inventory did not preserve the exact holder and pending journal.'
    }
    if (Get-AgentFixtureHostProfileDeferral $attempt $journal @(456, 123)) { throw 'Deferred a fixture-owned holder.' }
    $holder.services = @('ProfSvc')
    if (Get-AgentFixtureHostProfileDeferral $attempt $journal @(456)) { throw 'Deferred an unreleased fixture profile reference.' }
    $holder.services = @('ProfSvc', 'OtherService')
    if (Get-AgentFixtureHostProfileDeferral $attempt $journal @(456)) { throw 'Deferred a shared host running ProfSvc.' }
    $holder.services = @('Schedule')
    $scan.matches += @{ pid = 124; image = 'pwsh.exe'; key_name = "\REGISTRY\USER\$sid"; services = @() }
    if (Get-AgentFixtureHostProfileDeferral $attempt $journal @(456)) { throw 'Deferred a mixed service and non-service inventory.' }
    $scan.matches = @($holder)
    foreach ($field in 'unexamined', 'unresolved') {
        $scan[$field] = 1
        if (Get-AgentFixtureHostProfileDeferral $attempt $journal @(456)) { throw "Deferred an incomplete inventory ($field)." }
        $scan[$field] = 0
    }
    $attempt.diagnostics.logon_sessions.matches = @(@{ logon_id = '0x000000000000002A' })
    if (Get-AgentFixtureHostProfileDeferral $attempt $journal @(456)) { throw 'Deferred an active observer logon session.' }
}

& {
    $state = @{ version = 2; tasks = @{ fixture = @{} }; images = @{}; profile_controls = @{}; processes = @{} }
    $steps = [Collections.Generic.List[string]]::new()
    $condition = @{ refuseProcessRetirement = $false }
    function Close-AgentFixtureObserverTask($Name) { $steps.Add('task retired') }
    function Clear-AgentFixtureProcessRecords([switch] $BeforeRemove) {
        $steps.Add('retire processes')
        if ($condition.refuseProcessRetirement) { throw 'Process is still running.' }
    }
    function Remove-AgentFixtureAccount($Diagnostics) {
        $steps.Add('retire profile')
        throw 'Stop after recording retirement order.'
    }
    try { Remove-AgentFixture } catch {
        if (!$_.Exception.Message.Contains('Stop after recording retirement order.')) { throw }
    }
    if (($steps -join ',') -cne 'task retired,retire processes,retire profile') { throw "Wrong cleanup order. $steps" }
    $steps.Clear()
    $condition.refuseProcessRetirement = $true
    try { Remove-AgentFixture } catch { if (!$_.Exception.Message.Contains('Process is still running.')) { throw } }
    if (($steps -join ',') -cne 'task retired,retire processes') { throw "Retired the profile before its processes. $steps" }
}

& {
    $build = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
    $deps = Join-Path $build 'deps'
    $null = [IO.Directory]::CreateDirectory($deps)
    try {
        $worker = Join-Path $deps 'probe.exe'
        $direct = Join-Path $deps 'direct.dll'
        $nested = Join-Path $build 'nested helper.dll'
        foreach ($path in @($worker, $direct, $nested, (Join-Path $deps 'unrelated.dll'))) {
            [IO.File]::WriteAllText($path, 'import discovery fixture')
        }
        $environment = @{}
        function Get-Command($Name, $CommandType) {
            if ($Name -cne 'dumpbin.exe') { throw "Unexpected command $Name." }
            @{ Source = $Name }
        }
        function Invoke-CapturedProcess($Image, $Arguments, $Variables, $Seconds) {
            $listing = switch -CaseSensitive (Split-Path -Leaf $Arguments[-1]) {
                'probe.exe' { "  Image has the following dependencies:`r`n    KERNEL32.dll`r`n    direct.dll`r`n" }
                'direct.dll' { "  Image has the following delay load dependencies:`r`n    nested helper.dll`r`n" }
                'nested helper.dll' { "  Image has the following dependencies:`r`n    DIRECT.dll`r`n" }
                default { throw "Inspected a library outside the build imports. $Arguments" }
            }
            @{ exit = 0; text = $listing; stderr = '' }
        }
        $libraries = @(Get-AgentFixtureAgentLibraries $worker)
        if ($libraries.Count -ne 2 -or $libraries[0] -cne $direct -or $libraries[1] -cne $nested) {
            throw "Unexpected agent library list. $libraries"
        }
        [IO.File]::WriteAllText((Join-Path $build 'direct.dll'), 'conflicting DLL')
        try {
            $null = @(Get-AgentFixtureAgentLibraries $worker)
            throw 'Accepted conflicting DLLs across both build roots.'
        } catch { if ($_.Exception.Message -notmatch 'Conflicting DLL candidates.*direct\.dll') { throw } }
    } finally { [IO.Directory]::Delete($build, $true) }
}

if ($IsWindows) {
    if (!('AgentFixturePaths' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'Native.cs') }
    & {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $sid = $identity.User.Value
            $logonId = [AgentFixtureNative]::TokenLogonId($identity.AccessToken)
            $processes = Get-AgentFixtureObserverProcesses $sid
            $sessions = Get-AgentFixtureLogonSessions $sid
            if (!($processes.matches | Where-Object { $_.pid -eq $PID -and $_.logon_id -ceq $logonId }) -or
                !($sessions.matches | Where-Object logon_id -CEQ $logonId)) {
                throw "Could not correlate the current process with LSA logon ID $logonId for '$sid'."
            }
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            if ($sid -cmatch '^S-1-5-21-(?:[0-9]+-){3}[0-9]+$' -and
                $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                $users = [Microsoft.Win32.RegistryKey]::OpenBaseKey('Users', 'Default')
                try {
                    foreach ($hive in @(Get-AgentFixtureMountedProfileHives $sid)) {
                        $first = $users.OpenSubKey($hive)
                        $second = $null
                        try {
                            $second = $users.OpenSubKey($hive)
                            $inventory = Get-AgentFixtureHiveHandles $sid
                            $own = @($inventory.matches | Where-Object {
                                $_.pid -eq $PID -and $_.image -ieq 'pwsh.exe' -and $_.key_name -ieq "\REGISTRY\USER\$hive"
                            })
                            if (!$first -or !$second -or $own.Count -lt 2 -or $first.Handle.IsClosed -or $second.Handle.IsClosed) {
                                throw "Expected both diagnostic key handles for PID $PID and hive '$hive'. $(ConvertTo-Json $inventory -Depth 8 -Compress)"
                            }
                            $null = $first.SubKeyCount
                            $null = $second.SubKeyCount
                        } finally {
                            if ($second) { $second.Dispose() }
                            if ($first) { $first.Dispose() }
                        }
                    }
                } finally { $users.Dispose() }
            }
        } finally { $identity.Dispose() }
    }
    & {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { $owner = $identity.User } finally { $identity.Dispose() }
        $pendingProfiles = Join-Path ([IO.Path]::GetTempPath()) "Nacre-pending-$([Guid]::NewGuid().ToString('N'))"
        $mockPending = @{ sid = 'S-1-5-21-1-2-3-1000'; path = "$pendingProfiles-profile" }
        $condition = @{ loaded = $true; mounted = $false; service = $false; releaseOnPoll = $false; polls = 0 }
        $diagnostics = [Collections.Generic.List[object]]::new()
        $deferrals = [Collections.Generic.List[object]]::new()
        function Get-LocalUser { }
        function Get-AgentFixtureObserverProfile($Sid) {
            if ($Sid -cne $mockPending.sid) { throw 'Looked up a SID outside the pending journal.' }
            if ($condition.loaded) { @{ LocalPath = $mockPending.path; Loaded = $true; RefCount = 1 } }
        }
        function Get-AgentFixtureProfilePath($Sid, $userProfile) {
            if ($userProfile) { $userProfile.LocalPath }
        }
        function Get-AgentFixtureMountedProfileHives($Sid) { if ($condition.mounted) { "${Sid}_Classes" } }
        function Get-AgentFixtureObserverProcesses { @{ matches = @(); unreadable = 0 } }
        function Get-AgentFixtureProfileListState { @{ RefCount = [int] $condition.loaded; State = 0 } }
        function Get-AgentFixtureLogonSessions { @{ matches = @(); unreadable = 0 } }
        function Get-AgentFixtureHiveHandles($Sid, $TimeoutMs) {
            @{ matches = @(@{ pid = 123; image = 'svchost.exe'; key_name = "\REGISTRY\USER\${Sid}_Classes" })
                unresolved = 0; unexamined = 0 }
        }
        function Get-AgentFixtureHolderServices($Holders) {
            if ($condition.service) { @{ 123 = @('Schedule') } } else { @{} }
        }
        function Start-Sleep($Milliseconds) {
            if (!$condition.releaseOnPoll -or $Milliseconds -le 0) { throw 'Unexpected journal wait.' }
            $condition.polls++
            $condition.loaded = $false
        }
        try {
            Save-AgentFixturePendingProfile $mockPending
            Save-AgentFixturePendingProfile $mockPending
            $journal = Join-Path $pendingProfiles "$($mockPending.sid).json"
            $saved = Read-AgentFixtureJournal $journal
            if ($saved.sid -cne $mockPending.sid -or $saved.path -cne $mockPending.path -or
                @(Get-ChildItem -LiteralPath $pendingProfiles -Force).Count -ne 1) {
                throw 'Expected one durable pending profile journal.'
            }
            $issues = @(Clear-AgentFixturePendingProfiles -UnloadTimeout ([timespan]::Zero))
            if ($issues.Count -ne 1 -or !$issues[0].Contains('"RefCount":1') -or !(Test-AgentFixturePathPresent $journal)) {
                throw 'The pending profile sweep lost the loaded profile or its diagnostic.'
            }
            if (@(Clear-AgentFixturePendingProfiles -RequiredSid $mockPending.sid -UnloadTimeout ([timespan]::Zero) -Diagnostics $diagnostics).Count -ne 1 -or
                @(Clear-AgentFixturePendingProfiles -RequiredSid 'S-1-5-21-1-2-3-1001' -UnloadTimeout ([timespan]::Zero)).Count -or
                $diagnostics.Count -ne 1 -or $diagnostics[0].sid -cne $mockPending.sid -or
                $diagnostics[0].status -cne 'timeout' -or
                !(Test-AgentFixturePathPresent $journal)) {
                throw 'Scoped profile cleanup must report a loaded current SID and leave other journals alone.'
            }
            $condition.mounted = $true
            $issues = @(Clear-AgentFixturePendingProfiles -UnloadTimeout ([timespan]::Zero) -HostDeferrals $deferrals)
            if ($issues.Count -ne 1 -or $issues[0] -cnotmatch '"image":"svchost.exe"' -or $deferrals.Count) {
                throw 'An unverified service holder must remain a cleanup error with exact handle evidence.'
            }
            $condition.service = $true
            if (@(Clear-AgentFixturePendingProfiles -UnloadTimeout ([timespan]::Zero) -HostDeferrals $deferrals).Count -or
                $deferrals.Count -ne 1 -or $deferrals[0].journal -cne $journal -or !(Test-AgentFixturePathPresent $journal)) {
                throw 'A service-only deferral must retain a retryable journal.'
            }
            $condition.mounted = $false
            $condition.releaseOnPoll = $true
            if (@(Clear-AgentFixturePendingProfiles -UnloadTimeout ([timespan]::FromSeconds(5)) -Diagnostics $diagnostics -WarnOnTimeout).Count -or
                (Test-AgentFixturePathPresent $journal) -or $condition.polls -ne 1 -or
                $diagnostics[-2].budget_ms -le 0 -or $diagnostics[-2].status -cne 'unloaded' -or
                $diagnostics[-1].status -cne 'retired') {
                throw 'The startup sweep did not wait for unload and retire the earlier profile journal.'
            }
            Write-Host 'Pending profile journal handoff and retirement passed.'
        } finally {
            if (Test-AgentFixturePathPresent $pendingProfiles) { [IO.Directory]::Delete($pendingProfiles, $true) }
        }
    }
    foreach ($case in @(
        @{ allocation = 1052672; charge = 1052672; physical = 1052672; pass = $true }
        @{ allocation = 1052672; charge = 1056768; physical = 1056768; pass = $true }
        @{ allocation = 1564672; charge = 1564672; physical = 1564672; pass = $true }
        @{ allocation = 1052672; charge = 1564672; physical = 1056768; pass = $false }
        @{ allocation = 1564672; charge = 1052672; physical = 1564672; pass = $false }
    )) {
        if ([AgentFixtureQuota]::IsMeasuredCharge(1052672, 4096, $case.allocation, $case.charge, $case.physical, 4096) -ne $case.pass) {
            throw "Incorrect allocation charge for $($case | ConvertTo-Json -Compress)."
        }
    }

    $quotaSid = 'S-1-5-21-1-2-3-1000'
    $quotaDir = 'Q:\quota'
    $quotaFile = "$quotaDir\quota-probe-00112233445566778899aabbccddeeff"
    $quotaHeader = "$quotaSid 16384 1048576 Win32 112 (observer PID 7)"
    $quotaRefusal = "Write '$quotaFile' at offset 12288, attempted 4096 allocation bytes, caller before 0, " +
        'HRESULT 0x80070070, caller at refusal 0, physical at refusal 1032192. Verified charge 16384, ' +
        'allocation unit 4096, file allocation 12288, physical growth 16384.'
    $quotaRelease = "Quota release for '$quotaFile' after 5 ms (name samples absent (Win32 2) × 1, " +
        'last absent (Win32 2); expected 16384, at refusal 0 caller bytes; 1 quota samples, ' +
        'first 16384, last 16384, range 16384 to 16384 caller bytes).'
    $newLine = [Environment]::NewLine
    $quotaProof = @($quotaHeader, $quotaRefusal, $quotaRelease) -join $newLine
    Assert-AgentFixtureQuotaProof $quotaProof $quotaSid 4096 64MB $quotaDir
    foreach ($physical in @(521129984, 521134080)) {
        $receiptProof = "$quotaSid 67104768 $physical Win32 112 (observer PID 7)" + $newLine +
            "Write '$quotaFile' at offset 67108864, attempted 4096 allocation bytes, caller before 0, " +
            'HRESULT 0x80070070, caller at refusal 0, physical at refusal 454021120. Verified charge 67104768, ' +
            "allocation unit 4096, file allocation 67108864, physical growth $($physical - 454021120)." + $newLine +
            $quotaRelease.Replace('16384', '67104768')
        Assert-AgentFixtureQuotaProof $receiptProof $quotaSid 4096 64MB $quotaDir
        foreach ($bad in @(
            ($receiptProof.Replace('caller at refusal 0', 'caller at refusal 1'))
            ($receiptProof.Replace('file allocation 67108864', 'file allocation 67112960'))
            ($receiptProof.Replace('physical at refusal 454021120', 'physical at refusal 4095'))
        )) {
            try {
                Assert-AgentFixtureQuotaProof $bad $quotaSid 4096 64MB $quotaDir
                throw 'Accepted an unsupported final quota charge or refusal.'
            } catch {
                if ($_.Exception.Message -notmatch 'Quota proof does not establish a boundary') { throw }
            }
        }
    }
    foreach ($bad in @(
        $quotaHeader
        ($quotaProof.Replace('last absent (Win32 2)', 'last visible'))
        ($quotaProof.Replace('last 16384, range', 'last 12288, range'))
        ($quotaProof.Replace('physical growth 16384', 'physical growth 12288'))
    )) {
        try {
            Assert-AgentFixtureQuotaProof $bad $quotaSid 4096 64MB $quotaDir
            throw 'Accepted a quota marker without the observed boundary or release.'
        } catch {
            if ($_.Exception.Message -notmatch 'Malformed quota|Quota proof does not establish') { throw }
        }
    }

    foreach ($case in @(
        @{ label = 'disk-full at the boundary'; hr = 0x80070070; offset = 16384; attempted = 4096; left = 0; physical = 1MB; pass = $true }
        @{ label = 'storage quota at the boundary'; hr = 0x8007050F; offset = 16384; attempted = 4096; left = 0; physical = 1MB; pass = $true }
        @{ label = 'early disk-full'; hr = 0x80070070; offset = 4096; attempted = 4096; left = 12288; physical = 1MB; pass = $false }
        @{ label = 'generic quota error'; hr = 0x80070718; offset = 16384; attempted = 4096; left = 0; physical = 1MB; pass = $false }
        @{ label = 'physical exhaustion'; hr = 0x80070070; offset = 16384; attempted = 4096; left = 0; physical = 4095; pass = $false }
        @{ label = 'oversized refusal request'; hr = 0x80070070; offset = 16384; attempted = 1MB; left = 0; physical = 1MB; pass = $false }
    )) {
        if ([AgentFixtureQuota]::IsBoundaryRefusal($case.hr, 16384, $case.offset, 4096, $case.attempted,
                $case.left, $case.left, $case.physical) -ne $case.pass) {
            throw "Unexpected quota refusal classification for $($case.label)."
        }
    }

    foreach ($case in @(
        @{ label = 'late deletion'; names = @(0, 303, 2); caller = @(16384); message = 'delete pending (Win32 303)' }
        @{ label = 'late accounting'; names = @(2); caller = @(0, 4096, 16384); message = 'first 0, last 16384' }
        @{ label = 'persistent name'; names = @(0); caller = @(16384); message = 'last visible'; error = [TimeoutException] }
        @{ label = 'persistent accounting drift'; names = @(2); caller = @(4096); message = 'last 4096'; error = [TimeoutException] }
        @{ label = 'missing parent'; names = @(3); caller = @(16384); message = 'parent path missing (Win32 3)'; error = [IO.IOException] }
        @{ label = 'unexpected lookup failure'; names = @(23); caller = @(16384); message = 'unexpected Win32 23'; error = [IO.IOException] }
    )) {
        $names = [Collections.Generic.Queue[int]]::new([int[]]$case.names)
        $caller = [Collections.Generic.Queue[uint64]]::new([uint64[]]$case.caller)
        $lookup = [Func[int]]{ if ($names.Count -gt 1) { $names.Dequeue() } else { $names.Peek() } }
        $measure = [Func[uint64]]{ if ($caller.Count -gt 1) { $caller.Dequeue() } else { $caller.Peek() } }
        $holderInfo = [Func[string]]{ '' }
        try {
            $receipt = [AgentFixtureQuota]::WaitForQuotaRelease('test-probe', 16384, 0, 500, 'Write refused with Win32 112.',
                $lookup, $measure, $holderInfo)
            if ($case['error'] -or !$receipt.Contains($case.message)) { throw "Unexpected quota release. $receipt" }
        } catch {
            # The poll's IOException retains an inner native lookup error.
            $errorType = $case['error']
            $failure = $_.Exception.InnerException
            if (!$errorType -or !$failure -or !$errorType.IsInstanceOfType($failure) -or
                !$failure.Message.Contains($case.message) -or !$failure.Message.Contains('Write refused with Win32 112.')) { throw }
        }
        Write-Host "Quota sample case $($case.label) passed."
    }

    $directory = [IO.Path]::GetTempPath()
    $null = [AgentFixturePaths]::CheckBuildSpace($directory, 1)
    try {
        $null = [AgentFixturePaths]::CheckBuildSpace($directory, [ulong]::MaxValue)
        throw 'The preflight admitted a build that cannot fit.'
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -isnot [IO.IOException] -or ($cause.HResult -band 0xffff) -ne 112 -or
            !$cause.Message.Contains($directory) -or !$cause.Message.Contains('Win32 112')) { throw }
    }
    $absent = Join-Path $directory ([Guid]::NewGuid().ToString('N'))
    try {
        $null = [AgentFixturePaths]::CheckBuildSpace($absent, 1)
        throw 'Preflight unexpectedly measured a missing directory.'
    } catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -isnot [ComponentModel.Win32Exception] -or !$cause.Message.Contains($absent) -or
            !$cause.Message.Contains("Win32 $($cause.NativeErrorCode)")) { throw }
    }

    & {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $owner = $identity.User
            $defaultFileOwner = $identity.Owner
        } finally { $identity.Dispose() }
        $StateDirectory = Join-Path $directory ([Guid]::NewGuid().ToString('N'))
        $directoryId = [AgentFixtureNative]::CreateOwnedDirectory($StateDirectory, $owner.Value)
        $stateFile = Join-Path $StateDirectory 'state.json'
        $lockPath = Join-Path $StateDirectory 'state.lock'
        $leaf = 'agent-0123456789abcdef0123456789abcdef.vhdx'
        $image = Join-Path $StateDirectory $leaf
        $unlisted = Join-Path $StateDirectory 'other.vhdx'
        $record = @{ version = 1; id = '00112233445566778899aabbccddeeff'; owner = $owner.Value
            account = 'nw23f-00112233445566'; images = @($leaf); tasks = @(); sid = '' }
        $scenario = @{ attached = $false; task = $false }
        function Get-ScheduledTask {
            if ($scenario.task) { @{ TaskName = "$($record.account)-test" } }
        }
        function Get-LocalUser { }
        function Get-DiskImage($ImagePath) {
            @{ ImagePath = $ImagePath; Attached = $scenario.attached; DevicePath = 'fixture' }
        }
        try {
            [IO.File]::WriteAllText($stateFile, (ConvertTo-Json $record))
            [IO.File]::WriteAllText($lockPath, '')
            [IO.File]::WriteAllText($image, 'legacy image')
            [IO.File]::WriteAllText($unlisted, 'unlisted')
            $preview = @(Invoke-AgentFixtureLegacyCleanup $record)
            if (@($preview | Where-Object disposition -eq 'Eligible').Count -ne 3 -or
                @($preview | Where-Object disposition -eq 'Retained').Count -ne 1 -or
                @([IO.Directory]::GetFiles($StateDirectory)).Count -ne 4) {
                throw 'Legacy preview did not preserve and classify the journal, empty lock and images.'
            }
            foreach ($case in @('active lock', 'nonempty lock', 'staged journal', 'registered task', 'attached image')) {
                $held = $null
                $expected = switch ($case) {
                    'active lock' {
                        $held = [IO.File]::Open($lockPath, 'Open', 'ReadWrite', 'None')
                        'Win32 (5|32)|denied|sharing|another process'
                    }
                    'nonempty lock' {
                        [IO.File]::WriteAllText($lockPath, 'foreign')
                        'empty legacy lock'
                    }
                    'staged journal' {
                        [IO.File]::WriteAllText("$stateFile.tmp", 'staged')
                        'Staged journal'
                    }
                    'registered task' {
                        $scenario.task = $true
                        'remains registered'
                    }
                    'attached image' {
                        $scenario.attached = $true
                        'Attached as'
                    }
                }
                try {
                    $null = Invoke-AgentFixtureLegacyCleanup $record -RemoveLegacy
                    throw "Legacy cleanup accepted $case."
                } catch { if ($_.Exception.Message -notmatch $expected) { throw } }
                finally { if ($held) { $held.Dispose() } }
                if (!(Test-AgentFixturePathPresent $stateFile) -or !(Test-AgentFixturePathPresent $image) -or
                    !(Test-AgentFixturePathPresent $lockPath)) { throw "Legacy cleanup deleted an entry with $case." }
                if ($case -eq 'nonempty lock') { [IO.File]::WriteAllText($lockPath, '') }
                if ($case -eq 'staged journal') { [IO.File]::Delete("$stateFile.tmp") }
                $scenario.task = $false
                $scenario.attached = $false
            }
            $removed = @(Invoke-AgentFixtureLegacyCleanup $record -RemoveLegacy)
            if (@($removed | Where-Object disposition -eq 'Removed').Count -ne 3 -or
                @([IO.Directory]::GetFiles($StateDirectory)).Count -ne 1 -or
                [IO.File]::ReadAllText($unlisted) -cne 'unlisted') {
                throw 'Legacy removal did not retire exactly the listed image, journal and empty lock.'
            }
            [IO.File]::WriteAllText($stateFile, (ConvertTo-Json $record))
            [IO.File]::WriteAllText($image, 'legacy image')
            $removed = @(Invoke-AgentFixtureLegacyCleanup $record -RemoveLegacy)
            if (@($removed | Where-Object disposition -eq 'Removed').Count -ne 2 -or
                @([IO.Directory]::GetFiles($StateDirectory)).Count -ne 1) {
                throw 'Legacy removal did not release its temporary lock.'
            }
        } finally { [IO.Directory]::Delete($StateDirectory, $true) }
    }

    & {
        $base = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
        $null = [IO.Directory]::CreateDirectory($base)
        try {
            $file = Join-Path $base 'image.vhdx'
            $original = Join-Path $base 'original.vhdx'
            [IO.File]::WriteAllText($file, 'fixture-created')
            $id = [AgentFixtureNative]::PathIdentity($file, $false)
            [IO.File]::Move($file, $original)
            [IO.File]::WriteAllText($file, 'replacement')
            try {
                [AgentFixtureNative]::DeleteFixturePath($file, $id, $false)
                throw 'Deleted a replacement image.'
            } catch {
                if ($_.Exception.GetBaseException().Message -notmatch 'was replaced') { throw }
            }
            if ([IO.File]::ReadAllText($file) -cne 'replacement') { throw 'Replacement changed during cleanup.' }
            [AgentFixtureNative]::DeleteFixturePath($original, $id, $false)
            if (Test-AgentFixturePathPresent $original) { throw 'Verified image remains after deletion.' }

            $legacyImage = Join-Path $base 'agent-0123456789abcdef0123456789abcdef.vhdx'
            [IO.File]::WriteAllText($legacyImage, 'legacy fixture')
            $legacyId = [AgentFixtureNative]::PathIdentity($legacyImage, $false)
            $held = [IO.File]::Open($legacyImage, 'Open', 'Read', 'ReadWrite,Delete')
            try {
                try {
                    [AgentFixtureNative]::DeleteUnattachedFixtureImage($legacyImage, $legacyId)
                    throw 'Legacy deletion admitted an open backing stream.'
                } catch {
                    $cause = $_.Exception.GetBaseException()
                    if ($cause -isnot [ComponentModel.Win32Exception] -or $cause.NativeErrorCode -ne 32) { throw }
                }
            } finally { $held.Dispose() }
            [AgentFixtureNative]::DeleteUnattachedFixtureImage($legacyImage, $legacyId)
            if (Test-AgentFixturePathPresent $legacyImage) { throw 'Detached legacy image remains after deletion.' }

            $stateFile = Join-Path $base 'state.json'
            $directoryId = [AgentFixtureNative]::PathIdentity($base, $true)
            $owner = @{ Value = 'S-1-5-21-1-2-3-1000' }
            $record = @{ id = '00112233445566778899aabbccddeeff'; owner = $owner.Value; version = 2
                account = 'nw23f-00112233445566'; directory_id = $directoryId; prepared = $false; revision = 1 }
            [IO.File]::WriteAllText("$stateFile.tmp", (ConvertTo-Json $record))
            $recovered = Read-AgentFixtureState $directoryId
            if ($recovered.id -cne $record.id -or (Test-AgentFixturePathPresent "$stateFile.tmp")) {
                throw 'Did not publish the verified interrupted journal.'
            }
            [IO.File]::WriteAllText("$stateFile.tmp", 'foreign bytes')
            try {
                Write-AgentFixtureJournal $record "$stateFile.tmp" $stateFile
                throw 'Accepted a pre-existing journal stage.'
            } catch {
                if ($_.Exception.GetBaseException() -isnot [IO.IOException]) { throw }
            }
            if ([IO.File]::ReadAllText("$stateFile.tmp") -cne 'foreign bytes') { throw 'Journal stage was modified.' }

            $StateDirectory = Join-Path $base 'state'
            $null = [IO.Directory]::CreateDirectory($StateDirectory)
            $alias = Join-Path $base 'junction'
            $null = New-Item -Path $alias -ItemType Junction -Target $StateDirectory
            try {
                $state = @{ volumes = @{} }
                try {
                    Assert-AgentFixtureExternalPath (Join-Path $alias 'build')
                    throw 'Accepted a build alias into disposable state.'
                } catch {
                    if ($_.Exception.Message -notmatch 'resolves inside the disposable fixture state') { throw }
                }
            } finally { [IO.Directory]::Delete($alias) }
        } finally { [IO.Directory]::Delete($base, $true) }
    }

    . (Join-Path $PSScriptRoot '../../../ci/windows-fixtures.ps1')
    $current = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $testOwner = $current.User } finally { $current.Dispose() }
    $testObserverSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-21-1-2-3-1000')
    $package = [Security.Principal.SecurityIdentifier]::new('S-1-15-2-1-2-3-4-5-6-7')
    $other = [Security.Principal.SecurityIdentifier]::new('S-1-15-2-7-6-5-4-3-2-1')
    $exactData = [Collections.Generic.Dictionary[Security.Principal.SecurityIdentifier,int]]::new()
    $exactData.Add($testOwner, 0x1f01ff)
    $exactData.Add($testObserverSid, 0x120089)
    $exactData.Add($package, 0x120089)
    $plain = "O:${testOwner}D:(A;;FA;;;$testOwner)(A;;FR;;;$testObserverSid)(A;;FR;;;$package)"
    foreach ($valid in @($plain, $plain.Replace('(A;;', '(A;ID;'))) {
        if (![AgentFixtureNative]::HasExactDataAcl($valid, $exactData, $testOwner)) {
            throw "Rejected the exact data ACL '$valid'."
        }
    }
    foreach ($bad in @(
        ($plain.Replace("O:${testOwner}", "O:${testObserverSid}"))
        ($plain + '(A;;FA;;;SY)')
        ($plain.Replace("$package)", "$testObserverSid)"))
        ($plain.Replace("(A;;FR;;;$package)", "(A;;FX;;;$package)"))
        ($plain.Replace("(A;;FR;;;$package)", "(A;IO;FR;;;$package)"))
        ($plain.Replace("(A;;FR;;;$package)", "(A;ID;FR;;;$package)"))
        ($plain.Replace("(A;;FR;;;$package)", "(D;;FR;;;$package)"))
    )) {
        if ([AgentFixtureNative]::HasExactDataAcl($bad, $exactData, $testOwner)) {
            throw "Accepted an unexpected data ACL '$bad'."
        }
    }
    $directory = Join-Path $directory ([Guid]::NewGuid().ToString('N'))
    $observerRead = New-FixtureRule $testObserverSid 'ReadAndExecute' 'None'
    $packageRead = New-FixtureRule $package 'ReadAndExecute' 'None'
    $packageModify = New-FixtureRule $package 'Modify' 'None'
    $otherRead = New-FixtureRule $other 'ReadAndExecute' 'None'
    $null = New-FixtureDirectory $directory $testOwner
    try {
        & {
            $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
            try { $agentDataOwner = $identity.Owner } finally { $identity.Dispose() }
            $owner = $testOwner
            $dataView = New-AgentFixtureAgentDirectory (Join-Path $directory 'data') (
                "(A;OIIO;0x120089;;;$testObserverSid)(A;OIIO;0x120089;;;$package)")
            $dataPath = Join-Path $dataView 'token'
            [IO.File]::WriteAllText($dataPath, 'fixture data')
            $readback = [AgentFixtureNative]::FixtureAccessSddl($dataPath, $false)
            if (![AgentFixtureNative]::HasExactDataAcl($readback, $exactData, $testOwner, $agentDataOwner)) {
                throw "Unexpected ACL on a newly created data file. $readback"
            }
        }
        $source = Join-Path $directory 'source'
        [IO.File]::WriteAllText($source, 'staging fixture')
        $sourceAcl = (Get-Acl -LiteralPath $source).Sddl
        foreach ($case in @('missing', 'exact', 'modify', 'other')) {
            $rules = @($observerRead)
            $expected = switch ($case) {
                missing { "Missing ReadAndExecute for package SID $package." }
                exact { $rules += $packageRead }
                modify {
                    $rules += $packageModify
                    "Unexpected ACE for $package ($($packageModify.FileSystemRights))."
                }
                other {
                    $rules += @($packageRead, $otherRead)
                    "Unexpected ACE for $other ($($otherRead.FileSystemRights))."
                }
            }
            $ownerRule = New-FixtureRule $testOwner 'FullControl' 'None'
            $acl = [Security.AccessControl.FileSecurity]::new()
            $acl.SetOwner($testOwner)
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($rule in (@($ownerRule) + $rules)) { $acl.AddAccessRule($rule) }

            $view = Join-Path $directory $case
            $null = New-FixtureDirectory $view $testOwner $rules # also reads back and verifies the directory ACEs
            $dll = Join-Path $directory "$case.dll"
            Copy-AgentFixtureObserverImage $source $dll $acl
            $actual = [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]::new($dll))
            $sections = [Security.AccessControl.AccessControlSections]'Owner,Access'
            if ($actual.GetSecurityDescriptorSddlForm($sections) -cne $acl.GetSecurityDescriptorSddlForm($sections)) {
                throw "DLL ACL readback for '$dll' differs from the requested ACEs."
            }

            foreach ($item in @(@{ path = $view; directory = $true }, @{ path = $dll; directory = $false })) {
                $path = $item.path
                try {
                    [AgentFixtureNative]::RequireAgentReadExecute($path, $item.directory, $testOwner, $testObserverSid, $package)
                    if ($expected) { throw "Accepted an unexpected loader ACL for '$path'." }
                } catch {
                    $cause = $_.Exception.GetBaseException()
                    if (!$expected -or $cause -isnot [UnauthorizedAccessException] -or $cause.Message -cne $expected -or
                        !$_.Exception.Message.Contains($path) -or !$_.Exception.Message.Contains($package.Value)) { throw }
                }
                Write-Host "Agent ACL case $case passed for '$path'."
            }
        }
        if ((Get-Acl -LiteralPath $source).Sddl -cne $sourceAcl) { throw 'Staging modified the source ACL.' }
    } finally { [IO.Directory]::Delete($directory, $true) }
}
if ($ProbeInterruptedBroker) {
    if (!$IsWindows) { throw 'Broker interruption requires Windows.' }
    & {
        $current = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $owner = $current.User
            $creator = $current.Owner.Value
        } finally { $current.Dispose() }
        $StateDirectory = [IO.Path]::GetFullPath($ProbeInterruptedBroker)
        $stateFile = Join-Path $StateDirectory 'state.json'
        $directoryId = [AgentFixtureNative]::PathIdentity($StateDirectory, $true)
        Assert-AgentFixturePrivateDirectory $StateDirectory
        $mutex = [Threading.Mutex]::new($false, "Global\Nacre-W23F-$directoryId")
        $locked = $false
        $ObserverPassword = $null
        try {
            $locked = $mutex.WaitOne(0)
            if (!$locked) { throw 'The broker interruption state is in use.' }
            $state = Read-AgentFixtureState $directoryId
            if ($state.version -ne 2 -or !$state.prepared -or $state.tasks.Count) {
                throw 'Prepare a fresh state for the broker interruption check.'
            }
            $ciHelpers = Join-Path $PSScriptRoot '../../../ci/windows-fixtures.ps1'
            $copy = Join-Path $state.variables['observer'] 'observer.ps1'
            $original = [IO.File]::ReadAllBytes($copy)
            try {
                [IO.File]::AppendAllText($copy, [Environment]::NewLine + '# Stale observer regression')
                try {
                    Assert-AgentFixtureObserverHelpers
                    throw 'Accepted modified observer helper contents.'
                } catch {
                    if ($_.Exception.Message -notmatch 'Observer helper .* is stale or missing') { throw }
                }
            } finally { [IO.File]::WriteAllBytes($copy, $original) }
            Assert-AgentFixtureObserverHelpers
            $account = Assert-AgentFixtureObserverAccount
            $ObserverPassword = New-AgentFixturePassword
            Set-LocalUser -SID $account.SID -Password $ObserverPassword
            Set-FixtureBatchLogon $account.SID $true
            $sid = $account.SID.Value
            $probe = Start-AgentFixtureTask Probe @{ working_directory = $PSHOME }
            try {
                if ((Read-AgentFixtureTask $probe 15).exit -ne 0) { throw 'Limited observer startup probe failed.' }
                $profilePath = Get-AgentFixtureProfilePath $sid (Get-AgentFixtureObserverProfile $sid)
                if (!$profilePath) { throw 'Observer profile path was missing while the lease was open.' }
            } finally { Close-AgentFixtureObserverTask $probe.name }
            $unloaded = @{ sid = $sid; path = $profilePath }
            $null = Wait-AgentFixtureProfileUnload $unloaded ([TimeSpan]::FromSeconds(30)) $null
            $failedLaunch = @{ name = 'failed-launch'; sid = $sid; direct_observer = $true
                execute = (Join-Path $PSHOME ('missing-' + [Guid]::NewGuid().ToString('N') + '.exe'))
                directory = $PSHOME; configuration = (Join-Path $StateDirectory 'unused.json')
                failure = (Join-Path $StateDirectory 'unused.error') }
            try {
                Start-AgentFixtureObserverProcess $failedLaunch $ObserverPassword
                throw 'Created an observer process for a missing image.'
            } catch {
                $cause = $_.Exception.GetBaseException()
                if ($cause -isnot [ComponentModel.Win32Exception] -or $cause.NativeErrorCode -ne 2) { throw }
            } finally { Stop-AgentFixtureObserverLaunch $failedLaunch 0 }
            $null = Wait-AgentFixtureProfileUnload $unloaded ([TimeSpan]::FromSeconds(30)) $null
            $probe = $null
            $blockedResult = New-AgentFixtureExchange $state.variables['observer']
            $blockedMarker = Join-Path $blockedResult 'started'
            $null = [IO.Directory]::CreateDirectory($blockedMarker)
            try {
                $probe = Start-AgentFixtureTask Probe @{ working_directory = $PSHOME } $blockedResult
                throw 'Observer started despite a directory at its startup marker path.'
            } catch {
                if (!$_.Exception.Message.Contains("Rename fixture marker '$blockedMarker.tmp' to '$blockedMarker'") -or
                    $_.Exception.Message -notmatch 'HRESULT 0x8007[0-9A-F]{4}') { throw }
            } finally { if ($probe) { Close-AgentFixtureObserverTask $probe.name } }
            $null = Wait-AgentFixtureProfileUnload $unloaded ([TimeSpan]::FromSeconds(30)) $null
            if ($script:observerProcesses.Count -or $state.tasks.Count) { throw 'A startup failure retained an observer lease.' }
            Write-Host 'Limited observer startup and failure receipt passed.'
            foreach ($force in @($false, $true)) {
                $tag = [Guid]::NewGuid().ToString('N')
                $packageProfileName = "Nacre.W23F.$tag"
                $package = [AgentFixtureNative]::ProfileSid($packageProfileName)
                $path = Join-Path $StateDirectory "profile-$tag"
                $state.profile_controls[$path] = ''
                Save-State
                $null = New-AgentFixtureAgentDirectory $path "(A;;0x100020;;;$sid)(A;OIIO;0x120089;;;$sid)"
                $id = [AgentFixtureNative]::PathIdentity($path, $true)
                $state.profile_controls[$path] = $id
                Save-State
                $status = New-AgentFixtureAgentDirectory (Join-Path $path 'status') "(A;;0x1200ab;;;$sid)(A;OIIO;0x13019f;;;$sid)"
                $config = @{
                    control = $path; profile = $packageProfileName; package = $package; creator = $creator; volume = ''
                    profile_control = $path; control_id = $id; status_path = $status
                    status_id = [AgentFixtureNative]::PathIdentity($status, $true)
                }
                $broker = Start-AgentFixtureTask Agent $config
                $saved = $state.tasks[$broker.name]
                if ($broker.ready -cne $package -or !(Get-AgentFixtureProfileStatus $saved 'created')) {
                    throw 'Broker did not durably create the expected AppContainer.'
                }
                if ($force) { Stop-AgentFixtureObserverLaunch $saved 0 }
                Close-AgentFixtureObserverTask $broker.name
                if ($script:observerProcesses.ContainsKey($broker.name) -or $state.tasks.Contains($broker.name) -or
                    (Test-AgentFixturePathPresent $path)) {
                    throw 'Broker task or profile record survived cleanup.'
                }
                $null = Wait-AgentFixtureProfileUnload $unloaded ([TimeSpan]::FromSeconds(30)) $null
                Write-Host "Broker AppContainer retirement passed. Forced stop $force."
            }
        } finally {
            if ($ObserverPassword) { $ObserverPassword.Dispose() }
            if ($locked) { $mutex.ReleaseMutex() }
            $mutex.Dispose()
        }
    }
}
Write-Host 'Fixture result checks passed.'
