#Requires -Version 7.0
param(
    [Parameter(Mandatory)] [ValidateSet('SSH', 'Task')] [string] $Context,
    [Parameter(Mandatory)] [string] $StateDirectory,
    [Parameter(Mandatory)] [string] $BuildDirectory,
    [Parameter(Mandatory)] [string] $SummaryDirectory,
    [string] $Target
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3
. (Join-Path $PSScriptRoot 'agent-results.ps1')
$caseName = 'pilot_agent_native_isolation'
$runDirectory = Join-Path $SummaryDirectory "$Context-$([Guid]::NewGuid().ToString('N'))"
$null = New-Item -ItemType Directory -Path $runDirectory
$runDirectory = (Resolve-Path -LiteralPath $runDirectory).ProviderPath
Write-Host "Agent comparison receipts will be written to '$runDirectory'."

function Invoke-AgentTrial {
    param([string] $Name, [string] $Trial)
    $options = @{
        StateDirectory = $StateDirectory
        BuildDirectory = $BuildDirectory
        SummaryPath = Join-Path $runDirectory "$Name.json"
    }
    if ($Target) { $options.Target = $Target }
    $failure = $null
    try {
        if ($Trial) {
            & (Join-Path $PSScriptRoot 'fixtures.ps1') @options -Phase Run -Test $caseName `
                -AgentLoaderSnaps -AgentStartupTrial $Trial | Out-Host
        } else {
            & (Join-Path $PSScriptRoot 'test-agent-noninteractive.ps1') @options | Out-Host
        }
    } catch { $failure = $_.Exception.Message }

    $status = 'unavailable'
    $exitStatus = $imageHash = $workerInJob = $profileFacts = $cleanup = $null
    $attributeCount = $childPolicyAbi = $childPolicyRestricted = $fixtureJob = $creationFlags = $null
    $childCreation = $childCreationError = $activeProcessLimit = $native = $null
    $childProbe = $Trial -cin @('JobChildControl', 'JobChildDenial')
    $preflight = $false
    if ([IO.File]::Exists($options.SummaryPath)) {
        $receipt = Get-Content -Raw -LiteralPath $options.SummaryPath | ConvertFrom-Json -AsHashtable
        if ($Context -eq 'Task' -and $receipt.in_job) { throw 'The scheduled controller must be job-free.' }
        $expectedTest = if ($Trial) { Get-AgentFixtureAgentDiagnosticName $Trial } else { $caseName }
        $rows = @($receipt.tests)
        if ($rows.Count -eq 1 -and $rows[0].test -ceq $expectedTest) {
            $row = $rows[0]
            $status = $row.status
            $output = $row['output']
            if ($output -cmatch '(?m)^PID [0-9]+ exit status (0x[0-9A-F]{8})\.\r?$') { $exitStatus = $Matches[1] }
            if ($output -cmatch '(?m)^Agent image SHA256 ([0-9A-F]{64})\.\r?$') { $imageHash = $Matches[1] }
            if ($output -cmatch '(?m)^Suspended worker in any job: (True|False)\.\r?$') {
                $workerInJob = $Matches[1] -ceq 'True'
            }
            if ($Trial) { $native = Get-AgentFixtureAgentTrialEvidence $output $Trial }
            if ($native) {
                $fixtureJob = $native.FixtureJob
                $attributeCount = $native.AttributeCount
                $childPolicyAbi = $output -cmatch '(?m)^Child-process policy DWORD 0x00000001, cbSize 4\.\r?$'
                $childPolicyRestricted = $output -cmatch '(?m)^Suspended worker child-process creation is restricted\.\r?$'
            }
            if ($output -cmatch '(?m)^Worker CreateProcessW flags (0x[0-9A-F]{8}), lpDesktop NULL, .+\.\r?$') {
                $creationFlags = $Matches[1]
            }
            if ($output -cmatch '(?m)^Suspended worker job has kill on close, active process limit 1 and no breakaway\.\r?$') {
                $activeProcessLimit = 1
            } elseif ($output -cmatch '(?m)^Suspended worker job has kill on close, no active process limit and no breakaway\.\r?$') {
                $activeProcessLimit = 0
            }
            if ($output -cmatch '(?m)^Worker CreateProcessW denied \(Win32 (5|1816)\)\.\r?$') {
                $childCreationError = [int]$Matches[1]
                $childCreation = "denied (Win32 $childCreationError)"
            } elseif ($output -cmatch '(?m)^Worker CreateProcessW succeeded and the suspended child was terminated\.\r?$') {
                $childCreation = 'created and terminated'
            }
            $expectedMode = switch -CaseSensitive ($Trial) {
                { $_ -cin @('ObserverToken', 'NoAttributes', 'ChildPolicyOnly', 'ChildPolicyHandles', 'WindowlessChildPolicy') } { 'ObserverToken' }
                { !$_ -or $childProbe } { 'LpacRegistryRead' }
                default { 'AppContainer' }
            }
            $preflight = $output -cmatch "(?m)^Suspended worker token $expectedMode, capabilities "
            $profileFacts = @(("$output`n$($row['reason'])") -split '\r?\n' | Where-Object {
                $_ -cmatch '^(Launch user (SID |logon ID )|User hive mounted |Profile SID derivation |CreateAppContainerProfile |Profile storage folder |Owned AppContainer profile )'
            })
            $cleanup = $row['cleanup_error']
            if ($cleanup) { $failure = $cleanup }
            elseif ($row['reason']) { $failure = $row.reason }
            if ($failure -and $status -ceq 'passed') { $status = 'failed' }
            $qualification = if ($childProbe) { 'child-creation' } else { 'startup-only' }
            if ($Trial -and (!$native -or ($status -ceq 'passed' -and $row['qualification'] -cne $qualification))) {
                $status = 'failed'
                $failure = "Expected unique native trial and caller evidence for '$Trial' in a $qualification receipt."
            } elseif (!$Trial -and ($row['harness_pass'] -isnot [bool] -or !$row['harness_pass'] -or $row['qualification'])) {
                $status = 'failed'
                $failure = 'Expected a pass from the ordinary Rust harness.'
            }
        } else {
            $failure = "Expected exactly one result for '$expectedTest'."
        }
    }
    [pscustomobject]@{
        Trial = $Name
        NativeTrial = if ($native) { $native.Trial }
        Caller = if ($native) { $native.Caller }
        CallerInJob = if ($native) { $native.CallerInJob }
        Status = $status
        DebugExit = $exitStatus
        Preflight = $preflight
        StartedCleanly = if ($Trial -and !$childProbe) { $native -and $preflight -and $exitStatus -ceq '0x00000000' } else { $null }
        ImageSha256 = $imageHash
        WorkerInJob = $workerInJob
        FixtureJob = $fixtureJob
        CreationFlags = $creationFlags
        AttributeCount = $attributeCount
        ChildPolicyDwordVerified = $childPolicyAbi
        ChildPolicyRestricted = $childPolicyRestricted
        ActiveProcessLimit = $activeProcessLimit
        ChildCreation = $childCreation
        ChildCreationError = $childCreationError
        Profile = $profileFacts
        CleanupError = $cleanup
        Receipt = $options.SummaryPath
        Failure = $failure
    }
}

$launcher = $env:NACRE_TEST_AGENT_LAUNCHER
$trials = [Collections.Generic.List[object]]::new()
$startupControlsVerified = $false
$jobFreeStartupVerified = $null
$windowlessPolicyReproduced = $false
$windowlessComparisonComplete = $false
$childCreationVerified = $false
try {
    Remove-Item Env:NACRE_TEST_AGENT_LAUNCHER -ErrorAction SilentlyContinue
    # Each entry gives the trial, attribute count, child policy and explicit worker job.
    $startupVariants = [ordered]@{
        'a-app-container' = @('Baseline', 4, $true, $true)
        'e-observer-token' = @('ObserverToken', 3, $true, $true)
        'f-no-job' = @('NoJob', 3, $true, $false)
        'g-default-handles' = @('DefaultHandles', 3, $true, $true)
        'h-no-policies' = @('NoPolicies', 3, $false, $true)
        'j-no-attributes' = @('NoAttributes', 0, $false, $false)
        'k-child-policy-only' = @('ChildPolicyOnly', 1, $true, $false)
        'l-child-policy-and-handles' = @('ChildPolicyHandles', 2, $true, $false)
        'm-child-policy-and-container' = @('ChildPolicyContainer', 2, $true, $false)
    }
    if ($Context -eq 'Task') {
        $startupVariants['f-no-job-controller'] = @('NoJobController', 3, $true, $false)
    }
    $startup = @{}
    $verifiedStartup = @{}
    foreach ($variant in $startupVariants.GetEnumerator()) {
        $name, $attributes, $policy, $job = $variant.Value
        $trial = Invoke-AgentTrial $variant.Key $name
        $trials.Add($trial)
        $startup[$variant.Key] = $trial
        $flags = if ($attributes) { '0x0008040E' } else { '0x0000040E' }
        $verified = $trial.StartedCleanly -and $trial.Status -ceq 'passed' -and
            $trial.ImageSha256 -and $trial.ImageSha256 -ceq $startup['a-app-container'].ImageSha256 -and
            $trial.CreationFlags -ceq $flags -and $trial.AttributeCount -eq $attributes -and
            $trial.ChildPolicyDwordVerified -eq $policy -and $trial.ChildPolicyRestricted -eq $policy -and
            $trial.FixtureJob -eq $job -and $null -ne $trial.WorkerInJob -and (!$job -or $trial.WorkerInJob)
        $verifiedStartup[$variant.Key] = $verified
        if ($name -ceq 'NoJobController') { $jobFreeStartupVerified = $verified -and $trial.WorkerInJob -eq $false }
    }
    $startupControlsVerified = $verifiedStartup.Count -eq $startupVariants.Count -and $false -notin $verifiedStartup.Values

    $detached = $startup['k-child-policy-only']
    $windowless = Invoke-AgentTrial 'p-windowless-child-policy' 'WindowlessChildPolicy'
    $trials.Add($windowless)
    $windowlessPolicyReproduced = $windowless.NativeTrial -ceq 'WindowlessChildPolicy' -and
        $windowless.Status -ceq 'failed' -and $windowless.DebugExit -ceq '0xC0000142'
    $windowlessComparisonComplete = $windowless.NativeTrial -ceq 'WindowlessChildPolicy' -and
        $windowless.Preflight -and !$windowless.CleanupError -and
        $windowless.CreationFlags -ceq '0x08080406' -and $windowless.FixtureJob -eq $false -and
        $null -ne $windowless.WorkerInJob -and $windowless.WorkerInJob -eq $detached.WorkerInJob -and
        $windowless.ImageSha256 -ceq $detached.ImageSha256 -and $windowless.AttributeCount -eq 1 -and
        $windowless.ChildPolicyDwordVerified -and $windowless.ChildPolicyRestricted -and
        ($windowlessPolicyReproduced -or ($windowless.Status -ceq 'passed' -and $windowless.StartedCleanly))

    $control = Invoke-AgentTrial 'n-job-child-control' 'JobChildControl'
    $trials.Add($control)
    $denial = Invoke-AgentTrial 'o-job-child-denial' 'JobChildDenial'
    $trials.Add($denial)
    $childCreationVerified = $control.Status -ceq 'passed' -and $denial.Status -ceq 'passed' -and
        $control.Preflight -and $denial.Preflight -and $control.WorkerInJob -and $denial.WorkerInJob -and
        $control.ActiveProcessLimit -eq 0 -and $denial.ActiveProcessLimit -eq 1 -and
        $control.ImageSha256 -and $control.ImageSha256 -ceq $denial.ImageSha256 -and
        $control.DebugExit -ceq '0x00000000' -and $control.ChildCreation -ceq 'created and terminated' -and
        $denial.ChildCreationError -and $denial.DebugExit -ceq ('0x{0:X8}' -f $denial.ChildCreationError)

    $ordinary = Invoke-AgentTrial 'ordinary'
    $trials.Add($ordinary)
} finally {
    $env:NACRE_TEST_AGENT_LAUNCHER = $launcher
    $trials | Format-Table Trial, Status, DebugExit, StartedCleanly, FixtureJob, WorkerInJob, ChildCreation -AutoSize | Out-Host
    [pscustomobject]@{
        Context = $Context
        StartupControlsVerified = $startupControlsVerified
        JobFreeStartupVerified = $jobFreeStartupVerified
        WindowlessComparisonComplete = $windowlessComparisonComplete
        WindowlessPolicyReproduced = $windowlessPolicyReproduced
        ChildCreationVerified = $childCreationVerified
        Trials = $trials.ToArray()
    } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $runDirectory 'comparison.json')
}

if ($ordinary.Status -cne 'passed') { throw "The ordinary isolation row did not pass. See '$runDirectory'." }
if ($Context -eq 'Task' -and !$jobFreeStartupVerified) { throw "The scheduled worker did not prove job-free startup. See '$runDirectory'." }
if (!$startupControlsVerified) { throw "The detached startup controls did not pass. See '$runDirectory'." }
if (!$windowlessComparisonComplete) { throw "The windowless child-process policy comparison is incomplete. See '$runDirectory'." }
if (!$childCreationVerified) { throw "The matched workers did not prove child creation was blocked by the one-process job. See '$runDirectory'." }
