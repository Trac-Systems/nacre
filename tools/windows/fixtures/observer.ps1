#Requires -Version 7.0
param([Parameter(Mandatory)] [string] $Configuration, [Parameter(Mandatory)] [string] $FailurePath)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
Set-StrictMode -Version 3
try {
    $helper = Join-Path $PSScriptRoot 'windows-fixtures.ps1'
    try { . $helper }
    catch { throw [IO.IOException]::new("Load observer fixture helper '$helper'.", $_.Exception) }
    try { $config = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Configuration)) -AsHashtable }
    catch { throw [IO.IOException]::new("Read observer configuration '$Configuration'.", $_.Exception) }
    $result = $config.result
    $who = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $isAdministrator = [Security.Principal.WindowsPrincipal]::new($who).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)
        if ($who.User.Value -cne $config.sid -or $isAdministrator) {
            throw "Verify observer identity for '$Configuration'. Expected standard SID $($config.sid), observed $($who.User.Value) (administrator $isAdministrator)."
        }
        if ($config.version -ne 18) { throw 'Observer configuration requires fixture helper version 18.' }
        $native = Join-Path $PSScriptRoot 'Native.cs'
        try { Add-Type -Path $native }
        catch { throw [IO.IOException]::new("Compile observer native helper '$native'.", $_.Exception) }
        if ([AgentFixturePaths]::FixtureVersion -ne $config.version) { throw 'Stale loaded fixture helpers.' }
        [AgentFixtureNative]::AssertObserverDesktop()
        if ($config.role -eq 'Agent') {
            if ($config['startup_trial'] -cin @('Controller', 'NoJobController')) {
                throw 'The controller trial requires the elevated controller.'
            }
            Invoke-FixtureAgentBroker $config
            return
        }

        Write-FixtureMarker (Join-Path $result 'started') $who.User.Value
        switch ($config.role) {
            Probe {
                if ([Environment]::CurrentDirectory -ine $config.working_directory) {
                    throw "Unexpected observer working directory $([Environment]::CurrentDirectory)."
                }
                $hive = [AgentFixtureNative]::UserHiveLoaded($config.sid)
                Write-FixtureMarker (Join-Path $result 'user-hive') ([string]$hive)
                Write-FixtureMarker (Join-Path $result 'logon-id') ([AgentFixtureNative]::TokenLogonId($who.AccessToken))
            }
            Acl {
                try { Invoke-AclObserver $config.exchange $config.root $who.User $config.owner }
                catch {
                    Write-FixtureMarker (Join-Path $config.exchange 'observer-error') $_.Exception.Message
                    throw
                }
            }
            Pipe {
                Invoke-PipeObserver $config.exchange 'second-sid' $who.User.Value
            }
            Foreign {
                $stage = New-FixtureDirectory (Join-Path $result 'wallet') $who.User @((New-FixtureRule $config.owner))
                $file = Join-Path $stage 'foreign.nbe'
                $acl = [Security.AccessControl.FileSecurity]::new()
                $acl.SetOwner($who.User)
                $acl.SetAccessRuleProtection($true, $false)
                $acl.AddAccessRule((New-FixtureRule $who.User 'FullControl' 'None'))
                $acl.AddAccessRule((New-FixtureRule $config.owner 'Read,Delete' 'None'))
                $stream = [IO.FileSystemAclExtensions]::Create([IO.FileInfo]::new($file),
                    'CreateNew', 'Write', 'None', 4096, 'None', $acl)
                try {
                    $bytes = [Text.Encoding]::UTF8.GetBytes('disposable foreign-owned wallet')
                    $stream.Write($bytes, 0, $bytes.Length)
                } finally { $stream.Dispose() }
                if ((Get-Acl -LiteralPath $file).GetOwner([Security.Principal.SecurityIdentifier]) -ne $who.User) {
                    throw 'The foreign file does not have the observer owner.'
                }
            }
            { $_ -in @('Fence', 'Quota') } {
                foreach ($variable in $config.variables.GetEnumerator()) {
                    [Environment]::SetEnvironmentVariable($variable.Key, $variable.Value)
                }
                if ($config.role -eq 'Quota') {
                    $quota = $config.variables.NACRE_TEST_QUOTA_ROOT
                    if (!(Test-Path -LiteralPath $quota)) { $null = New-FixtureDirectory $quota $who.User }
                    $proof = [AgentFixtureQuota]::RunProbe($quota, $config.unit, $config.quota_limit, $who.User)
                    Write-FixtureMarker (Join-Path $result 'quota-ready') $proof
                }
                $stdout = Join-Path $result 'output'
                $stderr = Join-Path $result 'stderr'
                & $config.image --exact $config.test --include-ignored --test-threads=1 --nocapture --color never > $stdout 2> $stderr
                $code = $LASTEXITCODE
                Write-FixtureMarker (Join-Path $result 'done') ([string] $code)
                exit $code
            }
            default { throw "Unknown observer role $($config.role)." }
        }
        Write-FixtureMarker (Join-Path $result 'done') '0'
    } finally { $who.Dispose() }
} catch {
    $cause = $_.Exception.GetBaseException()
    $code = if ($cause -is [ComponentModel.Win32Exception]) { "Win32 $($cause.NativeErrorCode)" }
        else { 'HRESULT 0x{0:X8}' -f $cause.HResult }
    $detail = "Observer '$PSCommandPath' with configuration '$Configuration' failed ($code). $($_.Exception.Message)"
    $detail += "`n$($_.InvocationInfo.PositionMessage)`n$($_.ScriptStackTrace)"
    [IO.File]::WriteAllText("$FailurePath.tmp", $detail)
    [IO.File]::Move("$FailurePath.tmp", $FailurePath)
    exit 1
}
