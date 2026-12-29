function Get-AgentFixtureAgentDiagnosticName {
    param([string] $Trial)
    "pilot_agent_native_isolation ($Trial)"
}

function Get-AgentFixtureAgentTrialEvidence {
    param([string] $Output, [string] $Trial)
    $records = [regex]::Matches($Output, '(?im)^Startup trial [^\r\n]*')
    if ($records.Count -ne 1) { return }
    $caller = if ($Trial -cin @('Controller', 'NoJobController')) { 'Controller' } else { 'Observer' }
    $trialName = [regex]::Escape($Trial)
    $pattern = "^Startup trial $trialName\. Caller: $caller\. Caller job: (True|False)\. " +
        'Fixture job: (True|False)\. Handle list: (?:True|False)\. Child policy: (?:True|False)\. ' +
        'AppContainer: (?:True|False)\. Attribute count: ([0-9]+)\.$'
    $record = [regex]::Match($records[0].Value, $pattern)
    if (!$record.Success -or ($Trial -ceq 'NoJobController' -and $record.Groups[1].Value -cne 'False')) {
        return
    }
    @{
        Trial = $Trial
        Caller = $caller
        CallerInJob = $record.Groups[1].Value -ceq 'True'
        FixtureJob = $record.Groups[2].Value -ceq 'True'
        AttributeCount = [int]$record.Groups[3].Value
    }
}
