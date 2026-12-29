#Requires -Version 7.0
<#
.SYNOPSIS
Run the Windows account-context suites in one account context.

.DESCRIPTION
Runs on a native Windows 11 ARM64 test host. A copy of this script placed
anywhere inside a checkout works too: it uses the nearest folder above it that
holds ci/verify-windows.py as the checkout. The fixture root Q:\suites\<context>
(Q:\suites\user for the standard context) must exist. Each suite writes
<suite>.summary.txt and <suite>.log under Q:\suites\<context>\run-<id>. Setup,
summaries and suite logs record revision=<full SHA> for
tools/windows/collect.py. Every suite runs even after
an earlier one fails, and a cargo call that names several test binaries uses
--no-fail-fast so that each binary reports.

.EXAMPLE
pwsh -NoLogo -NoProfile -File tools\windows\run-windows-all.ps1 -Context ssh
#>
param(
    [Parameter(Mandatory)]
    [ValidateSet('ssh', 'task', 'standard')]
    [string] $Context
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$Context = $Context.ToLowerInvariant()

function Invoke-Check {
    param(
        [string] $Exe,
        [string[]] $Arguments,
        [string[]] $Pass = @(),
        [string] $InventoryEntry,
        [switch] $NoCapture
    )

    $command = "$Exe $($Arguments -join ' ')"
    "Running $command" | Tee-Object -FilePath $log -Append | Out-Host
    $patterns = @{}
    $testEnd = if ($NoCapture) { ' \.\.\.' } else { ' \.\.\. ok$' }
    foreach ($test in $Pass) {
        $patterns[$test] = '^test (?:.*::)?' + [regex]::Escape($test) + $testEnd
    }
    if ($InventoryEntry) {
        $patterns[$InventoryEntry] = '^' + [regex]::Escape($InventoryEntry) + '$'
    }

    $seen = [Collections.Generic.HashSet[string]]::new()
    $results = [Collections.Generic.List[string]]::new()
    # Record the exit code so later commands and suites still run after a failure.
    $PSNativeCommandUseErrorActionPreference = $false
    & $Exe @Arguments 2>&1 | Tee-Object -FilePath $log -Append | ForEach-Object {
        $line = [string] $_
        foreach ($name in $patterns.Keys) {
            if ($line -match $patterns[$name]) { [void] $seen.Add($name) }
        }
        if ($line -match '^test result:') { $results.Add($line) }
        Write-Host $line
    }
    $code = $LASTEXITCODE

    Add-Content -LiteralPath $log -Value "Exit $code | $command"
    Add-Content -LiteralPath $summary -Value "Exit $code | $command"
    foreach ($result in $results) { Add-Content -LiteralPath $summary -Value $result }
    if ($code -ne 0) { $failures.Add("Exit $code | $command") }
    foreach ($name in $patterns.Keys) {
        if (!$seen.Contains($name)) { $failures.Add("Missing result for $name") }
    }
}

function Invoke-Suite([string] $Suite, [scriptblock] $Checks) {
    $log = Join-Path $output "$Suite.log"
    $summary = Join-Path $output "$Suite.summary.txt"
    $failures = [Collections.Generic.List[string]]::new()
    $header = @(
        "Suite=$Suite Context=$Context User=$($identity.Name) Elevated=$elevated"
        "revision=$revision"
    )
    Set-Content -LiteralPath $log -Value $header
    Set-Content -LiteralPath $summary -Value ($header + "Log=$log")
    $env:NACRE_TEST_ACCOUNT_ROOT = $work
    try {
        & $Checks
    } catch {
        $failures.Add($_.ToString())
        Add-Content -LiteralPath $log -Value $_.ToString()
    }

    if ($failures.Count -eq 0) {
        Add-Content -LiteralPath $summary -Value 'Status=PASS'
        Write-Host "$Suite PASS"
    } else {
        Add-Content -LiteralPath $summary -Value $failures.ToArray()
        Add-Content -LiteralPath $summary -Value 'Status=FAIL'
        $failedSuites.Add($Suite)
        Write-Host "$Suite FAIL (see $summary)"
    }
}

function Install-Sidecar([string] $Suite, [switch] $ShowVersion) {
    $bare = (Resolve-Path -LiteralPath 'sidecar/node_modules/bare-runtime-win32-arm64/bin/bare.exe').Path
    Invoke-Check python.exe @('-B', 'ci/verify-windows.py', '--machine', $bare, '--target', $target)
    if ($ShowVersion) { Invoke-Check $bare @('--version') }

    $env:NACRE_TEST_SIDECAR_PACKAGE = Join-Path $work "$Suite-sidecar"
    New-Item -ItemType Directory -Path $env:NACRE_TEST_SIDECAR_PACKAGE | Out-Null
    # package.json makes Bare load main.js and test/testnet.js as ES modules.
    $bundle = 'sidecar/main.js', 'sidecar/package.json', 'sidecar/src', 'sidecar/vendor', 'sidecar/test',
        'sidecar/node_modules'
    Copy-Item -LiteralPath $bundle -Destination $env:NACRE_TEST_SIDECAR_PACKAGE -Recurse
    Copy-Item -LiteralPath $bare -Destination (Join-Path $env:NACRE_TEST_SIDECAR_PACKAGE 'bare.exe')
}

$repo = $PSScriptRoot
while (!(Test-Path -LiteralPath (Join-Path $repo 'ci/verify-windows.py') -PathType Leaf)) {
    $parent = Split-Path -Parent $repo
    if (!$parent) { throw "No nacre checkout holds $PSCommandPath" }
    $repo = $parent
}
$fixtureContext = if ($Context -eq 'standard') { 'user' } else { $Context }
$run = (Resolve-Path -LiteralPath (Join-Path 'Q:\suites' $fixtureContext)).Path
$suffix = [guid]::NewGuid().ToString('N').Substring(0, 8)
$work = Join-Path $run "j-$suffix"
$output = (New-Item -ItemType Directory -Path (Join-Path $run "run-$suffix")).FullName
$setupLog = Join-Path $output 'setup.log'
$failedSuites = [Collections.Generic.List[string]]::new()
$target = 'aarch64-pc-windows-msvc'
$workCreated = $false

Write-Host "Results in $output"
Push-Location -LiteralPath $repo
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $osArch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    $processArch = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture
    "Context=$Context User=$($identity.Name) Elevated=$elevated OS=$osArch Process=$processArch" |
        Tee-Object -FilePath $setupLog | Out-Host
    $revision = git rev-parse HEAD
    git rev-parse --short HEAD | Tee-Object -FilePath $setupLog -Append | Out-Host
    "revision=$revision" | Tee-Object -FilePath $setupLog -Append | Out-Host
    foreach ($suite in 'approved-roots', 'durable-state', 'connections', 'terminal', 'daemon-startup', 'client-interfaces', 'agent-files', 'interface-parity') {
        Set-Content -LiteralPath (Join-Path $output "$suite.summary.txt") -Value @(
            "Suite=$suite Context=$Context User=$($identity.Name) Elevated=$elevated"
            "revision=$revision"
            "Status=NOT RUN (see $setupLog)"
        )
    }
    whoami.exe /user | Tee-Object -FilePath $setupLog -Append | Out-Host
    whoami.exe /groups | Tee-Object -FilePath $setupLog -Append | Out-Host
    if ($osArch -ne 'Arm64' -or $processArch -ne 'Arm64') {
        throw 'Use native ARM64 Windows and native ARM64 PowerShell'
    }
    if (($Context -eq 'task') -ne $elevated) {
        throw 'Use the elevated task account for task and the standard accounts for ssh and standard'
    }

    $finder = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
    $vs = & $finder -latest -products '*' -property installationPath
    $vcVersion = (Get-Content -LiteralPath "$vs\VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt" -Raw).Trim()
    $vc = "$vs\VC\Tools\MSVC\$vcVersion"
    $sdk = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots').KitsRoot10
    $sdkVersion = '10.0.26100.0'
    $env:VCToolsInstallDir = "$vc\"
    $env:WindowsSdkDir = $sdk
    $env:WindowsSDKVersion = "$sdkVersion\"
    $env:INCLUDE = "$vc\include;$sdk\Include\$sdkVersion\ucrt;$sdk\Include\$sdkVersion\shared;$sdk\Include\$sdkVersion\um;$sdk\Include\$sdkVersion\winrt"
    $env:LIB = "$vc\lib\arm64;$sdk\Lib\$sdkVersion\ucrt\arm64;$sdk\Lib\$sdkVersion\um\arm64"
    $env:PATH = @(
        "$vc\bin\Hostarm64\arm64"
        "$sdk\bin\$sdkVersion\arm64"
        "$vs\VC\Tools\Llvm\ARM64\bin"
        "$vs\VC\Tools\Llvm\bin"
        "$vs\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin"
        "$vs\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja"
        "$env:ProgramFiles\LLVM\bin"
        "$env:USERPROFILE\.cargo\bin"
        $env:PATH
    ) -join ';'
    $env:CC = 'clang-cl'
    $env:CXX = 'clang-cl'
    $env:CMAKE_GENERATOR = 'Ninja'
    $env:RUSTUP_TOOLCHAIN = "1.99.1-$target"
    $env:CARGO_BUILD_TARGET = $target
    $env:CARGO_NET_OFFLINE = 'true'
    $env:CARGO_TERM_COLOR = 'never'
    $env:NACRE_TEST_ALLOW_BIND_SKIP = '0'
    $env:NACRE_TEXT_TOKENIZER_DIR = (Resolve-Path -LiteralPath '.local/inputs/tokenizer').Path
    $env:NACRE_TEST_PYTHON = (Get-Command python.exe).Source

    $version = rustc -vV
    $version | Tee-Object -FilePath $setupLog -Append | Out-Host
    if ($version -notcontains "host: $target") { throw "Expected Rust host $target" }
    $tools = @('cargo.exe', 'cl.exe', 'link.exe', 'lib.exe', 'mt.exe', 'clang.exe', 'clang-cl.exe', 'cmake.exe', 'ninja.exe')
    Get-Command -Name $tools |
        Select-Object -Property @('Name', 'Source') | Out-String | Tee-Object -FilePath $setupLog -Append | Out-Host

    New-Item -ItemType Directory -Path $work | Out-Null
    $workCreated = $true
    $env:TEMP = $work
    $env:TMP = $work
    $env:CARGO_TARGET_DIR = Join-Path $work 't'
    $env:NACRE_TEST_TEMP_ROOT = $work

    $bin = 'test', '--locked', '-p', 'nacre', '--bin', 'nacre'
    $integration = 'test', '--locked', '-p', 'nacre'
    $serial = '--test-threads=1'
    $approval = 'approval_cli_accepts_only_yes_with_a_logical_newline'
    $approvalTest = $integration + @('--test', 'windows_terminal', '--', $approval, '--exact', '--ignored', $serial)
    $terminalTest = 'private_terminal_driver_keeps_input_and_transcript_separate'
    $startup = 'cli_and_authorized_mcp_report_transport_startup'
    $dashboard = 'win_dashboard_exchange_sets_cookie_and_checks_csrf'
    $tokenizerInputs = '-B', 'ci/verify-windows.py', '--tokenizer-inputs', $env:NACRE_TEXT_TOKENIZER_DIR

    Invoke-Suite approved-roots {
        $env:NACRE_TEST_ACCOUNT_ROOT = $run
        $env:NACRE_TEST_ACCOUNT_MUTATING = Join-Path $run 'mutating'
        $env:NACRE_TEST_ACCOUNT_FOREIGN = Join-Path $run 'foreign'
        $observer = [Security.Principal.NTAccount]::new($env:COMPUTERNAME, 'nacre-w17-observer')
        $env:NACRE_TEST_ACCOUNT_OBSERVER_SID = $observer.Translate([Security.Principal.SecurityIdentifier]).Value
        Invoke-Check cargo.exe ($bin + @('local::roots::tests', '--', $serial, '--show-output')) -Pass @(
            'win_approved_roots'
            'win_approved_roots_pins_path_writer'
            'win_approved_roots_refuse_device_and_reparse_paths'
            'win_approved_roots_utf8_and_ntfs_lengths'
            'win_approved_roots_disposable_accounts'
            'win_private_directory_accepts_the_earlier_inherited_file_entry'
        )
        Invoke-Check cargo.exe ($bin + @('local::private::tests', '--', $serial, '--show-output')) -Pass @(
            'win_private_publication'
            'win_private_publication_bootstrap_stays_in_grants_until_rename'
            'win_private_publication_generation_lease_handoff'
            'win_private_publication_delete_on_close_and_redo'
            'win_private_publication_effective_profile'
            'win_private_publication_disposable_accounts'
        )
    }

    Invoke-Suite durable-state {
        $env:NACRE_TEST_STATE_ROOT = $env:USERPROFILE
        Invoke-Check cargo.exe ($bin + @('--', 'local::journal::', 'local::objects::', 'local::jobs::',
            'local::obligations::', 'win_host_state', $serial)) -Pass @(
            'killed_compactions_reopen_without_losing_reservations'
            'sealed_one_link_object_keeps_concurrent_pinned_readers'
            'replaced_index_rejects_transposed_slots_and_reopens_original_pages'
            'killed_publications_reopen_with_the_previous_or_complete_record'
            'recovery_can_be_killed_while_cleaning_or_replaying_a_stage'
            'win_host_state_reopens_configuration_without_stale_activity'
            'win_host_state_does_not_report_a_killed_miner_live'
        )
    }

    Invoke-Suite connections {
        Invoke-Check cargo.exe ($bin + @('--', 'local::connection::', 'local::auth::', 'local::client::',
            'local::admit::', 'local::grants::', 'local::telemetry::', 'local::capacity::', $serial)) -Pass @(
            'win_pipe_attachment'
            $dashboard
            'win_admission_measures_transport_handles_and_memory'
            'win_accept_recovery'
            'win_one_pipe_read_survives_cancellation'
            'win_paused_create_process_does_not_inherit_the_data_lease'
            'win_policy_reload_after_memory_pressure'
            'win_peak_resident_measurement_preserves_native_failure'
            'measures_this_process_peak_resident_memory'
        )
    }

    Invoke-Suite terminal {
        Invoke-Check cargo.exe ($integration + @('--test', 'windows_terminal', '--', $serial)) -Pass @(
            'windows_conpty_has_independent_streams_and_refuses_redirected_input'
            'native_bootstrap_shim_keeps_arguments_and_writes_only_the_domain'
            'cargo_resolves_the_reported_executable'
            'private_fixture_tree_and_test_home_are_scoped'
            'pause_checkpoint_requires_release_and_confirms_termination'
        )
        Invoke-Check cargo.exe $approvalTest -Pass $approval
        Invoke-Check cargo.exe ($bin + @('local::launcher::approvals::tests', '--', $serial)) -Pass @(
            'approval_file_includes_the_128_kib_boundary'
            'approval_writer_refuses_incompatible_lease_and_retries'
        )
        $interface = $integration + @('--test', 'interface')
        Invoke-Check cargo.exe ($interface + @('--', '--list')) -InventoryEntry "$($terminalTest): test"
        Invoke-Check cargo.exe ($interface + @($terminalTest)) -Pass $terminalTest
    }

    Invoke-Suite daemon-startup {
        Invoke-Check python.exe $tokenizerInputs
        Install-Sidecar daemon-startup -ShowVersion
        Invoke-Check cargo.exe ($bin + @('--', 'local::daemon::', 'local::launch_job::',
            '--include-ignored', $serial, '--nocapture')) -NoCapture -Pass @(
            $startup
            'physical_data_path_and_pipe_addresses_are_independent'
            'startup_preflight_reports_a_live_archive_writer_as_busy'
            'bare_discovery_refuses_missing_and_invalid_package_before_storage'
            'private_runtime_addon_loads_for_the_owner_and_admits_no_other_account'
            'ready_pipe_distinguishes_one_extra_missing_and_closed'
            'launch_intent_publication_is_atomic_and_reclaims_an_abandoned_stage'
            'reading_launch_progress_does_not_block_exit_publication'
            'dead_generations_wait_for_the_launch_lease_and_keep_full_exit_dword'
            'ready_status_refuses_missing_same_file_edits_and_replacement'
            'transport_startup_spends_one_thirty_second_window'
        )
    }

    Invoke-Suite client-interfaces {
        Invoke-Check python.exe $tokenizerInputs
        Invoke-Check cargo.exe ($bin + @('--', 'local::registry::', 'local::launcher::', 'local::cli::',
            'local::mcp::', $serial)) -Pass 'win_launcher_uses_the_approved_pipe_and_keeps_each_handle_scoped'
        Invoke-Check cargo.exe ($integration + @('--no-fail-fast', '--test', 'cli', '--test', 'mcp',
            '--test', 'interface_inventory')) -Pass @(
            'version_is_explicit_success'
            'stdio_lists_manifest_tools_with_input_output_and_authority_metadata'
            'rust_registries_match_c07'
        )
        Invoke-Check cargo.exe ($bin + @('--', 'local::codec::', 'local::schema::', 'local::page::',
            'failure::', 'status::tests::', $serial))
        Invoke-Check cargo.exe ($bin + @('--', "local::connection::windows::tests::$dashboard",
            '--exact', $serial)) -Pass $dashboard
        Invoke-Check cargo.exe $approvalTest -Pass $approval
        Invoke-Check cargo.exe ($bin + @('--', 'local::readiness::pilot_stage_attempt_union',
            'local::spend::generic_journal_limit_clears_an_earlier_storage_refusal', '--exact', $serial)) -Pass @(
            'pilot_stage_attempt_union'
            'generic_journal_limit_clears_an_earlier_storage_refusal'
        )
        Install-Sidecar client-interfaces
        Invoke-Check cargo.exe ($bin + @('--', "local::daemon::tests::$startup", '--exact', '--ignored',
            $serial, '--show-output')) -Pass $startup
    }

    Invoke-Suite agent-files {
        # The same-volume test opens both roots through the native fixed-NTFS check.
        $env:NACRE_TEST_ACCOUNT_ROOT = $run
        $env:NACRE_TEST_AGENT_OTHER_VOLUME = 'S:\'
        Invoke-Check cargo.exe ($bin + @('agent::', '--', $serial, '--show-output')) -Pass @(
            'win_agent_private_delivery'
            'win_system_directory_uses_stored_case'
            'win_publication_fixture_releases_root_handles_before_removal'
            'publication_comparison_can_run_while_scheduler_is_unlocked'
            'win_agent_archive_restart'
            'staged_transaction_decodes_from_zero_even_if_the_cursor_is_elsewhere'
            'win_agent_ntfs_scratch_charges_allocation_and_quota_growth'
            'win_agent_fixture_tree_pins_input_files_and_directories'
            'win_agent_same_volume_charges_outstanding_work_once'
            'win_agent_data_approval_uses_the_checked_private_configuration'
            'win_agent_legacy_inventory_reports_scratch_shortage'
        )
    }

    Invoke-Suite interface-parity {
        # The discovered-cases test lists every case it could not prove here.
        # --no-fail-fast: a failing interface binary must not stop the others.
        Invoke-Check python.exe $tokenizerInputs
        Install-Sidecar interface-parity
        Invoke-Check cargo.exe ($integration + @('--no-fail-fast', '--test', 'interface', '--test', 'fixture_driver',
            '--test', 'tokenizer_memory', '--test', 'windows_parity', '--', $serial, '--nocapture')) -NoCapture -Pass @(
            'discovered_cases_cover_enabled_operations_and_aliases'
            'c07_rejects_corrupted_inventory_copies'
            'c07_reads_non_ascii_inventory_text_through_a_cp1252_stdin'
            'enabling_an_operation_requires_both_its_own_cases_and_alias_cases'
            'full_error_comparison_rejects_changes_with_the_same_code'
            $terminalTest
            'shipping_binary_contains_no_fixture_controls'
            'fixture_guards_reject_non_test_and_release_builds'
            'pinned_tokenizer_fits_recorded_heap_budget'
            'heap_budgets_are_inclusive_maxima'
            'shipping_routes_match_the_recorded_revision'
            'shipping_mcp_lists_exactly_the_inventory_and_no_hidden_entries'
            'route_differences_name_os_gaps_separately_from_changed_replies'
        )
    }
} catch {
    Add-Content -LiteralPath $setupLog -Value $_.ToString()
    throw
} finally {
    Pop-Location
    if ($workCreated) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}

if ($failedSuites.Count -gt 0) {
    throw "Failed fixture suites $($failedSuites -join ', '). Results in $output"
}
