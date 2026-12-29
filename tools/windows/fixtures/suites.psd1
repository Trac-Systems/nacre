@{
    Suites = @(
        @{ Package = 'nacre-host'; Target = 'lib'; Select = '^windows::(commit|files|fence|pipe|process)::tests::win_'; Needs = @('NACRE_TEST_FILE_ROOT') }
        @{ Package = 'nacre-host'; Target = 'publish'; Select = '.'; Needs = @('NACRE_TEST_FILE_ROOT') }
        @{ Package = 'nacre-host'; Target = 'windows_capacity'; Select = 'win_disk_quota_and_allocation$'; Expected = @('native::win_disk_quota_and_allocation'); Needs = @('observer', 'NACRE_TEST_QUOTA_ROOT') }
        @{ Package = 'nacre-host'; Target = 'windows_commit'; Select = '.'; Expected = @('powercut_guest_driver'); Needs = @('NACRE_TEST_FILE_ROOT') }
        @{ Package = 'nacre-host'; Target = 'windows_files'; Select = '.'; Needs = @('NACRE_TEST_FILE_ROOT') }
        @{ Package = 'nacre-host'; Target = 'windows_pipe'; Select = '.'; Needs = @('NACRE_TEST_FILE_ROOT') }
        @{ Package = 'nacre-host'; Target = 'windows_process'; Select = '.'; Expected = @(
            'win_job_fence_second_user', 'win_job_fence_checks_registered_leases_before_handoff'
        ); Needs = @('NACRE_TEST_FILE_ROOT') }
        @{ Package = 'nacre-store'; Target = 'lib'; Select = '^disk::tests::(win_|store_crash_child$)'; Needs = @('NACRE_TEST_STORE_ROOT') }
        @{ Package = 'nacre-store'; Target = 'disk'; Select = '.'; Needs = @('NACRE_TEST_STORE_ROOT') }
        @{ Package = 'nacre-order'; Target = 'lib'; Select = '^node::(archive::tests::(win_archive_|archive_allowances_|catalog_finishes_)|tests::win_archive_)'; Needs = @('NACRE_TEST_ARCHIVE_ROOT') }
        @{ Package = 'nacre-export'; Target = 'lib'; Select = '^tests::(win_(tokenizer_source_|export_no_replace$)|bridge::(win_export_copy_across_volumes|export_publication_cold_restart)$)'; Needs = @('TEMP') }
        @{ Package = 'nacre-p2p'; Target = 'lib'; Select = 'pilot_sync_exact_install|supervisor::windows::(seen::)?tests::win_|windows_seen_pipe_preserves_binary_id_and_error_kind$'; Needs = @('NACRE_TEST_FILE_ROOT') }
        @{ Package = 'nacre-p2p'; Target = 'integration'; Select = '.'; Needs = @('NACRE_TEST_FILE_ROOT', 'NACRE_TEST_BARE')
            Expected = @(
                'local_publish_deliver_home_router_off', 'local_publish_deliver_home_router_on',
                'pilot_private_pair', 'pilot_private_pair_supervisor_restart',
                'relay_modes_are_unavailable', 'supervisor_auth_restart_health_and_cleanup', 'wrong_local_peer_and_second_start',
                'supervisor_delivers_full_domain_list', 'main_refuses_wrong_server_before_start',
                'main_rejects_ready_false_and_premature_frames', 'main_rejects_second_ready_and_reused_core_handle',
                'windows::win_sidecar_clock_and_domain_hex', 'windows::win_sidecar_minimal_environment_private_pair_restart',
                'windows::win_supervisor_truncated_frame_retry_and_blocked_reader', 'windows::win_supervisor_crash_reaps_grandchild'
            )
        }
        @{ Package = 'nacre-p2p'; Target = 'recovery'; Select = '^durable_ranges_release_pending_work_and_resume_only_verified_offsets$'; Needs = @('NACRE_TEST_FILE_ROOT') }
        @{ Package = 'nacre'; Target = 'windows_wallet'; Select = '.'; Expected = @('windows_wallet_conpty', 'win_wallet_long_name_storage_before_prompts', 'windows_wallet_full_volume_existing_lease', 'windows_wallet_cold_restart',
            'win_wallet_pinned_reader_requires_an_explicit_retry', 'win_wallet_disk_failure_preserves_pending_intent',
            'win_wallet_reuses_paid_stage_after_the_published_name_is_lost', 'win_standalone_wallet_sharing_is_busy'); Needs = @('NACRE_TEST_FILE_ROOT') }
        @{ Package = 'nacre'; Target = 'pilot_account'; Select = '.'; Expected = @('wallet_file_exchange'); Needs = @('NACRE_TEST_FILE_ROOT') }
        @{ Package = 'nacre'; Target = 'pilot_agent'; Select = '.'; Expected = @('pilot_agent_native_isolation', 'pilot_agent_isolated_child'); Needs = @('TEMP') }
        @{ Package = 'nacre'; Target = 'interface_inventory'; Select = '.'; Expected = @('rust_registries_match_c07'); Needs = @('NACRE_TEST_PYTHON') }
    )
    Cases = @{
        'native::win_disk_quota_and_allocation' = @{ Role = 'Quota' }
        win_private_creation_two_sids_before_first_byte_and_dacl_downgrade = @{
            Needs = @('observer', 'NACRE_TEST_ACL_EXCHANGE'); Role = 'Acl'
        }
        win_pipe_second_sid_and_unauthorized_instance = @{
            Needs = @('observer', 'NACRE_TEST_PIPE_EXCHANGE'); Role = 'Pipe'
        }
        win_job_fence_repeats_recovery_with_fresh_roots = @{ Role = 'RunIgnored' }
        win_job_fence_second_user = @{
            Needs = @('observer', 'NACRE_TEST_FENCE_EXCHANGE'); Role = 'Fence'
        }
        win_names_reparse_and_short_aliases = @{ Needs = @('8.3') }
        win_cross_volume_and_unsupported_paths = @{
            Needs = @('NACRE_TEST_FILE_OTHER_ROOT', 'NACRE_TEST_FILE_UNSUPPORTED_ROOT')
        }
        'disk::tests::win_store_rejects_reparse_roots_and_duplicate_segment_ids' = @{
            Needs = @('NACRE_TEST_STORE_SHORT_ROOT', 'NACRE_TEST_STORE_CASE_ROOT')
        }
        'tests::win_tokenizer_source_accepts_junction_and_short_directory_name' = @{
            Needs = @('NACRE_TEST_FILE_ROOT', '8.3', 'NACRE_TEXT_TOKENIZER_DIR')
        }
        'tests::win_export_no_replace' = @{ Needs = @('8.3', 'NACRE_EXPORT_TEST_CASE_DIR') }
        'tests::bridge::win_export_copy_across_volumes' = @{ Needs = @('NACRE_EXPORT_TEST_OTHER_VOLUME') }
        'supervisor::windows::tests::win_supervisor_final_request_restarts' = @{ Needs = @('NACRE_TEST_BARE') }
        'supervisor::windows::tests::win_supervisor_cleanup_deadline_holds_owner' = @{ Needs = @('NACRE_TEST_BARE') }
        'supervisor::tests::windows_seen_pipe_preserves_binary_id_and_error_kind' = @{ Needs = @('NACRE_TEST_BARE') }
        win_process_detached_console_descendant = @{ Role = 'DetachedConsole' }
        windows_wallet_private_console = @{ Needs = @('NACRE_TEST_INTERACTIVE_CONSOLE'); Role = 'Interactive' }
        windows_wallet_conpty = @{ Needs = @('job-free'); Role = 'RunIgnored' }
        windows_wallet_prepare_private_parent = @{ Role = 'PrivateParent' }
        win_wallet_long_name_storage_before_prompts = @{ Needs = @('file-root-512'); Role = 'Unit512' }
        windows_wallet_rejects_foreign_owner = @{ Needs = @('observer'); Role = 'Foreign' }
        windows_wallet_full_volume = @{ Needs = @('NACRE_TEST_WALLET_FULL_ROOT'); Role = 'RunIgnored' }
        windows_wallet_full_volume_existing_lease = @{ Needs = @('NACRE_TEST_WALLET_FULL_LEASE_ROOT'); Role = 'RunIgnored' }
        pilot_agent_native_isolation = @{ Role = 'Agent' }
        win_pipe_remote_rejection_with_same_owner_control = @{
            Open = 'Needs a second Windows host and a successful authenticated remote same-owner control pipe. See ci/windows-fixtures.ps1 -Observer Remote.'
        }
        windows_wallet_cold_restart = @{ Role = 'WalletRestart' }
        powercut_guest_driver = @{ Open = 'Needs the external host and acknowledgement log used by tools/windows/powercut.ps1.' }
        'disk::tests::store_crash_child' = @{ Open = 'Subprocess entry point. Its parent tests drive process cuts. Cold-power mode needs the separate archive store power-cut evidence.' }
        wallet_file_exchange = @{
            Open = 'Run wallet_file_exchange with --exact --ignored and set NACRE_TEST_WALLET_EXCHANGE to a private fixture directory and NACRE_TEST_WALLET_EXCHANGE_PHASE as listed in Exchange. Record all three runs and both transfers.'
            Exchange = @(
                @{ Platform = 'Unix'; Phase = 'write' }
                @{ From = 'Unix'; To = 'Windows'; File = 'unix.nbe' }
                @{ Platform = 'Windows'; Phase = 'exchange' }
                @{ From = 'Windows'; To = 'Unix'; File = 'windows.nbe' }
                @{ Platform = 'Unix'; Phase = 'read' }
            )
        }
        lease_child = @{ Open = 'Subprocess entry point driven by the parent lease test.' }
        read_verified_current_writer_child = @{ Open = 'Subprocess entry point driven by win_read_verified_current_detects_publication_during_check.' }
    }
}
