//! Host-only keyless mining and guarded shutdown on the private archive.
//!
//! The node supervisor serves the checked archive. The production mining
//! supervisor starts only from the typed host `mining run` arm with the
//! host-configured payout. The real `node/stop` owner asks the recovery owner,
//! which refuses while edit or exam openings are pending and reports the
//! nearest Deadline. The edit record is a real prepared commitment recovered
//! from its durable enrollment journal and adopted by the obligations owner
//! with its exact protected opening bytes. Exam duties reach the guard through
//! the production exam source, which checks each record's seal against the
//! archive's ledger. The fixture exam seal IDs are not escrowed on this archive
//! (it has no funded signer), so the source keeps them pending.

mod tests {
    use std::{
        ffi::OsString,
        path::PathBuf,
        time::{Duration, Instant},
    };

    use nacre_codec::Hash;
    use nacre_order::node::At;
    use nacre_text::Tokenizer;

    use crate::{
        failure::Failure,
        lifecycle::tests::{self as lifecycle, Approved, Inputs},
        local::{cli::private_archive as cli, manifest::schema::Code},
    };

    const PAYOUT: Hash = [0x73; 32];
    const OTHER: Hash = [0x74; 32];
    const OPERATIONS: &[&str] = &["node/status", "node/stop", "work/mining-status"];
    const ARCHIVE: [&str; 4] = ["--kind", "archive", "--check", "all"];
    const EXAM: Hash = [0x51; 32];
    const TIED: Hash = [0x52; 32];
    /// Protected exam post bytes the owner keeps until its opening.
    const EXAM_POST: &[u8] = b"protected exam post opening";

    fn mining_args(approved: &Approved, extra: &[&str]) -> Vec<OsString> {
        let mut args = ["mining", "run", "--data"].map(OsString::from).to_vec();
        args.push(approved.path.as_os_str().to_owned());
        args.extend(extra.iter().map(OsString::from));
        args
    }

    fn code(result: Result<cli::Miner, Failure>) -> Code {
        match result {
            Ok(_) => panic!("mining started"),
            Err(error) => error.details().1,
        }
    }

    /// The template time for the child of `parent`, on the fixture clock.
    fn child_time(parent: At) -> u64 {
        lifecycle::GENESIS_TIME_MS + 600_000 * (parent.height + 1)
    }

    fn head(status: &serde_json::Value) -> (String, String) {
        let head = &status["data"]["head"];
        (
            head["height"].as_str().unwrap().to_owned(),
            head["block_id"].as_str().unwrap().to_owned(),
        )
    }

    async fn status(serving: &cli::Serving, handle: &str) -> serde_json::Value {
        let status = serving.unix_request(handle, "node/status").await.unwrap();
        assert_eq!(status["ok"], true, "{status}");
        status
    }

    /// The host publication read by the remote `work/mining-status` owner.
    async fn mining_status(serving: &cli::Serving, handle: &str) -> serde_json::Value {
        let body = format!(r#"{{"payout":"{}"}}"#, lifecycle::hex(&PAYOUT));
        serving
            .post(handle, "work/mining-status", body.as_bytes())
            .await
            .unwrap()
    }

    /// The exact shared Busy envelope with the nearest Deadline.
    fn busy(deadline: &serde_json::Value) -> serde_json::Value {
        serde_json::json!({"ok": false, "error": {
            "code": "busy",
            "message": "The operation is busy.",
            "hint": "",
            "deadline": deadline,
        }})
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pilot_lifecycle_guarded_stop() {
        // The edit obligation comes from a durable recovery record.
        let (_record, edit, opening) =
            crate::training::recovery::tests::recovered_edit_with_material();
        let approved = Approved::new();
        let d3 = PathBuf::from(
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned profile 0 directory"),
        );
        assert_eq!(Tokenizer::load(&d3).unwrap().id(), nacre_text::TOKENIZER_ID);
        let inputs = Inputs::public(&d3);
        lifecycle::stage(&approved.path, &d3, &inputs);
        let mut opened = approved.open(&ARCHIVE, &inputs).unwrap();
        lifecycle::settle(&mut opened);
        let genesis = opened.at;
        opened.extend(24, OTHER).unwrap();
        lifecycle::settle(&mut opened);
        approved.grant(genesis, OPERATIONS);
        let serving = opened.serve().await.unwrap();
        let attach = serving.attach(OPERATIONS, 3_600, |_| ()).await.unwrap();
        let handle = attach["data"]["handle"].as_str().unwrap().to_owned();
        let first = status(&serving, &handle).await;
        assert_eq!(head(&first).0, "24");

        // Only the approved local host starts mining. No MCP launcher or
        // remote row exists, and a remote route is not found.
        assert_eq!(cli::mining_surfaces(), (false, false));
        let remote = serving.tcp(&handle, "mining/run").await.unwrap();
        assert_eq!(remote["error"]["code"], "not-found", "{remote}");
        let payout = lifecycle::hex(&PAYOUT);
        let other = lifecycle::hex(&OTHER);
        // Unconfigured, then the configured payout only.
        assert_eq!(
            code(cli::mine(
                &mining_args(&approved, &["--payout", &payout]),
                &approved.config,
                &serving
            )),
            Code::PermissionDenied
        );
        serving.configure_mining(PAYOUT).unwrap();
        for (extra, expected) in [
            (&["--payout", other.as_str()][..], Code::PermissionDenied),
            // An explicit grant must equal the configured grant.
            (
                &["--payout", payout.as_str(), "--grant", other.as_str()][..],
                Code::PermissionDenied,
            ),
            (&[][..], Code::InvalidArgument),
            (
                &["--payout", payout.as_str(), "--payout", payout.as_str()][..],
                Code::InvalidArgument,
            ),
            (
                &["--payout", payout.as_str(), "--unknown", "1"][..],
                Code::InvalidArgument,
            ),
        ] {
            let result = cli::mine(&mining_args(&approved, extra), &approved.config, &serving);
            assert_eq!(code(result), expected, "{extra:?}");
        }
        // Another approved root is not this node's host.
        let elsewhere = Approved::new();
        let mut args = ["mining", "run", "--data"].map(OsString::from).to_vec();
        args.push(elsewhere.path.as_os_str().to_owned());
        args.extend(["--payout", &payout].map(OsString::from));
        assert_eq!(
            code(cli::mine(&args, &elsewhere.config, &serving)),
            Code::PermissionDenied
        );
        // The served root renamed and another approved directory at its
        // path: the path matches, the opened directory does not. The miner
        // refuses before it locks or writes anything in the replacement.
        {
            use std::os::unix::fs::DirBuilderExt;

            let moved = approved.path.with_extension("served");
            std::fs::rename(&approved.path, &moved).unwrap();
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&approved.path)
                .unwrap();
            let replaced = cli::mine(
                &mining_args(&approved, &["--payout", &payout]),
                &approved.config,
                &serving,
            );
            let written = std::fs::read_dir(&approved.path).unwrap().count();
            std::fs::remove_dir(&approved.path).unwrap();
            std::fs::rename(&moved, &approved.path).unwrap();
            assert_eq!(code(replaced), Code::PermissionDenied);
            assert_eq!(written, 0, "the replacement root stays untouched");
        }
        let start = Instant::now();
        let mut miner = cli::mine(
            &mining_args(&approved, &["--payout", &payout]),
            &approved.config,
            &serving,
        )
        .unwrap();
        println!("mining start took {:?}", start.elapsed());
        // One foreground runner holds the host publication.
        assert_eq!(
            code(cli::mine(
                &mining_args(&approved, &["--payout", &payout]),
                &approved.config,
                &serving
            )),
            Code::Busy
        );
        let idle = miner.view().unwrap();
        println!("idle host view {idle:?}, delays {}", miner.delays());
        // A refresh on the same head releases its held tickets before
        // asking for the current jobs, so unfinished delay jobs stay
        // issued across repeated refreshes.
        let delays = miner.delays();
        assert!(delays > 0, "pending delay jobs at height 24");
        for _ in 0..2 {
            miner.refresh().unwrap();
            assert_eq!(miner.delays(), delays);
        }
        let tip = blake3::Hash::from_hex(head(&first).1).unwrap();
        assert_eq!(idle.parent, *tip.as_bytes());
        assert_eq!(idle.payout, PAYOUT);
        assert_eq!(idle.template, None);
        assert!(idle.locked, "no automatic unlock");
        let remote = mining_status(&serving, &handle).await;
        println!("remote idle mining status {remote}");
        assert_eq!(remote["ok"], true, "{remote}");
        assert_eq!(remote["data"]["payout"], payout);
        assert_eq!(remote["data"]["mode"], "idle");
        assert_eq!(remote["data"]["template"], serde_json::Value::Null);
        assert_eq!(remote["data"]["configured"], serde_json::Value::Null);
        assert_eq!(remote["data"]["at"], first["data"]["head"]);

        // One keyless rowless search on the checked parent. While the
        // worker holds the template, the host view shows the zero-nonce
        // template ID, rowless mode, payout and locked signer.
        let parent = opened_at(&first, genesis);
        let mut seen = Vec::new();
        let mut published = None;
        let search = Instant::now();
        let mined = tokio::task::block_in_place(|| {
            miner.search(child_time(parent), 0, 256, |miner, nonce| {
                seen.push((nonce, miner.view().unwrap()));
                // The daemon reads the host publication while the worker
                // waits at its first nonce.
                if published.is_none() {
                    published = Some(
                        tokio::runtime::Handle::current()
                            .block_on(mining_status(&serving, &handle)),
                    );
                }
            })
        })
        .unwrap();
        println!(
            "rowless search took {:?}, checkpoints {}, result {mined:?}",
            search.elapsed(),
            seen.len()
        );
        let cli::Mined::Staged(mined_at) = mined else {
            panic!("256 nonces at difficulty 8 found no hit: {mined:?}");
        };
        assert_eq!(mined_at.height, 25);
        let (_, view) = seen.first().expect("at least one worker checkpoint");
        assert_eq!(view.parent, *tip.as_bytes());
        assert_eq!(view.payout, PAYOUT);
        assert_eq!(view.mode, Some("rowless"));
        assert!(view.locked);
        let template = view.template.expect("zero-nonce template ID");
        assert!(seen.iter().all(|(_, seen)| seen == view));
        let published = published.expect("a checkpoint read the publication");
        println!("remote mining status during the search {published}");
        assert_eq!(published["ok"], true, "{published}");
        assert_eq!(published["data"]["mode"], "rowless", "{published}");
        assert_eq!(published["data"]["template"], lifecycle::hex(&template));
        assert_eq!(published["data"]["at"], first["data"]["head"]);
        assert_eq!(published["data"]["active"], true);
        assert_eq!(published["data"]["required"], "0");
        assert_eq!(published["data"]["bond"], "0");
        // The exit cleared the candidate.
        let cleared = mining_status(&serving, &handle).await;
        assert_eq!(cleared["data"]["mode"], "idle", "{cleared}");
        assert_eq!(cleared["data"]["template"], serde_json::Value::Null);
        let after = status(&serving, &handle).await;
        assert_eq!(
            head(&after),
            ("25".into(), lifecycle::hex(&mined_at.block_id))
        );
        assert_ne!(
            lifecycle::hex(&mined_at.block_id),
            lifecycle::hex(&template)
        );
        // The published parent moved. The old scope is stale and cannot
        // issue work until the host refreshes.
        let stale = miner.view().unwrap();
        assert_eq!(stale.parent, mined_at.block_id);
        assert_eq!(stale.template, None);
        let next = child_time(mined_at);
        assert_eq!(
            tokio::task::block_in_place(|| miner.search(next, 0, 1, |_, _| ())),
            Ok(cli::Mined::Stale)
        );
        miner.refresh().unwrap();

        // A reorganization while a search is in flight: the hit is
        // dropped at completion and the heavier fork stays selected.
        let mut fork = None;
        let mined = tokio::task::block_in_place(|| {
            miner.search(next, 0, 256, |_, _| {
                if fork.is_none() {
                    fork = Some(serving.stage(Some(23), 3, OTHER).unwrap());
                }
            })
        })
        .unwrap();
        let fork = fork.expect("a checkpoint staged the fork");
        assert_eq!(fork.height, 26);
        assert_eq!(mined, cli::Mined::Stale);
        let reorganized = status(&serving, &handle).await;
        assert_eq!(
            head(&reorganized),
            ("26".into(), lifecycle::hex(&fork.block_id))
        );
        miner.refresh().unwrap();
        assert_eq!(miner.view().unwrap().parent, fork.block_id);

        // Pending openings: none, then one exam before assignment.
        let starts = serving.trial_starts().unwrap();
        println!("trial starts at the fork tip: {starts:?}");
        serving.enroll(EXAM, false, None, EXAM_POST).unwrap();
        let reply = serving.unix_request(&handle, "node/stop").await.unwrap();
        assert_eq!(reply, busy(&serde_json::Value::Null));
        let pending = status(&serving, &handle).await;
        assert_eq!(pending["data"]["pending"], serde_json::Value::Null);
        assert!(
            pending["data"]["warning"]
                .as_str()
                .unwrap()
                .contains("Protected work")
        );
        // Assigned to the newest live trial: the exam's Deadline. A second
        // exam on the same trial ties.
        let trial = serving.trial(*starts.end()).unwrap();
        serving.assign(EXAM, trial).unwrap();
        let deadline = serving.nearest().unwrap().expect("assigned deadline");
        assert_eq!(
            serving.unix_request(&handle, "node/stop").await.unwrap(),
            busy(&deadline)
        );
        serving.enroll(TIED, false, Some(trial), EXAM_POST).unwrap();
        assert_eq!(serving.nearest().unwrap().as_ref(), Some(&deadline));
        assert_eq!(
            serving.tcp(&handle, "node/stop").await.unwrap(),
            busy(&deadline)
        );
        // An edit on the oldest live trial: the nearer of its landing and
        // the exams' last opening height is reported.
        let later = serving.trial(*starts.start()).unwrap();
        serving
            .adopt(
                &crate::training::recovery::Duty {
                    trial: Some(later),
                    ..edit.clone()
                },
                &opening,
            )
            .unwrap();
        let nearest = serving.nearest().unwrap().unwrap();
        println!("exam deadline {deadline}, nearest with edit {nearest}");
        let due = |value: &serde_json::Value, edit: bool| -> u64 {
            let field = if edit { "last" } else { "draw_height" };
            let height: u64 = value[field].as_str().unwrap().parse().unwrap();
            if edit { height } else { height - 1 }
        };
        let exam_due = due(&deadline, false);
        let edit_due = due(&serving.deadline(later), true);
        let expected = if edit_due < exam_due {
            serving.deadline(later)
        } else {
            deadline.clone()
        };
        assert_eq!(nearest, expected);
        assert_eq!(
            serving.unix_request(&handle, "node/stop").await.unwrap(),
            busy(&nearest)
        );
        let pending = status(&serving, &handle).await;
        assert_eq!(pending["data"]["pending"], nearest);

        // Before, at and after the nearest due height: a timeout never
        // settles a record, so stop stays busy with the same Deadline.
        let tip: u64 = head(&pending).0.parse().unwrap();
        let nearest_due = exam_due.min(edit_due);
        println!("tip {tip}, nearest due {nearest_due}");
        assert!(tip < nearest_due, "the deadline is ahead of the tip");
        assert!(nearest_due - tip <= 64, "the due height is reachable");
        serving.stage(None, nearest_due - tip, OTHER).unwrap();
        for step in 0..2 {
            let at = status(&serving, &handle).await;
            assert_eq!(head(&at).0, (nearest_due + step).to_string());
            assert_eq!(
                serving.unix_request(&handle, "node/stop").await.unwrap(),
                busy(&nearest),
                "due + {step}"
            );
            serving.stage(None, 1, OTHER).unwrap();
        }

        // A client that disconnects before the reply changes nothing.
        serving.stop_and_disconnect(&handle).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!serving.stopping().unwrap());
        assert_eq!(
            serving.unix_request(&handle, "node/stop").await.unwrap(),
            busy(&nearest)
        );

        // Forced interruption with pending work and a running miner. The
        // records survive and the restarted node alerts on them.
        let before = status(&serving, &handle).await;
        drop(miner);
        serving.interrupt().await;
        let mut reopened = approved.open(&ARCHIVE, &inputs).unwrap();
        let restarted = lifecycle::settle(&mut reopened);
        assert_eq!(head(&restarted), head(&before));
        assert_eq!(restarted["data"]["pending"], nearest);
        assert!(
            restarted["data"]["warning"]
                .as_str()
                .unwrap()
                .contains("Protected work")
        );
        let serving = reopened.serve().await.unwrap();
        let attach = serving.attach(OPERATIONS, 3_600, |_| ()).await.unwrap();
        let handle = attach["data"]["handle"].as_str().unwrap().to_owned();
        // The adopted edit keeps its exact protected opening bytes.
        assert_eq!(serving.material(edit.id).unwrap(), opening);
        // Repeated stop after the interruption: still busy. The host
        // publication reads stopped, and nothing unlocked a signer.
        assert_eq!(
            serving.unix_request(&handle, "node/stop").await.unwrap(),
            busy(&nearest)
        );
        let remote = mining_status(&serving, &handle).await;
        assert_eq!(remote["data"]["mode"], "idle", "{remote}");
        assert_eq!(remote["data"]["active"], false, "{remote}");
        assert_eq!(remote["data"]["template"], serde_json::Value::Null);

        // Clear the records. The miner restarts stopped and locked.
        for id in [EXAM, TIED, edit.id] {
            serving.settle(id).unwrap();
        }
        assert_eq!(serving.nearest().unwrap(), None);
        let mut miner = cli::mine(
            &mining_args(&approved, &["--payout", &payout]),
            &approved.config,
            &serving,
        )
        .unwrap();
        let view = miner.view().unwrap();
        assert!(view.locked);
        assert_eq!(view.template, None);

        // A clear stop accepted while VM work is in flight. The next
        // worker checkpoint cancels the scope, and the stopped node
        // refuses a concurrent obligation under the admission lock.
        let parent = opened_at(&status(&serving, &handle).await, genesis);
        let mut accepted = None;
        let drain = Instant::now();
        let mined = tokio::task::block_in_place(|| {
            miner.search(child_time(parent), 0, 1 << 20, |_, _| {
                if accepted.is_none() {
                    let reply = tokio::runtime::Handle::current()
                        .block_on(serving.unix_request(&handle, "node/stop"))
                        .unwrap();
                    accepted = Some(reply);
                }
            })
        })
        .unwrap();
        assert_eq!(
            accepted,
            Some(serde_json::json!({"ok": true, "data": {"accepted": true}}))
        );
        assert_eq!(mined, cli::Mined::Stale);
        assert!(serving.stopping().unwrap());
        // The trusted entry checks the stop flag inside the admission lock
        // and writes no block after the accepted stop.
        let refused = serving.stage(None, 1, OTHER).unwrap_err();
        assert_eq!(refused.details().1, Code::Busy);
        // A repeated stop finds admission blocked or the socket gone.
        match serving.unix_request(&handle, "node/stop").await {
            Ok(reply) => assert_eq!(reply["error"]["code"], "busy", "{reply}"),
            Err(error) => assert!(
                matches!(error.details().1, Code::MissingData | Code::Unavailable),
                "{error:?}"
            ),
        }
        let released = serving.closed().await.unwrap();
        assert_eq!(released.enroll_after_stop(), Err(Code::Busy));
        assert_eq!(released.holders(), 2);
        // The stores stay held until the mining supervisor drains.
        let busy_writer = approved
            .preflight(&ARCHIVE, |_| panic!("second writer before release"))
            .unwrap_err();
        assert_eq!(busy_writer.details().1, Code::Busy);
        let drained = miner.drain().unwrap();
        println!("drain after accepted stop took {:?}", drain.elapsed());
        assert_eq!(drained, Some((true, [0, 0])));
        assert_eq!(released.holders(), 1);
        drop(released);
        assert!(matches!(
            cli::request(&approved.config, &approved.path).await,
            Err(Failure::DaemonUnavailable)
        ));

        // Reopen without stale work: the head is unchanged, no record is
        // pending and the host publication reads stopped.
        let mut reopened = approved.open(&ARCHIVE, &inputs).unwrap();
        let last = lifecycle::settle(&mut reopened);
        assert_eq!(head(&last), head(&restarted));
        // With no record pending, `pending` is the next live trial again.
        assert_ne!(last["data"]["pending"], nearest);
        assert!(
            !last["data"]["warning"]
                .as_str()
                .unwrap()
                .contains("Protected work")
        );
        let serving = reopened.serve().await.unwrap();
        let attach = serving.attach(OPERATIONS, 3_600, |_| ()).await.unwrap();
        let handle = attach["data"]["handle"].as_str().unwrap().to_owned();
        let remote = mining_status(&serving, &handle).await;
        assert_eq!(remote["data"]["mode"], "idle", "{remote}");
        assert_eq!(remote["data"]["active"], false);
        assert_eq!(remote["data"]["template"], serde_json::Value::Null);
        assert_eq!(remote["data"]["at"], last["data"]["head"]);
        assert_eq!(
            serving.unix_request(&handle, "node/stop").await.unwrap(),
            serde_json::json!({"ok": true, "data": {"accepted": true}})
        );
        let released = serving.closed().await.unwrap();
        assert_eq!(released.holders(), 1);
    }

    /// Recovered durable duties enter the stop guard of
    /// this node. Entry point of `training::recovery::tests::
    /// pilot_obligation_guarded_reopen`, which runs it in a subprocess.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "subprocess entry point for recovered obligation tests"]
    async fn pilot_recovered_obligations_served_stop() {
        use crate::training::recovery::{self, Duty, Guard, State, guard};

        fn protected_warning(status: &serde_json::Value) -> bool {
            status["data"]["warning"]
                .as_str()
                .unwrap()
                .contains("Protected work")
        }

        let (pending, settled, material) =
            tokio::task::block_in_place(recovery::tests::durable_records_with_material);
        let protected = |duty: &Duty| {
            material
                .get(&duty.id)
                .cloned()
                .unwrap_or_else(|| EXAM_POST.to_vec())
        };

        // Join the served node: the recovered duties enter the
        // stop guard through its admission lock, on the archive's own
        // checked trials at the same offsets from trial 10.
        let approved = Approved::new();
        let d3 = PathBuf::from(
            std::env::var_os("NACRE_TEXT_TOKENIZER_DIR").expect("pinned profile 0 directory"),
        );
        assert_eq!(
            nacre_text::Tokenizer::load(&d3).unwrap().id(),
            nacre_text::TOKENIZER_ID
        );
        let inputs = Inputs::public(&d3);
        lifecycle::stage(&approved.path, &d3, &inputs);
        let start = std::time::Instant::now();
        let mut opened = approved.open(&ARCHIVE, &inputs).unwrap();
        lifecycle::settle(&mut opened);
        let genesis = opened.at;
        opened.extend(24, OTHER).unwrap();
        let first = lifecycle::settle(&mut opened);
        println!("archive open and extend took {:?}", start.elapsed());
        assert!(!protected_warning(&first));
        approved.grant(genesis, OPERATIONS);
        let serving = opened.serve().await.unwrap();
        let attach = serving.attach(OPERATIONS, 3_600, |_| ()).await.unwrap();
        let handle = attach["data"]["handle"].as_str().unwrap().to_owned();
        let starts = serving.trial_starts().unwrap();
        println!("live trial starts {starts:?}");
        assert!(starts.end() > starts.start(), "two overlapping trials");
        let served = |duty: &Duty| {
            duty.trial.map(|trial| {
                serving
                    .trial(starts.start() + (trial.heights.a - 10))
                    .unwrap()
            })
        };
        let mapped: Vec<Duty> = pending
            .iter()
            .map(|duty| Duty {
                trial: served(duty),
                ..duty.clone()
            })
            .collect();
        assert_eq!(serving.nearest().unwrap(), None);

        // The unassigned exam alone: busy with a null Deadline.
        let unassigned = mapped.iter().find(|duty| duty.trial.is_none()).unwrap();
        serving.adopt(unassigned, &protected(unassigned)).unwrap();
        assert_eq!(guard(std::slice::from_ref(unassigned)), Guard::Busy(None));
        assert_eq!(
            serving.unix_request(&handle, "node/stop").await.unwrap(),
            busy(&serde_json::Value::Null)
        );
        // Every recovered duty: busy with the guard's nearest Deadline.
        for duty in mapped.iter().filter(|duty| duty.trial.is_some()) {
            serving.adopt(duty, &protected(duty)).unwrap();
        }
        let Guard::Busy(Some(nearest)) = guard(&mapped) else {
            panic!("an assigned duty is pending");
        };
        let deadline = serving.deadline(nearest);
        assert_eq!(serving.nearest().unwrap(), Some(deadline.clone()));
        assert_eq!(
            serving.unix_request(&handle, "node/stop").await.unwrap(),
            busy(&deadline)
        );
        assert_eq!(
            serving.tcp(&handle, "node/stop").await.unwrap(),
            busy(&deadline)
        );
        assert!(!serving.stopping().unwrap());

        // Forced interruption, then two restarts: the same pending Deadline
        // and protected-work warning each time, and stop stays busy.
        serving.interrupt().await;
        let mut statuses = Vec::new();
        for _ in 0..2 {
            let mut reopened = approved.open(&ARCHIVE, &inputs).unwrap();
            let status = lifecycle::settle(&mut reopened);
            assert_eq!(status["data"]["pending"], deadline);
            assert!(protected_warning(&status));
            let serving = reopened.serve().await.unwrap();
            let attach = serving.attach(OPERATIONS, 3_600, |_| ()).await.unwrap();
            let handle = attach["data"]["handle"].as_str().unwrap().to_owned();
            assert_eq!(
                serving.unix_request(&handle, "node/stop").await.unwrap(),
                busy(&deadline)
            );
            assert_eq!(
                serving.tcp(&handle, "node/stop").await.unwrap(),
                busy(&deadline)
            );
            // Each duty keeps its exact protected material.
            for duty in &mapped {
                assert_eq!(serving.material(duty.id).unwrap(), protected(duty));
            }
            statuses.push(status["data"]["pending"].clone());
            serving.interrupt().await;
        }
        assert_eq!(statuses[0], statuses[1]);

        // Only the checked settlement from recovery closes each record.
        let mut reopened = approved.open(&ARCHIVE, &inputs).unwrap();
        lifecycle::settle(&mut reopened);
        let serving = reopened.serve().await.unwrap();
        let attach = serving.attach(OPERATIONS, 3_600, |_| ()).await.unwrap();
        let handle = attach["data"]["handle"].as_str().unwrap().to_owned();
        for duty in &mapped {
            let outcome = settled.iter().find(|later| later.id == duty.id).unwrap();
            assert_eq!(outcome.state, State::Settled);
            assert_eq!(
                outcome.disclosures, duty.disclosures,
                "no disclosure recalled"
            );
            serving.settle(duty.id).unwrap();
        }
        assert_eq!(serving.nearest().unwrap(), None);
        // A permitted stop freezes admission, then releases.
        assert_eq!(
            serving.unix_request(&handle, "node/stop").await.unwrap(),
            serde_json::json!({"ok": true, "data": {"accepted": true}})
        );
        assert!(serving.stopping().unwrap());
        let released = serving.closed().await.unwrap();
        assert_eq!(released.enroll_after_stop(), Err(Code::Busy));
        assert_eq!(released.holders(), 1);
        drop(released);
        assert!(matches!(
            cli::request(&approved.config, &approved.path).await,
            Err(Failure::DaemonUnavailable)
        ));
        let mut reopened = approved.open(&ARCHIVE, &inputs).unwrap();
        let last = lifecycle::settle(&mut reopened);
        assert!(!protected_warning(&last));
        let serving = reopened.serve().await.unwrap();
        // No record is pending. Status `pending` is the next live trial.
        assert_eq!(serving.nearest().unwrap(), None);
        let attach = serving.attach(OPERATIONS, 3_600, |_| ()).await.unwrap();
        let handle = attach["data"]["handle"].as_str().unwrap().to_owned();
        assert_eq!(
            serving.unix_request(&handle, "node/stop").await.unwrap(),
            serde_json::json!({"ok": true, "data": {"accepted": true}})
        );
        assert_eq!(serving.closed().await.unwrap().holders(), 1);
    }

    /// The checked head as an exact At on the archive's domain.
    fn opened_at(status: &serde_json::Value, genesis: At) -> At {
        let (height, id) = head(status);
        At {
            network: genesis.network,
            fork: genesis.fork,
            height: height.parse().unwrap(),
            block_id: *blake3::Hash::from_hex(id).unwrap().as_bytes(),
        }
    }
}
