use super::super::*;
use crate::{BlockVersion, HeaderEnvelope};
use archive::{Archive, Record, RegistrationSummary};
use std::io::{Seek, SeekFrom, Write};

fn source(memory: Option<u128>) -> CapacityFixture {
    CapacityFixture {
        disk: Some(u128::MAX),
        memory,
    }
}

#[cfg(target_pointer_width = "64")]
#[test]
fn retained_range_streams_across_eight_gib_under_bounded_memory() {
    let dir = Temp::new();
    std::fs::create_dir(&dir.0).unwrap();
    let crossing = 8u64 << 30;
    let start = crossing - 1;
    let (id, repair) = archive::tests::sparse_body_record(&dir.0, start, &[1, 2, 3]);
    let mut inputs = crate::node::retained::RetainedInputs::default();
    inputs.bind_directory(dir.0.clone());
    inputs.insert(id, repair, None);
    let range = (start - 1) as usize..(crossing + 2) as usize;
    let memory = range.len() as u128
        + (2 * archive::RECORD_BUFFER_BYTES
            + 2 * BlockHeader::MAX_ENCODED_LEN
            + 2 * size_of::<nacre_codec::Hasher>()) as u128;
    for unavailable in [None, Some(memory - 1)] {
        assert!(matches!(
            inputs.load_body_range(&id, range.clone(), &source(unavailable)),
            Err(Failure::CapacityPending(_))
        ));
    }
    let observed = inputs
        .load_body_range(&id, range, &source(Some(memory)))
        .unwrap();
    assert_eq!(observed, [0, 1, 2, 3]);
    println!(
        "streamed {} body bytes with {memory} bytes of read headroom",
        crossing + 2
    );
}

#[test]
fn journal_writes_and_reopens_sixty_five_distinct_payloads() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let rules = Rules::new(&table).unwrap();
    let order = BlockHistory::new(&genesis, &rules.order).unwrap();
    let mut archive = Archive::open(&dir.0, &order, Check::All).unwrap();
    let body = Vec::from([7, 0, 0, 0, 0, 0, 0]);
    let mut fixtures = Vec::new();
    for count in [63, 64, 65] {
        let payloads = (0..count)
            .map(|value| {
                let bytes = vec![value; usize::from(value) + 1];
                (h(HashContext::EditPayload, &bytes), bytes)
            })
            .collect::<BTreeMap<_, _>>();
        let mut header = archive::tests::header();
        header.item_count = 2_104 * u64::from(count);
        header.body_id = h(HashContext::BlockBody, &body);
        header.package_bytes = (body.len() + payloads.values().map(Vec::len).sum::<usize>()) as u64;
        let envelope = HeaderEnvelope::new(BlockVersion::Active, header);
        let input = BlockInput {
            header: envelope.encode_to_vec(),
            body: body.clone(),
            payloads,
        };
        let location = archive
            .block(
                &input,
                None,
                RegistrationSummary::checked(1, envelope.id(), &[]),
                &[],
                &source(Some(u128::MAX)),
                || Ok(()),
            )
            .unwrap();
        assert_eq!(location.payload_count, u64::from(count));
        fixtures.push((envelope.id(), input, location));
    }
    drop(archive);
    let mut archive = Archive::open(&dir.0, &order, Check::All).unwrap();
    for (id, fixture, location) in fixtures {
        let (record, observed, _) = archive
            .read_next_located_with_reads(&mut None)
            .unwrap()
            .unwrap();
        assert!(observed == location);
        let Record::Block(input, None, Some(_)) = record else {
            panic!("expected checked input");
        };
        assert_eq!(
            HeaderEnvelope::decode_framed(&input.header).unwrap().id(),
            id
        );
        assert_eq!(input.body, fixture.body);
        assert_eq!(input.payloads, fixture.payloads);
        println!(
            "reopened {} authenticated payload copies",
            location.payload_count
        );
        archive.accept_replayed(observed).unwrap();
    }
    assert!(
        archive
            .read_next_located_with_reads(&mut None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_retained_range_rejects_damage_outside_the_requested_bytes() {
    let dir = Temp::new();
    std::fs::create_dir(&dir.0).unwrap();
    let (id, repair) = archive::tests::sparse_body_record(&dir.0, 32, &[1, 2, 3]);
    let location = repair.location;
    let mut inputs = crate::node::retained::RetainedInputs::default();
    inputs.bind_directory(dir.0.clone());
    inputs.insert(id, repair, None);
    let available = source(Some(64 << 10));
    assert_eq!(
        inputs.load_body_range(&id, 33..35, &available).unwrap(),
        [2, 3]
    );
    let path = dir.0.join("00000000000000000001.nbe");
    let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.seek(SeekFrom::Start(location.bytes - archive::SEAL_BYTES - 1))
        .unwrap();
    file.write_all(&[1]).unwrap();
    assert!(matches!(
        inputs.load_body_range(&id, 33..35, &available),
        Err(Failure::Pending)
    ));
    assert!(inputs.has_missing());
}

#[test]
fn bulk_verdict_frames_survive_archive_restart() {
    let _work = crate::work::test_work();
    let dir = Temp::new();
    let table = ParameterTable::private_tiny();
    let genesis = tiny_genesis::genesis(&table).genesis;
    let rules = Rules::new(&table).unwrap();
    let order = BlockHistory::new(&genesis, &rules.order).unwrap();
    let mut archive = Archive::open(&dir.0, &order, Check::All).unwrap();
    let available = source(Some(u128::MAX));
    let cases = [
        (2u16, 2647, true),
        (2, 2648, true),
        (2, 2649, false),
        (3, 2649, true),
        (3, 131_167, true),
        (3, 131_168, true),
        (3, 131_169, false),
    ];
    let mut expected = Vec::new();
    for (version, length, accepted) in cases {
        // The archive stores opaque verdict bytes. Verification of a
        // target's row, path and ruling belongs to the replay owner.
        let mut proof = version.encode_to_vec();
        proof.resize(length, 13);
        let record = super::super::Verdict {
            upheld: true,
            local: false,
            proof,
        };
        let written = archive.verdict(&record, &available);
        assert_eq!(
            written.is_ok(),
            accepted,
            "version {version}, length {length}"
        );
        if accepted {
            expected.push(record.proof);
        }
    }
    drop(archive);
    let mut archive = Archive::open(&dir.0, &order, Check::All).unwrap();
    for expected in expected {
        let (record, location, _) = archive
            .read_next_located_with_reads(&mut None)
            .unwrap()
            .unwrap();
        let Record::Proof(received) = record else {
            panic!("expected verdict");
        };
        assert!(received.upheld && !received.local);
        assert_eq!(received.proof, expected);
        archive.accept_replayed(location).unwrap();
    }
    assert!(
        archive
            .read_next_located_with_reads(&mut None)
            .unwrap()
            .is_none()
    );
}

#[test]
fn wide_rows_stream_through_short_reads() {
    use crate::node::policy1::row::RowLayout;
    use nacre_codec::{VarU64, exam::QUOTAS};
    use nacre_rules::outcome::{Plan, Registry};

    let registry = Registry::new(
        Registry::launch()
            .families()
            .iter()
            .map(|&family| nacre_rules::outcome::Family {
                enabled: true,
                ..family
            })
            .collect(),
    )
    .unwrap();
    let plan = Plan::new(&registry, 128, vec![7; registry.families().len()]).unwrap();
    let schedule = plan.schedule(&registry).unwrap();
    let shape = crate::ComparisonShape::regular(BlockVersion::Active, Some(&schedule), 1).unwrap();
    let stored = (0u8..)
        .zip(QUOTAS)
        .flat_map(|(kind, quota)| (0..quota).map(move |ordinal| (kind, ordinal)));
    let ordinals = stored
        .clone()
        .map(|(_, ordinal)| ordinal)
        .collect::<Vec<_>>();
    let generated = schedule
        .bands()
        .iter()
        .flat_map(|band| (0..band.quota()).map(|ordinal| (25, ordinal, band.factor())));
    let mut raw = VarU64(shape.item_count()).encode_to_vec();
    let wide_position = schedule.rows() - 1;
    for (position, (kind, ordinal, factor)) in (0u64..).zip(
        stored
            .map(|(kind, ordinal)| (kind, ordinal, 1))
            .chain(generated),
    ) {
        1u64.encode(&mut raw);
        position.encode(&mut raw);
        kind.encode(&mut raw);
        ordinal.encode(&mut raw);
        for _ in 0..2 {
            0u64.encode(&mut raw);
            let checks = match kind {
                9 | 15 => 1,
                16 => 2,
                _ => 0,
            };
            VarU64(checks).encode(&mut raw);
            for _ in 0..checks {
                0u64.encode(&mut raw);
            }
        }
        if kind >= 17 {
            let count = if position == wide_position {
                128 * u64::from(factor)
            } else {
                1
            };
            for token in [1u32, 2] {
                VarU64(count).encode(&mut raw);
                for _ in 0..count {
                    token.encode(&mut raw);
                }
            }
        }
    }
    assert!(wide_position > u64::from(u16::MAX));
    let layout = RowLayout::new(BlockVersion::Active, Some(&schedule), &ordinals).unwrap();
    let length = raw.len() as u64;
    let mut read_bytes = 0;
    let reader = ShortReader {
        source: &raw,
        read_bytes: &mut read_bytes,
    };
    let mut last = None;
    crate::node::coordinator::read::scan_exam_rows(
        reader,
        length,
        shape,
        layout,
        shape.item_count(),
        129_067,
        |row| {
            if row.position == wide_position {
                last = Some(row.raw.len());
                assert_eq!(row.histories[0].tokens().len(), 16_128);
                assert_eq!(row.histories[1].tokens().last(), Some(2));
            }
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(last, Some(129_067));
    assert_eq!(read_bytes, length);
    println!(
        "streamed {} wide rows and {read_bytes} bytes",
        shape.item_count()
    );
}

struct ShortReader<'a> {
    source: &'a [u8],
    read_bytes: &'a mut u64,
}

impl std::io::Read for ShortReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let count = out.len().min(131);
        let n = self.source.read(&mut out[..count])?;
        *self.read_bytes += n as u64;
        Ok(n)
    }
}

#[test]
fn destination_quota_counts_empty_files_alongside_transcript_bytes() {
    use capacity::{Category, FilesystemCapacity, Fit, Headroom, Plan, SharedCapacity};
    use std::path::Path;

    struct Quotas(u128, u128);
    impl capacity::Source for Quotas {
        fn disk(&self, _: &Path) -> Option<u128> {
            Some(u128::MAX)
        }

        fn memory(&self) -> Option<u128> {
            Some(u128::MAX)
        }

        fn filesystem(&self, path: &Path) -> Option<FilesystemCapacity> {
            let quota = if path.ends_with("proofs") {
                ("proofs", self.0, self.1)
            } else if path.ends_with("folders") {
                ("folders", 8192, 2)
            } else {
                ("transcripts", 8192, 1)
            };
            Some(FilesystemCapacity {
                volume: "volume".into(),
                mount: "mount".into(),
                allocation_unit: std::num::NonZeroU64::new(4096),
                available: Headroom {
                    bytes: Some(1 << 20),
                    files: Some(20),
                },
                quota: Some(SharedCapacity {
                    id: quota.0.into(),
                    available: Headroom {
                        bytes: Some(quota.1),
                        files: Some(quota.2),
                    },
                }),
                pool: None,
            })
        }
    }

    let dir = Temp::new();
    let proofs = dir.0.join("proofs");
    let transcripts = dir.0.join("transcripts");
    std::fs::create_dir_all(&proofs).unwrap();
    std::fs::create_dir(&transcripts).unwrap();
    let mut plan = Plan::default();
    plan.writes(&transcripts, Category::StagedPools, 4097)
        .unwrap();
    plan.writes(&proofs, Category::Export, 4096).unwrap();
    plan.writes_files(&proofs, Category::Export, 0, 2).unwrap();
    let report = |bytes, files| plan.checkpoint().report(&Quotas(bytes, files)).unwrap();
    assert_eq!(report(4095, 3).filesystems[0].shortfall, Some(1));
    assert_eq!(report(4096, 2).filesystems[0].file_shortfall, Some(1));
    for (bytes, files) in [(4096, 3), (4097, 3), (4096, 4)] {
        let report = report(bytes, files);
        assert_eq!(report.fit(), Fit::Fits);
        assert_eq!(report.filesystems[0].required, 12288);
        assert_eq!(report.filesystems[0].required_files, 4);
    }

    let staging = proofs.join(".nacre-export-staging");
    std::fs::create_dir_all(staging.join("folders")).unwrap();
    std::fs::File::create(staging.join("lock")).unwrap();
    let mut plans = Plan::default();
    capacity::export_plan(
        &mut plans,
        &proofs.join("publication"),
        None,
        capacity::ExportDemand {
            bytes: 4096,
            files: 1,
            memory: 0,
        },
        &Quotas(8192, 2),
    )
    .unwrap();
    for (bytes, files, fit) in [
        (8191, 2, Fit::Short),
        (8192, 1, Fit::Short),
        (8192, 2, Fit::Fits),
        (8193, 3, Fit::Fits),
    ] {
        let report = plans.checkpoint().report(&Quotas(bytes, files)).unwrap();
        assert_eq!(report.fit(), fit);
        assert_eq!(report.filesystems[0].required, 8192);
        assert_eq!(report.filesystems[0].required_files, 2);
    }
    let staging = staging.join("folders");
    for (bytes, files, fits) in [(8191, 2, false), (8192, 1, false), (8192, 2, true)] {
        assert_eq!(
            capacity::admit_export_payload(&staging, [4096].into_iter(), 0, &Quotas(bytes, files))
                .is_ok(),
            fits
        );
    }
}
