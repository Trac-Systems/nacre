use nacre_codec::Hash;
use nacre_p2p::{Data, Download, Get, Net, Part, Route, SidecarMessage, transfer::PART_BYTES};

use super::super::input_allocations::measure_heap;

const ROUTE: Route = Route {
    net: Net {
        network: 1,
        fork: 0,
    },
    genesis: [1; 32],
};
const PEER: Hash = [2; 32];
const PART: u64 = PART_BYTES as u64;

fn reply(peer: Hash, get: Get, total: u64, content: &[u8]) -> SidecarMessage {
    SidecarMessage::FetchResult {
        route: ROUTE,
        peer,
        data: Data {
            get,
            total,
            content: Some(Part::new(content.to_vec()).unwrap()),
        },
    }
}

#[test]
fn last_aligned_offset_and_unknown_length_probe() {
    let total = u64::MAX;
    let offset = total / PART * PART;
    let mut copy = Download::new(ROUTE, PEER, 6, [0; 32], Some(total), total).unwrap();
    assert!(copy.get(1, offset - 1).is_err());
    assert!(copy.get(1, offset + 1).is_err());
    let last = copy.get(1, offset).unwrap();
    assert_eq!(u64::from(last.length), PART - 1);
    let tail = vec![3; last.length as usize];
    let too_long = Get {
        length: PART as u32,
        ..last
    };
    assert!(
        copy.accept(too_long, reply(PEER, too_long, total, &tail))
            .is_err()
    );
    copy.accept(last, reply(PEER, last, total, &tail)).unwrap();
    copy.accept(last, reply(PEER, last, total, &tail)).unwrap();
    assert_eq!(copy.missing(), Some(0));
    assert_eq!(copy.finish(), Ok(None));

    let mut unknown = Download::new(ROUTE, PEER, 6, [0; 32], None, total).unwrap();
    assert!(
        unknown
            .accept(last, reply(PEER, last, total, &tail))
            .is_err()
    );
    let probe = unknown.get(2, 0).unwrap();
    assert_eq!(u64::from(probe.length), PART);
    unknown
        .accept(probe, reply(PEER, probe, 3, b"end"))
        .unwrap();
    assert_eq!(unknown.finish().unwrap().unwrap(), b"end");
}

#[test]
fn in_memory_assembly_counts_overlapping_output() {
    let total = 3 * PART + 1;
    let content = vec![7; PART_BYTES];
    let assemble = || {
        let mut copy = Download::new(ROUTE, PEER, 6, [0; 32], Some(total), total).unwrap();
        for offset in [3 * PART, 2 * PART, 0, PART] {
            let get = copy.get(offset, offset).unwrap();
            copy.accept(
                get,
                reply(PEER, get, total, &content[..get.length as usize]),
            )
            .unwrap();
        }
        copy
    };
    let (wire, memory) = measure_heap(|| assemble().finish().unwrap().unwrap());
    assert_eq!(wire.len() as u64, total);
    assert!(wire.iter().all(|&byte| byte == 7));
    assert!((2 * u128::from(total)..2 * u128::from(total) + 128 * 1024).contains(&memory.peak));
    println!("in-memory bytes {total}, measured peak {}", memory.peak);

    let copy = assemble();
    let scope = nacre_host::alloc::Scope::new(total as usize - 1);
    assert_eq!(
        scope.run(|| copy.finish()),
        Err(nacre_codec::Error::AllocationFailed)
    );
    assert_eq!(assemble().finish().unwrap().unwrap(), wire);
}

#[cfg(unix)]
#[test]
fn disk_reservation_and_authenticated_ranges_survive_restart() {
    use std::fs::{self, DirBuilder};
    use std::io::{self, Read};
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::sync::Arc;

    use nacre_codec::{HashContext, Hasher, List, h};
    use nacre_p2p::{Hello, Point, StagedDownload, StagingQuota};

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let path = std::env::temp_dir().join(format!("nacre-f3-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&path).unwrap();
    let dir = Scratch(path);

    let content = vec![7; 2 * PART_BYTES + 3];
    let incorrect_part = vec![0; PART_BYTES];
    let id = h(HashContext::BlockBody, &content);
    let total = content.len() as u64;
    let hello = Hello {
        protocol: nacre_p2p::DataProtocol::Origin,
        route: ROUTE,
        split: None,
        kinds: List::new(vec![6]).unwrap(),
    };
    let anchor = Point {
        index: 0,
        id: ROUTE.genesis,
    };
    let quota = || {
        Arc::new(StagingQuota::new_recovery(dir.0.clone(), total + 4096, 4096, 4, 2, PART).unwrap())
    };
    let descriptor = |peer| Download::new(ROUTE, peer, 6, id, Some(total), total).unwrap();
    // Independent SHA-256 commitments for 0x07 repeated a full part and three bytes.
    let trusted = |get: Get, advertised| {
        assert_eq!(advertised, total);
        let commitment = match u64::from(get.length) {
            PART => [
                81, 177, 46, 184, 56, 115, 43, 120, 107, 77, 69, 198, 96, 169, 116, 221, 243, 134,
                10, 224, 144, 132, 253, 41, 63, 166, 229, 223, 70, 88, 26, 108,
            ],
            3 => [
                106, 125, 198, 244, 38, 114, 66, 240, 31, 102, 54, 164, 92, 49, 218, 81, 192, 54,
                218, 30, 152, 121, 171, 206, 126, 29, 10, 170, 118, 170, 216, 118,
            ],
            _ => panic!("unexpected part length"),
        };
        Ok(Some(commitment))
    };

    let ((), memory) = measure_heap(|| {
        let disk = quota();
        let mut verification = total;
        let mut staged = StagedDownload::open_recovery(
            disk.clone(),
            &hello,
            anchor,
            descriptor(PEER),
            1,
            &mut verification,
            trusted,
        )
        .unwrap();
        let initial_reservation = disk.reserved();
        assert!(initial_reservation > total);
        let first = staged.request_recovery(1, 0).unwrap();
        assert_eq!(
            staged.request_recovery(1, 2 * PART).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let incorrect = reply(PEER, first, total, &incorrect_part);
        assert_eq!(
            staged
                .accept_recovery(1, first, incorrect, &mut verification, trusted)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(staged.missing(), Some(0));
        assert_eq!(disk.reserved(), initial_reservation);
        let tail = staged.request_recovery(1, 2 * PART).unwrap();
        let tail_reply = reply(PEER, tail, total, &content[2 * PART_BYTES..]);
        staged
            .accept_recovery(1, tail, tail_reply, &mut verification, trusted)
            .unwrap();
        assert!(disk.reserved() > initial_reservation);
        drop(staged);
        drop(disk);

        let disk = quota();
        let mut insufficient = 2;
        let blocked = StagedDownload::open_recovery(
            disk.clone(),
            &hello,
            anchor,
            descriptor(PEER),
            2,
            &mut insufficient,
            trusted,
        );
        assert_eq!(blocked.err().unwrap().kind(), io::ErrorKind::WouldBlock);
        let mut verification = total;
        let mut staged = StagedDownload::open_recovery(
            disk.clone(),
            &hello,
            anchor,
            descriptor(PEER),
            2,
            &mut verification,
            trusted,
        )
        .unwrap();
        assert_eq!(verification, total - 3);
        assert_eq!(staged.missing(), Some(0));
        for offset in [0, PART] {
            let get = staged.request_recovery(2, offset).unwrap();
            let start = offset as usize;
            let data = reply(PEER, get, total, &content[start..start + PART_BYTES]);
            staged
                .accept_recovery(2, get, data, &mut verification, trusted)
                .unwrap();
        }
        assert_eq!(staged.missing(), None);
        let target = dir.0.join("installed");
        staged
            .install(&target, |input: &mut dyn Read| {
                let mut hasher = Hasher::new(HashContext::BlockBody);
                assert_eq!(io::copy(input, &mut hasher)?, total);
                Ok(hasher.finalize())
            })
            .unwrap();
        assert_eq!(disk.reserved(), 0);
        assert_eq!(target.metadata().unwrap().len(), total);
    });
    println!(
        "disk staged {total} bytes, measured heap peak {}",
        memory.peak
    );
    assert!((u128::from(PART)..u128::from(PART) + 128 * 1024).contains(&memory.peak));
}
