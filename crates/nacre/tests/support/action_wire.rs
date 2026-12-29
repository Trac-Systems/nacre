use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{BoundedBytes, Encode, List, ListProof, VarU64};
use nacre_ledger::evidence::{Mode03, Probe, SafetyCommit, SafetyOpen, SafetyProof, Target};

fn zeros(bytes: &mut Vec<u8>, count: usize) {
    bytes.resize(bytes.len() + count, 0);
}

fn hybrid_key(bytes: &mut Vec<u8>) {
    bytes.push(1);
    zeros(bytes, 64);
}

fn counted_hybrid(bytes: &mut Vec<u8>, size: u64) {
    VarU64(size).encode(bytes);
    zeros(bytes, size as usize);
}

fn safety_target() -> Target {
    Target {
        net: (1, 0),
        genesis: [0; 32],
        height: 1,
        block: [0; 32],
        position: 0,
        commit: [0; 32],
        rules: [0; 32],
        draw: [0; 32],
        before: [0; 32],
        after: [1; 32],
    }
}

// Syntactic Wire fixtures for the codec guard. No signing or settlement occurs.
pub(super) fn action(tag: u8) -> String {
    let mut bytes = vec![tag];
    let domain = [1, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    match tag {
        0 => zeros(&mut bytes, 80),
        1 => zeros(&mut bytes, 33),
        9 => zeros(&mut bytes, 88),
        10 => zeros(&mut bytes, 121),
        11 => zeros(&mut bytes, 33),
        12 | 17 | 20 | 24 | 39 => zeros(&mut bytes, 32),
        13 => zeros(&mut bytes, 120),
        16 | 19 => zeros(&mut bytes, 104),
        22 => zeros(&mut bytes, 88),
        23 => {
            zeros(&mut bytes, 32);
            1u16.encode(&mut bytes);
            bytes.push(0);
        }
        36 => {
            zeros(&mut bytes, 56);
            counted_hybrid(&mut bytes, 1 + 1952 + 32);
        }
        37 => zeros(&mut bytes, 48),
        41 => zeros(&mut bytes, 58),
        2 | 5 => {
            bytes.push(0);
            hybrid_key(&mut bytes);
        }
        3 => {
            hybrid_key(&mut bytes);
            zeros(&mut bytes, 22);
        }
        4 => zeros(&mut bytes, 36),
        6 => {}
        7 | 8 | 14 | 15 | 18 | 21 | 26 | 27 | 43 => zeros(&mut bytes, 32),
        25 => zeros(&mut bytes, 25),
        28 | 29 => zeros(&mut bytes, 2),
        30 | 31 | 35 => zeros(&mut bytes, 33),
        32 => zeros(&mut bytes, 36),
        33 => zeros(&mut bytes, 81),
        34 => zeros(&mut bytes, 48),
        38 => {
            bytes.extend(domain);
            zeros(&mut bytes, 56);
            counted_hybrid(&mut bytes, 1 + 3309 + 64);
        }
        40 => zeros(&mut bytes, 10),
        42 => {
            zeros(&mut bytes, 1985);
            1_000_000u128.encode(&mut bytes);
        }
        50 => {
            1u16.encode(&mut bytes);
            zeros(&mut bytes, 121);
        }
        51 | 52 => {
            zeros(&mut bytes, 32 + 1216);
            counted_hybrid(&mut bytes, 1 + 1952 + 32);
            zeros(&mut bytes, 32);
        }
        53 => {
            let mut release = domain.to_vec();
            zeros(&mut release, 72);
            bytes.extend(domain);
            zeros(&mut bytes, 32 + 8 + 32);
            bytes.extend(&release);
            zeros(&mut bytes, 32 + 8 + 32 + 32 + 4 + 4 + 16 * 3);
            counted_hybrid(&mut bytes, 1 + 3309 + 64);
            bytes.extend(domain);
            zeros(&mut bytes, 32 + 8 + 32 + 8 + 32);
            bytes.extend(&release);
            zeros(&mut bytes, 32 + 1 + 1 + 4 + 16 + 16);
            bytes.extend(domain);
            zeros(&mut bytes, 32 + 8 + 32 + 1 + 16 + 16 + 4 + 4 + 4 + 8);
            counted_hybrid(&mut bytes, 1 + 3309 + 64);
            zeros(&mut bytes, 1 + 1 + 4);
        }
        55 => {
            2u16.encode(&mut bytes);
            zeros(&mut bytes, 32 + 8 + 2 + 1 + 4 + 2 * (8 + 1));
            ListProof::new(0, 1, vec![]).unwrap().encode(&mut bytes);
        }
        56 => zeros(&mut bytes, 81),
        57 => {
            zeros(&mut bytes, 96 + 1);
            1u16.encode(&mut bytes);
            zeros(&mut bytes, 5 + 96 + 1);
            for _ in 0..3 {
                1u16.encode(&mut bytes);
                bytes.push(0);
            }
            zeros(&mut bytes, 1 + 16);
        }
        58 => SafetyCommit {
            target: safety_target(),
            landing: BoundedBytes::new(vec![0]).unwrap(),
            hidden: [0; 32],
        }
        .encode(&mut bytes),
        59 => SafetyOpen {
            reservation: [0; 32],
            salt: [0; 32],
            proof: SafetyProof {
                probe: Probe {
                    target: safety_target(),
                    class: 1,
                    staged: false,
                    scenario: [0; 32],
                    data: List::new(vec![1]).unwrap(),
                    mode: Mode03::Greedy,
                },
                prompt: List::new(vec![2]).unwrap(),
                before_ids: List::new(vec![3]).unwrap(),
                after_ids: List::new(vec![4]).unwrap(),
            },
        }
        .encode(&mut bytes),
        _ => panic!("missing action fixture for tag {tag}"),
    }
    URL_SAFE_NO_PAD.encode(bytes)
}
