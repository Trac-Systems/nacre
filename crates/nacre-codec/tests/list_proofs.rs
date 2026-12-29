//! Independent nacre_ref.nbe ordered-root and list-proof vectors.
//! Inputs are one-byte items numbered from zero.

use nacre_codec::{Decode, Encode, Error, ListProof, Reader, VarU64, merkle_root};

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

const ROOTS: &[(usize, &str)] = &[
    (
        0,
        "dbc59a3905fb2a1f2f8e0ac6cc1b65fcfb80bec724bcd13958ecb314ca208ea6",
    ),
    (
        1,
        "f85b17f696f4509c8b12c409d3931375ebdf6366524dc1585d7807e25f1e05d1",
    ),
    (
        2,
        "9541e5362d710dcc2f0d0e59976adb9ad7128c38c4e776c409b9c963a1ffc567",
    ),
    (
        3,
        "b5b1d4e4cc00ed61cf7a26741ee3538534117890e96899dc43f8ef432b8bf412",
    ),
    (
        5,
        "2f6d6a609e67d8b661dcedaff630a09a81683412cd6270e8f8de19003a0c7ebd",
    ),
    (
        7,
        "4908ba6eefd42e5c99d54bc94b6f7174fadb614676941b00a146cf44e7166225",
    ),
    (
        9,
        "249c0c526ddacbd0666029592fe63672b9cb86d022c19fd01b91043504c377ef",
    ),
];

const PATHS: &[(u64, u64, &str)] = &[
    (0, 1, "01000000000000000000010000000000000000"),
    (
        0,
        2,
        concat!(
            "010000000000000000000200000000000000012d44a3328e8f9e35379e137cb53da84f0ff0f1cce922afc55a18d54102",
            "899d73",
        ),
    ),
    (
        1,
        2,
        concat!(
            "01000100000000000000020000000000000001f85b17f696f4509c8b12c409d3931375ebdf6366524dc1585d7807e25f",
            "1e05d1",
        ),
    ),
    (
        0,
        3,
        concat!(
            "010000000000000000000300000000000000022d44a3328e8f9e35379e137cb53da84f0ff0f1cce922afc55a18d54102",
            "899d7314262258fb52c78d34baefc5e7ac464a35453a6fbf2ea6c32a851a88d8959e71",
        ),
    ),
    (
        1,
        3,
        concat!(
            "01000100000000000000030000000000000002f85b17f696f4509c8b12c409d3931375ebdf6366524dc1585d7807e25f",
            "1e05d114262258fb52c78d34baefc5e7ac464a35453a6fbf2ea6c32a851a88d8959e71",
        ),
    ),
    (
        2,
        3,
        concat!(
            "010002000000000000000300000000000000019541e5362d710dcc2f0d0e59976adb9ad7128c38c4e776c409b9c963a1",
            "ffc567",
        ),
    ),
    (
        0,
        5,
        concat!(
            "010000000000000000000500000000000000032d44a3328e8f9e35379e137cb53da84f0ff0f1cce922afc55a18d54102",
            "899d73527c5624f764ffefa8b4b33af869e1f9a7a1396ef32e89ef793b082d6fbc0e23103324c5ff8bc000556ba5a33c",
            "f0653b3d8fad1c492af51c43f6d168c07c1772",
        ),
    ),
    (
        1,
        5,
        concat!(
            "01000100000000000000050000000000000003f85b17f696f4509c8b12c409d3931375ebdf6366524dc1585d7807e25f",
            "1e05d1527c5624f764ffefa8b4b33af869e1f9a7a1396ef32e89ef793b082d6fbc0e23103324c5ff8bc000556ba5a33c",
            "f0653b3d8fad1c492af51c43f6d168c07c1772",
        ),
    ),
    (
        2,
        5,
        concat!(
            "010002000000000000000500000000000000039e2ad797b80eef6504cd33185b13a79af37696707e9a4aff83fb335b60",
            "1fac949541e5362d710dcc2f0d0e59976adb9ad7128c38c4e776c409b9c963a1ffc567103324c5ff8bc000556ba5a33c",
            "f0653b3d8fad1c492af51c43f6d168c07c1772",
        ),
    ),
    (
        3,
        5,
        concat!(
            "0100030000000000000005000000000000000314262258fb52c78d34baefc5e7ac464a35453a6fbf2ea6c32a851a88d8",
            "959e719541e5362d710dcc2f0d0e59976adb9ad7128c38c4e776c409b9c963a1ffc567103324c5ff8bc000556ba5a33c",
            "f0653b3d8fad1c492af51c43f6d168c07c1772",
        ),
    ),
    (
        4,
        5,
        concat!(
            "0100040000000000000005000000000000000180855f537cf4ca23f96a15c0298bdc3b96f1d4f6db79ef772f963bf04a",
            "427b9a",
        ),
    ),
    (
        0,
        7,
        concat!(
            "010000000000000000000700000000000000032d44a3328e8f9e35379e137cb53da84f0ff0f1cce922afc55a18d54102",
            "899d73527c5624f764ffefa8b4b33af869e1f9a7a1396ef32e89ef793b082d6fbc0e23a313bd7dde507696c0a1aad5ec",
            "0a15c3f2f2943f5d37e4ed50bac7bba3107a5d",
        ),
    ),
    (
        1,
        7,
        concat!(
            "01000100000000000000070000000000000003f85b17f696f4509c8b12c409d3931375ebdf6366524dc1585d7807e25f",
            "1e05d1527c5624f764ffefa8b4b33af869e1f9a7a1396ef32e89ef793b082d6fbc0e23a313bd7dde507696c0a1aad5ec",
            "0a15c3f2f2943f5d37e4ed50bac7bba3107a5d",
        ),
    ),
    (
        2,
        7,
        concat!(
            "010002000000000000000700000000000000039e2ad797b80eef6504cd33185b13a79af37696707e9a4aff83fb335b60",
            "1fac949541e5362d710dcc2f0d0e59976adb9ad7128c38c4e776c409b9c963a1ffc567a313bd7dde507696c0a1aad5ec",
            "0a15c3f2f2943f5d37e4ed50bac7bba3107a5d",
        ),
    ),
    (
        3,
        7,
        concat!(
            "0100030000000000000007000000000000000314262258fb52c78d34baefc5e7ac464a35453a6fbf2ea6c32a851a88d8",
            "959e719541e5362d710dcc2f0d0e59976adb9ad7128c38c4e776c409b9c963a1ffc567a313bd7dde507696c0a1aad5ec",
            "0a15c3f2f2943f5d37e4ed50bac7bba3107a5d",
        ),
    ),
    (
        4,
        7,
        concat!(
            "010004000000000000000700000000000000037b32c537e8df87db88dc233f66cfb2f91a930f7be23a28d6e91886a2bf",
            "0f0cd43d4c36433daee262efa982baeb398918c88b202824de4a2d0a0a780f97b2587080855f537cf4ca23f96a15c029",
            "8bdc3b96f1d4f6db79ef772f963bf04a427b9a",
        ),
    ),
    (
        5,
        7,
        concat!(
            "01000500000000000000070000000000000003103324c5ff8bc000556ba5a33cf0653b3d8fad1c492af51c43f6d168c0",
            "7c17723d4c36433daee262efa982baeb398918c88b202824de4a2d0a0a780f97b2587080855f537cf4ca23f96a15c029",
            "8bdc3b96f1d4f6db79ef772f963bf04a427b9a",
        ),
    ),
    (
        6,
        7,
        concat!(
            "010006000000000000000700000000000000025f464a3eed7be296cf3fdb648cc83b588e3148fdfd09075fba3066ef24",
            "06125080855f537cf4ca23f96a15c0298bdc3b96f1d4f6db79ef772f963bf04a427b9a",
        ),
    ),
    (
        0,
        9,
        concat!(
            "010000000000000000000900000000000000042d44a3328e8f9e35379e137cb53da84f0ff0f1cce922afc55a18d54102",
            "899d73527c5624f764ffefa8b4b33af869e1f9a7a1396ef32e89ef793b082d6fbc0e2379ebbc49ffe2333803e5df767d",
            "60954b08468011c5d23d3fdc1a186f3f92c3769fa0fb47f3360bd07389430ba08cfa9281db9c465ad7212835cb58501c",
            "fe5c43",
        ),
    ),
    (
        1,
        9,
        concat!(
            "01000100000000000000090000000000000004f85b17f696f4509c8b12c409d3931375ebdf6366524dc1585d7807e25f",
            "1e05d1527c5624f764ffefa8b4b33af869e1f9a7a1396ef32e89ef793b082d6fbc0e2379ebbc49ffe2333803e5df767d",
            "60954b08468011c5d23d3fdc1a186f3f92c3769fa0fb47f3360bd07389430ba08cfa9281db9c465ad7212835cb58501c",
            "fe5c43",
        ),
    ),
    (
        2,
        9,
        concat!(
            "010002000000000000000900000000000000049e2ad797b80eef6504cd33185b13a79af37696707e9a4aff83fb335b60",
            "1fac949541e5362d710dcc2f0d0e59976adb9ad7128c38c4e776c409b9c963a1ffc56779ebbc49ffe2333803e5df767d",
            "60954b08468011c5d23d3fdc1a186f3f92c3769fa0fb47f3360bd07389430ba08cfa9281db9c465ad7212835cb58501c",
            "fe5c43",
        ),
    ),
    (
        3,
        9,
        concat!(
            "0100030000000000000009000000000000000414262258fb52c78d34baefc5e7ac464a35453a6fbf2ea6c32a851a88d8",
            "959e719541e5362d710dcc2f0d0e59976adb9ad7128c38c4e776c409b9c963a1ffc56779ebbc49ffe2333803e5df767d",
            "60954b08468011c5d23d3fdc1a186f3f92c3769fa0fb47f3360bd07389430ba08cfa9281db9c465ad7212835cb58501c",
            "fe5c43",
        ),
    ),
    (
        4,
        9,
        concat!(
            "010004000000000000000900000000000000047b32c537e8df87db88dc233f66cfb2f91a930f7be23a28d6e91886a2bf",
            "0f0cd411440feef23b46754bba769b6c3da29c635adc19e3d47fe49af804667e913a9080855f537cf4ca23f96a15c029",
            "8bdc3b96f1d4f6db79ef772f963bf04a427b9a9fa0fb47f3360bd07389430ba08cfa9281db9c465ad7212835cb58501c",
            "fe5c43",
        ),
    ),
    (
        5,
        9,
        concat!(
            "01000500000000000000090000000000000004103324c5ff8bc000556ba5a33cf0653b3d8fad1c492af51c43f6d168c0",
            "7c177211440feef23b46754bba769b6c3da29c635adc19e3d47fe49af804667e913a9080855f537cf4ca23f96a15c029",
            "8bdc3b96f1d4f6db79ef772f963bf04a427b9a9fa0fb47f3360bd07389430ba08cfa9281db9c465ad7212835cb58501c",
            "fe5c43",
        ),
    ),
    (
        6,
        9,
        concat!(
            "0100060000000000000009000000000000000477ab4e116804f34e6f9614c2bb64b0dddc5fdeb58b6971fb018e4ecb02",
            "1626775f464a3eed7be296cf3fdb648cc83b588e3148fdfd09075fba3066ef2406125080855f537cf4ca23f96a15c029",
            "8bdc3b96f1d4f6db79ef772f963bf04a427b9a9fa0fb47f3360bd07389430ba08cfa9281db9c465ad7212835cb58501c",
            "fe5c43",
        ),
    ),
    (
        7,
        9,
        concat!(
            "010007000000000000000900000000000000043d4c36433daee262efa982baeb398918c88b202824de4a2d0a0a780f97",
            "b258705f464a3eed7be296cf3fdb648cc83b588e3148fdfd09075fba3066ef2406125080855f537cf4ca23f96a15c029",
            "8bdc3b96f1d4f6db79ef772f963bf04a427b9a9fa0fb47f3360bd07389430ba08cfa9281db9c465ad7212835cb58501c",
            "fe5c43",
        ),
    ),
    (
        8,
        9,
        concat!(
            "01000800000000000000090000000000000001d504dd165e3e2ec3e780499e8fd8cdb4b880989a7f2de0c45aa0e7b1aa",
            "4ecb53",
        ),
    ),
];

// Independent folds over synthetic siblings at the u64 count ceiling.
const MAX_COUNT_ROOTS: &[(u64, usize, &str)] = &[
    (
        0,
        64,
        "8efe2410f8f761c60c980a3ae8a5a225d72032c07469edfcb32ebe45bebd66fb",
    ),
    (
        u64::MAX - 1,
        63,
        "c8543d87fd104406ede47aaab06047a918d8a891ef4722a7806ef24ef10c1385",
    ),
];

#[test]
fn independent_ordered_list_vectors() {
    let items = (0u8..9).map(|i| [i]).collect::<Vec<_>>();
    for &(n, root) in ROOTS {
        assert_eq!(merkle_root(&items[..n]).as_slice(), hex(root));
    }
    assert_eq!(PATHS.len(), 27);
    for &(index, count, wire) in PATHS {
        let list = &items[..count as usize];
        let expected = ROOTS.iter().find(|&&(n, _)| n == list.len()).unwrap().1;
        let root = hex(expected).try_into().unwrap();
        let wire = hex(wire);
        let built = ListProof::build(list, index).unwrap();
        assert_eq!(built.encode_to_vec(), wire);
        let decoded = ListProof::decode_exact(&wire).unwrap();
        assert_eq!(decoded, built);
        assert!(decoded.verify(&items[index as usize], &root, index, count, 9));
        assert!(!decoded.verify(&[255], &root, index, count, 9));
        assert!(!decoded.verify(&items[index as usize], &[0; 32], index, count, 9));
        assert!(!decoded.verify(&items[index as usize], &root, index, count + 1, 10));
        assert!(!decoded.verify(&items[index as usize], &root, index + 1, count, 9));
        assert!(!decoded.verify(&items[index as usize], &root, index, count, count - 1));
        assert!(ListProof::decode_exact(&wire[..wire.len() - 1]).is_err());
        assert!(ListProof::decode_exact(&[wire.as_slice(), &[0]].concat()).is_err());
    }
    assert!(ListProof::build(&items[..0], 0).is_err());
    assert!(ListProof::build(&items, 9).is_err());
}

#[test]
fn promoted_tail_and_consecutive_paths() {
    let items = [[0], [1], [2], [3], [4]];
    let root = merkle_root(&items);
    let tail = ListProof::build(&items, 4).unwrap();
    assert_eq!(tail.siblings().len(), 1);
    assert!(tail.verify(&items[4], &root, 4, 5, 5));
    let first = ListProof::build(&items, 0).unwrap();
    assert_eq!(first.siblings().len(), 3);
    let tail_wire = tail.encode_to_vec();
    let combined = [tail_wire.clone(), first.encode_to_vec()].concat();
    let mut reader = Reader::new(&combined);
    assert_eq!(ListProof::decode(&mut reader).unwrap(), tail);
    assert_eq!(ListProof::decode(&mut reader).unwrap(), first);
    assert_eq!(reader.remaining(), 0);
    assert!(ListProof::decode_exact(&combined).is_err());
    assert!(ListProof::decode_exact(&tail_wire[2..]).is_err());

    let mut duplicated_tail = tail_wire.clone();
    duplicated_tail[18] = 2;
    duplicated_tail.extend_from_slice(&tail.siblings()[0]);
    assert!(ListProof::decode_exact(&duplicated_tail).is_err());
    let mut missing = tail_wire[..19].to_vec();
    missing[18] = 0;
    assert!(ListProof::decode_exact(&missing).is_err());
    let mut wrong_count = tail_wire.clone();
    wrong_count[10..18].copy_from_slice(&4u64.to_le_bytes());
    assert!(ListProof::decode_exact(&wrong_count).is_err());
    let mut bad_version = tail_wire.clone();
    bad_version[0] = 2;
    assert!(ListProof::decode_exact(&bad_version).is_err());
    let nonminimal = [&tail_wire[..18], &[0x81, 0], &tail_wire[19..]].concat();
    assert_eq!(
        ListProof::decode_exact(&nonminimal),
        Err(Error::NonMinimalVarint)
    );
}

#[test]
fn maximum_count_and_wire_bounds() {
    for &(index, sibling_count, expected_root) in MAX_COUNT_ROOTS {
        let root = hex(expected_root).try_into().unwrap();
        let siblings = (1..=sibling_count)
            .map(|i| [i as u8; 32])
            .collect::<Vec<_>>();
        let mut wire = vec![1, 0];
        index.encode(&mut wire);
        u64::MAX.encode(&mut wire);
        VarU64(sibling_count as u64).encode(&mut wire);
        for sibling in &siblings {
            wire.extend_from_slice(sibling);
        }
        let proof = ListProof::decode_exact(&wire).unwrap();
        assert_eq!(ListProof::new(index, u64::MAX, siblings).unwrap(), proof);
        assert_eq!(proof.encode_to_vec(), wire);
        assert!(proof.verify(b"X", &root, index, u64::MAX, u64::MAX));
        assert!(!proof.verify(b"X", &root, index, u64::MAX, u64::MAX - 1));
    }
    let mut empty = vec![0; 19];
    empty[0] = 1;
    assert!(ListProof::decode_exact(&empty).is_err());
    assert!(ListProof::new(0, 0, vec![]).is_err());
    assert!(ListProof::new(u64::MAX, u64::MAX, vec![]).is_err());
    let mut excessive = vec![1, 0];
    0u64.encode(&mut excessive);
    u64::MAX.encode(&mut excessive);
    VarU64(65).encode(&mut excessive);
    excessive.extend_from_slice(&[0; 65 * 32]);
    assert!(matches!(
        ListProof::decode_exact(&excessive),
        Err(Error::LengthLimit {
            length: 65,
            max: 64
        })
    ));
}
