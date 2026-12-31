use super::*;

mod coordinator;

const HEAD: At = At {
    network: 7,
    fork: 2,
    height: 24,
    block_id: [5; 32],
};

fn start(at: At) -> Cursor {
    Cursor {
        snapshot: BranchSnapshot {
            head: HEAD,
            split_id: [4; 32],
            revision: 3,
        },
        at,
        offset: 0,
        sequence: 0,
        binding: None,
    }
}

fn input(codec: &OperationCodec, raw: &str) -> Value {
    codec.decode_request(raw.as_bytes()).unwrap()
}

pub(in crate::local) fn next_blocks_cursor(network: u32) -> String {
    let head = At { network, ..HEAD };
    let mut cursor = start(head);
    cursor.snapshot.head = head;
    let pager = Pager::new().unwrap();
    let codec = OperationCodec::new("chain/blocks").unwrap();
    let first = input(&codec, r#"{"source":{"head":true},"limit":1}"#);
    let token = pager
        .finish("alice", &codec, &first, cursor, 1, vec![0, 1])
        .unwrap()
        .next_cursor
        .unwrap();
    let next = input(
        &codec,
        &format!(r#"{{"cursor":"{token}","limit":1,"source":{{"head":true}}}}"#),
    );
    assert_eq!(
        pager
            .request("alice", &codec, &next)
            .unwrap()
            .cursor
            .unwrap()
            .offset,
        1
    );
    token
}

#[test]
fn default_and_single_item_pages_have_exact_offsets() {
    let pager = Pager::new().unwrap();
    let codec = OperationCodec::new("chain/blocks").unwrap();
    let first = input(&codec, r#"{"source":{"head":true}}"#);
    let request = pager.request("alice", &codec, &first).unwrap();
    assert_eq!(request.limit, 20);
    assert!(request.cursor.is_none());
    let items = (0..21).map(Value::Integer).collect();
    let page = pager
        .finish("alice", &codec, &first, start(HEAD), request.limit, items)
        .unwrap();
    assert_eq!(page.items, (0..20).map(Value::Integer).collect::<Vec<_>>());
    let token = page.next_cursor.unwrap();
    let second = input(
        &codec,
        &format!(r#"{{"cursor":"{token}","source":{{"height":"24"}},"limit":1}}"#),
    );
    let request = pager.request("alice", &codec, &second).unwrap();
    assert_eq!(request.limit, 1);
    let cursor = request.cursor.unwrap();
    assert_eq!(cursor.offset, 20);
    assert_eq!(cursor.at, HEAD);
    assert_eq!(cursor.snapshot, start(HEAD).snapshot);

    let page = pager
        .finish(
            "alice",
            &codec,
            &second,
            cursor,
            1,
            vec![branch::at_value(HEAD)],
        )
        .unwrap();
    assert!(page.next_cursor.is_none());
    let encoded = codec.encode_result(&page.into_value()).unwrap();
    let result = codec.decode_response(&encoded).unwrap();
    assert_eq!(
        result.get("data").unwrap().get("next_cursor"),
        Some(&Value::Null)
    );

    let empty = pager
        .finish::<Value>("alice", &codec, &first, start(HEAD), 20, vec![])
        .unwrap();
    assert!(empty.items.is_empty());
    assert!(empty.next_cursor.is_none());
}

#[test]
fn cursor_binds_owner_row_filters_and_resolved_source() {
    let pager = Pager::with_key([9; 32]);
    let codec = OperationCodec::new("work/mining-exposure").unwrap();
    let payout = "a".repeat(64);
    let first = input(
        &codec,
        &format!(r#"{{"limit":1,"payout":"{payout}","source":{{"height":"2"}}}}"#),
    );
    let at = At {
        height: 2,
        block_id: [8; 32],
        ..HEAD
    };
    let token = pager
        .finish("alice", &codec, &first, start(at), 1, vec![0, 1])
        .unwrap()
        .next_cursor
        .unwrap();
    let block = "08".repeat(32);
    let next = format!(
        r#"{{"source":{{"at":{{"fork":2,"block_id":"{block}","height":"2","network":7}}}},"payout":"{payout}","cursor":"{token}"}}"#
    );
    let same = input(&codec, &next);
    assert_eq!(
        pager
            .request("alice", &codec, &same)
            .unwrap()
            .cursor
            .unwrap()
            .offset,
        1
    );
    for changed in [
        next.replace(&payout, &"b".repeat(64)),
        next.replace(&block, &"09".repeat(32)),
        next.replace(r#""fork":2"#, r#""fork":3"#),
        format!(r#"{{"source":{{"head":true}},"payout":"{payout}","cursor":"{token}"}}"#),
    ] {
        assert!(matches!(
            pager.request("alice", &codec, &input(&codec, &changed)),
            Err(Code::StaleCursor)
        ));
    }
    assert!(matches!(
        pager.request("bob", &codec, &same),
        Err(Code::StaleCursor)
    ));
    assert!(matches!(
        Pager::with_key([8; 32]).request("alice", &codec, &same),
        Err(Code::StaleCursor)
    ));

    let blocks = OperationCodec::new("chain/blocks").unwrap();
    let trials = OperationCodec::new("chain/trials").unwrap();
    let query = input(&blocks, r#"{"source":{"head":true}}"#);
    let token = pager
        .finish("alice", &blocks, &query, start(HEAD), 1, vec![0, 1])
        .unwrap()
        .next_cursor
        .unwrap();
    let next = input(
        &trials,
        &format!(r#"{{"source":{{"head":true}},"cursor":"{token}"}}"#),
    );
    assert!(matches!(
        pager.request("alice", &trials, &next),
        Err(Code::StaleCursor)
    ));
    let altered = format!(
        "{}{}",
        if token.starts_with('A') { 'B' } else { 'A' },
        &token[1..]
    );
    let next = input(
        &blocks,
        &format!(r#"{{"source":{{"head":true}},"cursor":"{altered}"}}"#),
    );
    assert!(matches!(
        pager.request("alice", &blocks, &next),
        Err(Code::StaleCursor)
    ));
}

#[test]
fn bounds_and_row_shape_are_checked_before_opening_a_snapshot() {
    let pager = Pager::with_key([9; 32]);
    let codec = OperationCodec::new("node/peers").unwrap();
    for limit in [0, 101] {
        let wire = format!(r#"{{"limit":{limit},"cursor":"invalid"}}"#);
        assert!(matches!(
            codec.decode_request(wire.as_bytes()),
            Err(Code::InvalidArgument)
        ));

        let decoded = Value::Object(
            [
                ("limit".to_owned(), Value::Integer(limit)),
                ("cursor".to_owned(), Value::String("invalid".to_owned())),
            ]
            .into(),
        );
        assert!(matches!(
            pager.request("alice", &codec, &decoded),
            Err(Code::InvalidArgument)
        ));
    }
    let at_max = input(&codec, r#"{"limit":100}"#);
    assert_eq!(pager.request("alice", &codec, &at_max).unwrap().limit, 100);
    let scalar = OperationCodec::new("chain/head").unwrap();
    assert!(matches!(
        scalar.decode_request(br#"{"limit":1}"#),
        Err(Code::InvalidArgument)
    ));
    assert!(matches!(
        scalar.decode_request(br#"{"cursor":"x"}"#),
        Err(Code::InvalidArgument)
    ));
    assert!(matches!(
        pager.request("alice", &scalar, &input(&scalar, "{}")),
        Err(Code::InvalidArgument)
    ));
}

#[test]
fn appending_keeps_the_page_endpoint_and_replacement_returns_stale_cursor() {
    let pager = Pager::with_key([9; 32]);
    let codec = OperationCodec::new("chain/blocks").unwrap();
    let first = input(&codec, r#"{"source":{"head":true},"limit":1}"#);
    let initial = start(HEAD).snapshot;
    let read = |at: &At, offset, count| {
        Ok((0..=at.height)
            .rev()
            .skip(offset as usize)
            .take(count)
            .collect())
    };
    let first = pager
        .page_with(
            "alice",
            &codec,
            &first,
            |snapshot, select| {
                assert_eq!(snapshot, None);
                assert_eq!(select, Select::Head);
                Ok((initial, HEAD, HEAD))
            },
            read,
        )
        .unwrap();
    assert_eq!(first.items, vec![24]);
    let next = input(
        &codec,
        &format!(
            r#"{{"source":{{"head":true}},"limit":1,"cursor":"{}"}}"#,
            first.next_cursor.unwrap()
        ),
    );

    let appended = At {
        height: 25,
        block_id: [6; 32],
        ..HEAD
    };
    let after_append = pager
        .page_with(
            "alice",
            &codec,
            &next,
            |snapshot, select| {
                assert_eq!(snapshot, Some(initial));
                assert_eq!(select, Select::At(HEAD));
                assert!(appended.height > HEAD.height);
                Ok((initial, HEAD, HEAD))
            },
            read,
        )
        .unwrap();
    assert_eq!(after_append.items, vec![23]);

    let replaced = pager.page_with::<(), ()>(
        "alice",
        &codec,
        &next,
        |snapshot, _| {
            assert_eq!(snapshot, Some(initial));
            Err(Failure::WrongBranch)
        },
        |_, _, _| panic!("replaced snapshot reached the collection reader"),
    );
    assert!(matches!(replaced, Err(Code::StaleCursor)));

    let unavailable = pager.page_with::<(), ()>(
        "alice",
        &codec,
        &next,
        |_, _| Err(Failure::Unverified),
        |_, _, _| panic!("unverified snapshot reached the collection reader"),
    );
    assert!(matches!(unavailable, Err(Code::Unverified)));

    let invalid = Value::Object([("limit".to_owned(), Value::Integer(0))].into());
    let invalid = pager.page_with::<(), ()>(
        "alice",
        &codec,
        &invalid,
        |_, _| panic!("invalid limit reached branch resolution"),
        |_, _, _| panic!("invalid limit reached the collection reader"),
    );
    assert!(matches!(invalid, Err(Code::InvalidArgument)));
}
