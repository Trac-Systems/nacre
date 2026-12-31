use std::{
    io::{Cursor, Write},
    time::{Duration, Instant},
};

use flate2::{Compression, GzBuilder, write::GzEncoder};

use super::*;

pub(in super::super) fn gzip(members: &[&[u8]]) -> Vec<u8> {
    let mut stored = Vec::new();
    for member in members {
        let mut member_writer = GzEncoder::new(&mut stored, Compression::fast());
        member_writer.write_all(member).unwrap();
        member_writer.finish().unwrap();
    }
    stored
}

pub(in super::super) fn pin(path: &str, codec: Codec, format: Format, stored: &[u8]) -> FilePin {
    FilePin {
        path: path.into(),
        bytes: stored.len() as u64,
        digest: *blake3::hash(stored).as_bytes(),
        sha256: Sha256::digest(stored).into(),
        codec,
        format,
        column: None,
        result: ResultPin {
            members: 0,
            decoded_bytes: 0,
            decoded_sha256: [0; 32],
            records: 0,
            records_sha256: [0; 32],
            row_groups: None,
            id_type: None,
            page_bytes: None,
        },
    }
}

pub(in super::super) fn resources() -> Resources {
    let memory = nacre_host::alloc::Scope::new(4 << 20);
    Resources::new(&memory, Instant::now() + Duration::from_secs(30), None)
}

pub(in super::super) fn limits() -> FetchLimits {
    FetchLimits {
        output_bytes: 1 << 20,
        ratio: 100,
        record_bytes: 1 << 16,
        depth: 32,
    }
}

type DocumentsRead = Vec<(u64, String, String)>;

fn collect(
    replay: &Replay<'_>,
    pin: &FilePin,
    stored: &[u8],
    chunk: usize,
) -> Result<(ResultPin, DocumentsRead), Code> {
    let mut records = Vec::new();
    let result = replay.byte_stream(Cursor::new(stored), pin, chunk, |pos, name, text| {
        records.push((pos, name.to_owned(), text.to_owned()));
        Ok(())
    })?;
    Ok((result, records))
}

#[test]
fn fetched_document_hash_vectors_one_through_three() {
    let resources = resources();
    let text = gzip(&[b"A\r", b"\n\xc3", b"\xa9\r"]);
    let lines = gzip(&[b"\n{\"text\":\"x\\ry\"}\n"]);
    let trees = gzip(&[br#"{"message_tree_id":"t","prompt":{"role":"prompter","text":"p","replies":[{"role":"assistant","text":"b","rank":null},{"role":"assistant","text":"a","rank":0},{"role":"assistant","text":"c","rank":0}]}}"#]);
    for (path, format, stored, expected, result) in [
        (
            "a.txt.gz",
            Format::Text,
            text,
            (0, "a.txt.gz", "A\né\n"),
            "c6e72b942fc5361764bda38bbf529d4c755048108b4c097c09d235f86faa2208",
        ),
        (
            "q.jsonl.gz",
            Format::Lines,
            lines,
            (1, "q.jsonl.gz:1", "x\ry"),
            "98d22cf7198dd7a52ec06d156d9a5f18c0b647348746d4833f4c86a00c4cbc1d",
        ),
        (
            "t.trees.jsonl.gz",
            Format::Trees,
            trees,
            (0, "t", "User: p\n\nAssistant: a"),
            "16e5e123f41f976ecbb2ef656edee8355909a443d59403abd2fb2b8754ee4be4",
        ),
    ] {
        let pin = pin(path, Codec::Gzip, format, &stored);
        for chunk in [1, 7, BLOCK] {
            let limits = limits();
            let remaining = Cell::new(limits.output_bytes);
            let replay = Replay {
                limits,
                remaining: &remaining,
                resources: &resources,
            };
            let (computed, records) = collect(&replay, &pin, &stored, chunk).unwrap();
            assert_eq!(computed.records, 1);
            assert_eq!(super::super::hex(computed.records_sha256), result);
            assert_eq!(
                records,
                [(expected.0, expected.1.into(), expected.2.into())]
            );
        }
    }
}

#[test]
fn fetched_output_allowance_is_shared_by_two_passes() {
    let resources = resources();
    let stored = gzip(&[b"A\r", b"\n\xc3", b"\xa9\r"]);
    let pin = pin("a.txt.gz", Codec::Gzip, Format::Text, &stored);
    for chunk in [1, BLOCK] {
        for allowance in [11, 12] {
            let limits = FetchLimits {
                output_bytes: allowance,
                ..limits()
            };
            let remaining = Cell::new(allowance);
            let replay = Replay {
                limits,
                remaining: &remaining,
                resources: &resources,
            };
            let first = collect(&replay, &pin, &stored, chunk).unwrap().0;
            assert_eq!(first.members, 3);
            assert_eq!(first.decoded_bytes, 6);
            assert_eq!(
                first.decoded_sha256,
                <Hash>::from(Sha256::digest(b"A\r\n\xc3\xa9\r"))
            );
            assert_eq!(remaining.get(), allowance - 6);
            let second = collect(&replay, &pin, &stored, chunk).map(|result| result.0);
            if allowance == 12 {
                assert_eq!(second, Ok(first));
                assert_eq!(remaining.get(), 0);
            } else {
                assert_eq!(second, Err(Code::TooLarge));
            }
        }
    }
}

#[test]
fn fetched_gzip_checks_framing_headers_empty_members_and_ratio() {
    let resources = resources();
    let run = |stored: &[u8], ratio, chunk| {
        let limits = FetchLimits { ratio, ..limits() };
        let remaining = Cell::new(limits.output_bytes);
        let replay = Replay {
            limits,
            remaining: &remaining,
            resources: &resources,
        };
        collect(
            &replay,
            &pin("a.txt.gz", Codec::Gzip, Format::Text, stored),
            stored,
            chunk,
        )
    };
    let mut header = GzBuilder::new()
        .extra(vec![2, 4])
        .filename("ignored")
        .comment("ignored")
        .write(Vec::new(), Compression::fast());
    header.write_all(b"abc").unwrap();
    let mut checked = header.finish().unwrap();
    let end = 12 + 2 + 8 + 8;
    checked[3] |= 2;
    let mut crc = flate2::Crc::new();
    crc.update(&checked[..end]);
    let trailer = (crc.sum() as u16).to_le_bytes();
    checked.splice(end..end, trailer);
    let valid = [checked.as_slice(), gzip(&[b"", b"def"]).as_slice()].concat();
    for chunk in [1, BLOCK] {
        let (computed, records) = run(&valid, 100, chunk).unwrap();
        assert_eq!(computed.members, 3);
        assert_eq!(records, [(0, "a.txt.gz".into(), "abcdef".into())]);
        assert_eq!(run(&[], 100, chunk), Err(Code::Unverified));
        assert_eq!(
            run(&[valid.as_slice(), &[0]].concat(), 100, chunk),
            Err(Code::Unverified)
        );
        assert_eq!(
            run(&valid[..valid.len() - 1], 100, chunk),
            Err(Code::Unverified)
        );
        let mut bad = valid.clone();
        bad[end] ^= 1;
        assert_eq!(run(&bad, 100, chunk), Err(Code::Unverified));
        let tail = bad.len() - 8;
        bad[end] ^= 1;
        bad[tail] ^= 1;
        assert_eq!(run(&bad, 100, chunk), Err(Code::Unverified));
        let packed = gzip(&[&[b'x'; 2000], b""]);
        let oversized_member = [gzip(&[b""]).repeat(100), packed].concat();
        assert_eq!(run(&oversized_member, 2, chunk), Err(Code::TooLarge));
        assert_eq!(
            run(&gzip(&[b"abc", &[0xc3]]), 100, chunk),
            Err(Code::Unverified)
        );
    }
}

#[test]
fn fetched_json_rejects_duplicate_keys_and_invalid_values_with_exact_bounds() {
    let resources = resources();
    let run = |raw: &[u8], depth, record_bytes| {
        let limits = FetchLimits {
            depth,
            record_bytes,
            ..limits()
        };
        let remaining = Cell::new(limits.output_bytes);
        let replay = Replay {
            limits,
            remaining: &remaining,
            resources: &resources,
        };
        collect(
            &replay,
            &pin("a.json", Codec::None, Format::Json, raw),
            raw,
            1,
        )
    };
    for bad in [
        &br#"[{"text":"x","id":-0}]"#[..],
        br#"[{"text":"x","id":1e0}]"#,
        br#"[{"text":"x","id":null}]"#,
        br#"[{"text":"x","t\u0065xt":"y"}]"#,
        br#"{"data":[],"ignored":{"a":1,"a":2}}"#,
        br#"{"data":[],"ignored":{"a":"\ud800"}}"#,
        br#"{"data":[],"ignored":{"a":NaN}}"#,
        br#"{"data":[],"ignored":[1,]}"#,
        br#"{"data":[{},]}"#,
        b"[{}] true",
        b"[{\"text\":\"\xff\"}]",
    ] {
        assert_eq!(run(bad, 16, 512), Err(Code::Unverified));
    }
    let raw = br#"{"ignored":[true, false, 1e9999], "data":[{},{"id":123456789012345678901234,"text":"x"}]}"#;
    let (_, records) = run(raw, 3, 42).unwrap();
    assert_eq!(
        records,
        [(1, "123456789012345678901234".into(), "x".into())]
    );
    assert_eq!(run(raw, 2, 512), Err(Code::TooLarge));
    assert_eq!(run(b"[{ }]", 2, 2), Err(Code::TooLarge));
    assert!(run(b"[{ }]", 2, 3).is_ok());
}

#[test]
fn fetched_tree_validates_unchosen_branches() {
    let raw = br#"{"message_tree_id":"t","prompt":{"role":"prompter","text":"p","replies":[{"role":"assistant","text":"a","rank":0},{"role":"invalid","text":"bad","rank":1}]}}"#;
    let resources = resources();
    let limits = limits();
    let remaining = Cell::new(limits.output_bytes);
    let replay = Replay {
        limits,
        remaining: &remaining,
        resources: &resources,
    };
    let pin = pin("trees.jsonl", Codec::None, Format::Trees, raw);
    assert_eq!(collect(&replay, &pin, raw, 1), Err(Code::Unverified));
}

pub(in super::super) fn bzip2(members: &[&[u8]]) -> Vec<u8> {
    let mut stored = Vec::new();
    for member in members {
        let mut writer = bzip2::write::BzEncoder::new(&mut stored, bzip2::Compression::fast());
        writer.write_all(member).unwrap();
        writer.finish().unwrap();
    }
    stored
}

#[test]
fn fetched_mediawiki_bzip2_document_hash_vector_four() {
    let head = b"\xef\xbb\xbf<?xml version='1.0' encoding='utf-8'?>\r\n\
        <m:mediawiki xmlns:m='http://www.mediawiki.org/xml/export-0.10/'>\
        <siteinfo xmlns='http://www.mediawiki.org/xml/export-0.10/'><page/></siteinfo>\
        <m:page><m:title>Talk</m:title><m:ns>1</m:ns></m:page>\
        <m:page><m:title>Alias</m:title><m:ns>0</m:ns><m:redirect/></m:page>\
        <p:page xmlns:p='http://www.mediawiki.org/xml/export-0.10/'><p:title>X&am";
    let tail = b"p;Y</p:title><p:ns>0</p:ns><p:revision>\
        <p:text>[[A|B]] &amp;lt;\r\n<![CDATA[<i>]]></p:text>\
        </p:revision></p:page></m:mediawiki>\n";
    let stored = bzip2(&[head, b"", tail]);
    let pin = pin(
        "dump.xml-p1p3.bz2",
        Codec::Bzip2,
        Format::MediaWiki,
        &stored,
    );
    let resources = resources();
    for chunk in [1, 7, BLOCK] {
        let limits = limits();
        let remaining = Cell::new(limits.output_bytes);
        let replay = Replay {
            limits,
            remaining: &remaining,
            resources: &resources,
        };
        let (result, documents) = collect(&replay, &pin, &stored, chunk).unwrap();
        assert_eq!(documents, [(2, "X&Y".into(), "[[A|B]] &lt;\n<i>".into())]);
        assert_eq!(result.members, 3);
        assert_eq!(result.decoded_bytes, (head.len() + tail.len()) as u64);
        assert_eq!(
            result.decoded_sha256,
            <Hash>::from(Sha256::digest([head.as_slice(), tail].concat()))
        );
        assert_eq!(
            super::super::hex(result.records_sha256),
            "90039b8941c66fe9a2315f94d2c2e07cf4b8bfd964aa5fef4a810c9baf100e69"
        );
    }
}

#[test]
fn fetched_bzip2_checks_headers_crc_and_complete_byte_boundary() {
    let resources = resources();
    let run = |stored: &[u8], ratio, chunk| {
        let limits = FetchLimits { ratio, ..limits() };
        let remaining = Cell::new(limits.output_bytes);
        let replay = Replay {
            limits,
            remaining: &remaining,
            resources: &resources,
        };
        let pin = pin("a.txt.bz2", Codec::Bzip2, Format::Text, stored);
        collect(&replay, &pin, stored, chunk)
    };
    let valid = bzip2(&[b"A\r", b"\n\xc3", b"", b"\xa9\r"]);
    let mut bad_block = valid.clone();
    bad_block[10] ^= 1;
    let mut bad_combined = valid.clone();
    let crc = bad_combined.len() - 3;
    bad_combined[crc] ^= 1;
    let mut bad_header = valid.clone();
    bad_header[3] = b'0';
    let packed = bzip2(&[&[b'x'; 2000]]);
    let oversized_member = [bzip2(&[b""]).repeat(100), packed].concat();
    for chunk in [1, 7, BLOCK] {
        let (result, records) = run(&valid, 100, chunk).unwrap();
        assert_eq!(result.members, 4);
        assert_eq!(records, [(0, "a.txt.bz2".into(), "A\né\n".into())]);
        for bad in [
            &[][..],
            &valid[..valid.len() - 1],
            &bad_block,
            &bad_combined,
            &bad_header,
            &[valid.as_slice(), &[0]].concat(),
            &[valid.as_slice(), gzip(&[b""]).as_slice()].concat(),
            &[valid.as_slice(), b"BZh"].concat(),
        ] {
            assert_eq!(run(bad, 100, chunk), Err(Code::Unverified));
        }
        assert_eq!(run(&oversized_member, 2, chunk), Err(Code::TooLarge));
    }
}

#[test]
fn fetched_mediawiki_validates_skipped_pages_and_xml_structure() {
    let resources = resources();
    let run = |raw: &str, record_bytes, depth| {
        let limits = FetchLimits {
            record_bytes,
            depth,
            ..limits()
        };
        let remaining = Cell::new(limits.output_bytes);
        let replay = Replay {
            limits,
            remaining: &remaining,
            resources: &resources,
        };
        let pin = pin("a.xml", Codec::None, Format::MediaWiki, raw.as_bytes());
        collect(&replay, &pin, raw.as_bytes(), 1)
    };
    for bad in [
        "<!DOCTYPE mediawiki [<!ENTITY x 'hi'>]><mediawiki/>",
        " <?xml version='1.0'?><mediawiki/>",
        "<?xml version='1.1'?><mediawiki/>",
        "<?xml version='1.0' encoding='UTF-16'?><mediawiki/>",
        "<?xml version='1.0'encoding='UTF-8'?><mediawiki/>",
        "<mediawiki/><mediawiki/>",
        "<mediawiki/>trailing",
        "<mediawiki>&unknown;</mediawiki>",
        "<mediawiki><unknown>&#x0;</unknown></mediawiki>",
        "<mediawiki><unknown attr='&#x+41;'/></mediawiki>",
        "<mediawiki><unknown attr='&unknown;'/></mediawiki>",
        "<mediawiki><unknown attr='<'/></mediawiki>",
        "<mediawiki><unknown a='1'b='2'/></mediawiki>",
        "<mediawiki><unknown a='1' a='2'/></mediawiki>",
        "<mediawiki xmlns:x='urn:a' xmlns:y='urn:a' x:b='1' y:b='2'/>",
        "<mediawiki xmlns:xml='urn:a'/>",
        "<mediawiki><not:bound/></mediawiki>",
        "<mediawiki><:oops/></mediawiki>",
        "<mediawiki xmlns='urn:unknown'/>",
        "<mediawiki><![CDATA[x]]>]]></mediawiki>",
        "<mediawiki><!-- x--y --></mediawiki>",
        "<mediawiki><?XML some?></mediawiki>",
        "<mediawiki><? bad?></mediawiki>",
        "<mediawiki><page><title>x</title><ns>01</ns></page></mediawiki>",
        "<mediawiki><page><title>x</title><ns>-0</ns></page></mediawiki>",
        "<mediawiki><page><title><b>x</b></title><ns>1</ns></page></mediawiki>",
        "<mediawiki><page><title>x</title><ns>1</ns><revision/><revision/></page></mediawiki>",
        "<mediawiki><page><title>x</title><ns>1</ns><revision><text/><text/></revision></page></mediawiki>",
        "<mediawiki><page><title>x</title><ns>0</ns><redirect/><redirect/></page></mediawiki>",
    ] {
        assert_eq!(run(bad, 1024, 12), Err(Code::Unverified), "{bad}");
    }
    let page = "<page><title> x </title><ns>0</ns><revision><text>&#13;<!-- c -->\n\
        <![CDATA[x&y\r\nz]]><?pi ignore?>&lt;</text></revision></page>";
    let input = format!("<mediawiki>{page}</mediawiki>");
    assert_eq!(
        run(&input, page.len() as u64, 4).unwrap().1,
        [(0, " x ".into(), "\nx&y\nz<".into())]
    );
    assert_eq!(run(&input, page.len() as u64 - 1, 4), Err(Code::TooLarge));
    assert_eq!(run(&input, 1024, 3), Err(Code::TooLarge));

    let raw = "<mediawiki xmlns='http://www.mediawiki.org/xml/export-0.1&#49;/' xmlns:x='urn:x'>\
        <page><title>x</title><ns>0</ns><revision deleted=''><text>ignore</text></revision></page>\
        <page><title>x</title><ns>0</ns><revision><text deleted=''>ignore</text></revision></page>\
        <x:page/>\
        <page><x:title>ignore</x:title><title>title</title><ns>0</ns>\
        <revision x:deleted=''><text>#REDIRECT [[page]]</text></revision></page></mediawiki>";
    assert_eq!(
        run(raw, 1024, 4).unwrap().1,
        [(2, "title".into(), "#REDIRECT [[page]]".into())]
    );
}
