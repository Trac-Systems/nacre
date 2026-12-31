use std::{cell::Cell, io::Cursor, sync::Arc};

use parquet::{
    basic::{Compression, Encoding},
    data_type::{ByteArray, ByteArrayType, Int32Type, Int64Type},
    file::{
        metadata::{
            ColumnChunkMetaData, FileMetaData, ParquetMetaData, ParquetMetaDataWriter,
            RowGroupMetaData,
        },
        properties::{EnabledStatistics, WriterProperties, WriterVersion},
        writer::SerializedFileWriter,
    },
    schema::{parser::parse_message_type, types::SchemaDescriptor},
};

use super::super::{
    FetchLimits,
    tests::{limits, pin, resources},
};
use super::*;
use crate::local::training_host::teacher::build::records::{
    fetch_pin::{Codec, Format},
    hex,
};

type Records = Vec<(u64, String, String)>;

struct TinyReads {
    cursor: Cursor<Vec<u8>>,
    chunk: usize,
}

impl Read for TinyReads {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(self.chunk);
        self.cursor.read(&mut out[..n])
    }
}

impl Seek for TinyReads {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        self.cursor.seek(target)
    }
}

fn collect(
    raw: &[u8],
    column: &str,
    chunk: usize,
    limits: FetchLimits,
) -> Result<(ResultPin, Records), Code> {
    let resources = resources();
    let remaining = Cell::new(limits.output_bytes);
    let replay = Replay {
        limits,
        remaining: &remaining,
        resources: &resources,
    };
    let mut pin = pin("p.parquet", Codec::None, Format::Parquet, raw);
    pin.column = Some(column.into());
    let mut records = Vec::new();
    let mut input = TinyReads {
        cursor: Cursor::new(raw.to_vec()),
        chunk,
    };
    let result = read(&mut input, &pin, &replay, |pos, name, text| {
        records.push((pos, name.to_owned(), text.to_owned()));
        Ok(())
    })?;
    assert_eq!(
        remaining.get(),
        limits.output_bytes - result.decoded_bytes - result.page_bytes.unwrap()
    );
    Ok((result, records))
}

fn options(
    version: WriterVersion,
    snappy: bool,
    dictionary: bool,
    batch: usize,
) -> WriterProperties {
    WriterProperties::builder()
        .set_writer_version(version)
        .set_statistics_enabled(EnabledStatistics::None)
        .set_compression(if snappy {
            Compression::SNAPPY
        } else {
            Compression::UNCOMPRESSED
        })
        .set_data_page_v2_compression_ratio_threshold(1.0)
        .set_encoding(Encoding::PLAIN)
        .set_dictionary_enabled(dictionary)
        .set_data_page_row_count_limit(batch)
        .set_write_batch_size(batch)
        .build()
}

fn write_text(columns: &str, groups: &[&[Option<&str>]], props: WriterProperties) -> Vec<u8> {
    let schema = Arc::new(parse_message_type(columns).unwrap());
    let mut writer = SerializedFileWriter::new(Vec::new(), schema, Arc::new(props)).unwrap();
    for &rows in groups {
        let values = rows
            .iter()
            .flatten()
            .map(|&text| ByteArray::from(text))
            .collect::<Vec<_>>();
        let definition = rows
            .iter()
            .map(|text| i16::from(text.is_some()))
            .collect::<Vec<_>>();
        let mut group = writer.next_row_group().unwrap();
        while let Some(mut column) = group.next_column().unwrap() {
            column
                .typed::<ByteArrayType>()
                .write_batch(&values, Some(&definition), None)
                .unwrap();
            column.close().unwrap();
        }
        group.close().unwrap();
    }
    writer.into_inner().unwrap()
}

pub(in super::super::super) fn with_ids(ids: &[&str], text: &[&str]) -> Vec<u8> {
    let schema = Arc::new(
        parse_message_type(
            "message root { REQUIRED BINARY id (UTF8); REQUIRED BINARY text (UTF8); }",
        )
        .unwrap(),
    );
    let props = options(WriterVersion::PARQUET_2_0, true, true, 1);
    let mut writer = SerializedFileWriter::new(Vec::new(), schema, Arc::new(props)).unwrap();
    let mut group = writer.next_row_group().unwrap();
    for strings in [ids, text] {
        let values = strings
            .iter()
            .map(|&text| ByteArray::from(text))
            .collect::<Vec<_>>();
        let mut column = group.next_column().unwrap().unwrap();
        column
            .typed::<ByteArrayType>()
            .write_batch(&values, None, None)
            .unwrap();
        column.close().unwrap();
    }
    group.close().unwrap();
    writer.into_inner().unwrap()
}

#[test]
fn fetched_parquet_document_hash_vector_five_and_logical_rows() {
    for version in [WriterVersion::PARQUET_1_0, WriterVersion::PARQUET_2_0] {
        for (snappy, dictionary, batch) in [
            (false, false, 1),
            (false, true, 2),
            (true, false, 2),
            (true, true, 1),
        ] {
            let raw = write_text(
                "message root { OPTIONAL BINARY text (STRING); }",
                &[&[None, Some(" ")], &[Some("é"), Some("A\r\n")]],
                options(version, snappy, dictionary, batch),
            );
            for chunk in [1, 8192] {
                let (result, records) =
                    collect(&raw, "text", chunk, limits()).unwrap_or_else(|code| {
                        panic!("{version:?}, {snappy}, {dictionary}, {batch}: {code:?}")
                    });
                assert_eq!(
                    records,
                    [
                        (2, "p.parquet:2".into(), "é".into()),
                        (3, "p.parquet:3".into(), "A\r\n".into())
                    ]
                );
                assert_eq!(result.records, 2);
                assert_eq!(result.members, 0);
                assert_eq!(result.id_type, Some(IdType::Absent));
                assert_eq!(result.row_groups, Some(vec![2, 2]));
                assert_eq!(result.decoded_bytes, 38);
                assert_eq!(
                    hex(result.decoded_sha256),
                    "a2c38e4ca4dea0e314f6f4466ab511efbc2ffeb46893ec9a8492cc7d135cf471"
                );
                assert_eq!(
                    hex(result.records_sha256),
                    "ed4cb28a7d19b01e21ee027c2248291f48fc981410d9f1f6eab5b8fe384b06fe"
                );
                let output_bytes = result.decoded_bytes + result.page_bytes.unwrap();
                assert!(
                    collect(
                        &raw,
                        "text",
                        chunk,
                        FetchLimits {
                            output_bytes,
                            ..limits()
                        }
                    )
                    .is_ok()
                );
                assert_eq!(
                    collect(
                        &raw,
                        "text",
                        chunk,
                        FetchLimits {
                            output_bytes: output_bytes - 1,
                            ..limits()
                        }
                    ),
                    Err(Code::TooLarge)
                );
            }
        }
    }
}

#[test]
fn fetched_parquet_aligns_ids_with_text_across_pages_and_nulls() {
    for (id_field, kind) in [
        ("OPTIONAL BINARY id (UTF8);", IdType::String),
        ("OPTIONAL INT32 id (INT_32);", IdType::Int32),
        ("OPTIONAL INT64 id;", IdType::Int64),
    ] {
        let schema = format!("message root {{ OPTIONAL BINARY text (UTF8); {id_field} }}");
        let schema = Arc::new(parse_message_type(&schema).unwrap());
        let properties = options(WriterVersion::PARQUET_2_0, true, true, 1);
        let mut writer =
            SerializedFileWriter::new(Vec::new(), schema, Arc::new(properties)).unwrap();
        let mut group = writer.next_row_group().unwrap();
        let mut text = group.next_column().unwrap().unwrap();
        text.typed::<ByteArrayType>()
            .write_batch(
                &[
                    ByteArray::from("first"),
                    ByteArray::from("fallback"),
                    ByteArray::from("last"),
                ],
                Some(&[1, 0, 1, 1]),
                None,
            )
            .unwrap();
        text.close().unwrap();
        let mut id = group.next_column().unwrap().unwrap();
        match kind {
            IdType::String => id
                .typed::<ByteArrayType>()
                .write_batch(
                    &[
                        ByteArray::from("-2"),
                        ByteArray::from("unused"),
                        ByteArray::from("9"),
                    ],
                    Some(&[1, 1, 0, 1]),
                    None,
                )
                .unwrap(),
            IdType::Int32 => id
                .typed::<Int32Type>()
                .write_batch(&[-2, 8, 9], Some(&[1, 1, 0, 1]), None)
                .unwrap(),
            IdType::Int64 => id
                .typed::<Int64Type>()
                .write_batch(&[-2, 8, 9], Some(&[1, 1, 0, 1]), None)
                .unwrap(),
            IdType::Absent => unreachable!(),
        };
        id.close().unwrap();
        group.close().unwrap();
        let raw = writer.into_inner().unwrap();
        let (result, records) = collect(&raw, "text", 7, limits()).unwrap();
        assert_eq!(result.id_type, Some(kind));
        assert_eq!(
            records,
            [
                (0, "-2".into(), "first".into()),
                (2, "p.parquet:2".into(), "fallback".into()),
                (3, "9".into(), "last".into()),
            ]
        );
    }
}

fn footer_start(raw: &[u8]) -> usize {
    let bytes = &raw[raw.len() - 8..raw.len() - 4];
    raw.len() - 8 - u32::from_le_bytes(bytes.try_into().unwrap()) as usize
}

// Handframe a single page with a known checksum and use the writer for its
// metadata. Test each altered field while all other metadata remains intact.
fn one_page(body: &[u8], expanded: i32, crc: u32, external: bool) -> Vec<u8> {
    fn zigzag(output: &mut Vec<u8>, value: i32) {
        let mut n = ((value as u32) << 1) ^ ((value >> 31) as u32);
        while n >= 128 {
            output.push(n as u8 | 0x80);
            n >>= 7;
        }
        output.push(n as u8);
    }

    let schema =
        Arc::new(parse_message_type("message root { REQUIRED BINARY text (STRING); }").unwrap());
    let schema = Arc::new(SchemaDescriptor::new(schema));
    let mut bytes = b"PAR1".to_vec();
    for number in [0, expanded, body.len() as i32, crc as i32] {
        bytes.push(0x15);
        zigzag(&mut bytes, number);
    }
    bytes.extend_from_slice(&[0x1c, 0x15, 2, 0x15, 0, 0x15, 6, 0x15, 6, 0, 0]);
    let header = bytes.len() as i64 - 4;
    bytes.extend_from_slice(body);

    let size = header + body.len() as i64;
    let unpacked = header + i64::from(expanded);
    let mut column = ColumnChunkMetaData::builder(schema.column(0))
        .set_encodings(vec![Encoding::PLAIN])
        .set_num_values(1)
        .set_data_page_offset(4)
        .set_total_uncompressed_size(unpacked)
        .set_total_compressed_size(size);
    if external {
        column = column.set_file_path("other.parquet".into());
    }
    let group = RowGroupMetaData::builder(schema.clone())
        .set_num_rows(1)
        .set_total_byte_size(unpacked)
        .set_column_metadata(vec![column.build().unwrap()])
        .build()
        .unwrap();
    let file = FileMetaData::new(1, 1, None, None, schema, None);
    let meta = ParquetMetaData::new(file, vec![group]);
    ParquetMetaDataWriter::new(&mut bytes, &meta)
        .finish()
        .unwrap();
    bytes
}

#[test]
fn fetched_parquet_rejects_bad_footer_columns_crc_and_page_bounds() {
    let body = b"\x01\x00\x00\x00x";
    let mut crc = flate2::Crc::new();
    crc.update(body);
    let good = one_page(body, 5, crc.sum(), false);
    assert_eq!(
        collect(&good, "text", 1, limits()).unwrap().1,
        [(0, "p.parquet:0".into(), "x".into())]
    );
    assert_eq!(collect(&good, "other", 1, limits()), Err(Code::Unverified));
    for raw in [
        one_page(body, 5, crc.sum() ^ 1, false),
        one_page(body, 5, crc.sum(), true),
        one_page(body, 4, crc.sum(), false),
        write_text(
            "message root { OPTIONAL BINARY text (UTF8); OPTIONAL BINARY text (UTF8); }",
            &[&[Some("duplicate")]],
            options(WriterVersion::PARQUET_1_0, false, false, 10),
        ),
    ] {
        assert_eq!(collect(&raw, "text", 1, limits()), Err(Code::Unverified));
    }
    let mut bad_markers = good.clone();
    bad_markers[0] = 0;
    assert_eq!(
        collect(&bad_markers, "text", 1, limits()),
        Err(Code::Unverified)
    );
    let mut bad_length = good.clone();
    let tail = bad_length.len() - 8;
    bad_length[tail..tail + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        collect(&bad_length, "text", 1, limits()),
        Err(Code::Unverified)
    );
    let mut extra = good.clone();
    let tail = extra.len() - 8;
    let length = tail - footer_start(&extra);
    extra[tail..tail + 4].copy_from_slice(&(length as u32 + 1).to_le_bytes());
    extra.insert(tail, 0);
    assert_eq!(collect(&extra, "text", 1, limits()), Err(Code::Unverified));

    let raw = write_text(
        "message root { OPTIONAL BINARY text (UTF8); }",
        &[&[Some(&"x".repeat(8192))]],
        options(WriterVersion::PARQUET_1_0, true, false, 1),
    );
    assert_eq!(
        collect(
            &raw,
            "text",
            1,
            FetchLimits {
                ratio: 2,
                ..limits()
            }
        ),
        Err(Code::TooLarge)
    );
    assert_eq!(
        collect(
            &raw,
            "text",
            1,
            FetchLimits {
                record_bytes: 4096,
                ..limits()
            }
        ),
        Err(Code::TooLarge)
    );
}

#[test]
fn fetched_parquet_rejects_bad_dictionary_values_and_indices() {
    let raw = write_text(
        "message root { OPTIONAL BINARY text (UTF8); }",
        &[&[Some("first"), Some("second")]],
        options(WriterVersion::PARQUET_1_0, false, true, 100),
    );
    let footer_at = footer_start(&raw);
    let meta = footer::read(
        &raw[footer_at..raw.len() - 8],
        footer_at as u64,
        "text",
        &resources(),
    )
    .unwrap();
    let end = meta.groups[0].text.range.end as usize;
    let mut bad = raw.clone();
    assert_eq!(bad[end - 1], 2);
    // Expand the bit width and supply an index outside the two-entry dictionary.
    bad[end - 3] = 2;
    bad[end - 1] = 3;
    assert_eq!(collect(&bad, "text", 8192, limits()), Err(Code::Unverified));

    let mut bad = raw;
    let at = bad.windows(5).position(|bytes| bytes == b"first").unwrap();
    bad[at] = 0xff;
    assert_eq!(collect(&bad, "text", 8192, limits()), Err(Code::Unverified));
}
