use nacre_codec::{
    BoundedBytes, BoundedString, Decode, Encode, Error, List, Reader, SortedSet, VarU64, Versioned,
    decode_exact, impl_nbe_enum, impl_nbe_struct,
};
use proptest::prelude::*;
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Choice {
    Empty,
    Pair(i16, VarU64),
    Named {
        label: BoundedString<64>,
        flag: bool,
    },
}

impl_nbe_enum!(Choice {
    0 => Empty,
    4 => Pair(number: i16, count: VarU64),
    19 => Named { label: BoundedString<64>, flag: bool },
});

#[derive(Clone, Debug, Eq, PartialEq)]
struct Record {
    choices: List<Choice, 3>,
    bytes: Option<BoundedBytes<16>>,
}

impl_nbe_struct!(Record {
    choices: List<Choice, 3>,
    bytes: Option<BoundedBytes<16>>,
});

type Object = Versioned<Record, 3>;

fn round_trip<T: Encode + Decode + PartialEq + std::fmt::Debug>(value: T) {
    let encoded = value.encode_to_vec();
    assert_eq!(decode_exact::<T>(&encoded).unwrap(), value);
}

#[test]
fn fixed_width_bytes() {
    assert_eq!(0x1234u16.encode_to_vec(), [0x34, 0x12]);
    assert_eq!(0x12345678u32.encode_to_vec(), [0x78, 0x56, 0x34, 0x12]);
    assert_eq!(
        0x0123456789abcdefu64.encode_to_vec(),
        [0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01]
    );
    assert_eq!(
        0x0123456789abcdef_fedcba9876543210u128.encode_to_vec(),
        [
            0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45,
            0x23, 0x01,
        ]
    );
    assert_eq!(255u8.encode_to_vec(), [255]);
    assert_eq!((-128i8).encode_to_vec(), [0x80]);
    assert_eq!((-2i16).encode_to_vec(), [0xfe, 0xff]);
    assert_eq!((-2i32).encode_to_vec(), [0xfe, 0xff, 0xff, 0xff]);
    assert_eq!(i64::MIN.encode_to_vec(), [0, 0, 0, 0, 0, 0, 0, 0x80]);
    assert_eq!([0, 255, 17u8].encode_to_vec(), [0, 255, 17]);
    round_trip([0u8; 0]);
    round_trip([0xffu8; 32]);
}

#[test]
fn fixed_width_truncation() {
    assert!(matches!(
        u8::decode_exact(&[]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(matches!(
        u16::decode_exact(&[1]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(matches!(
        u32::decode_exact(&[1; 3]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(matches!(
        u64::decode_exact(&[1; 7]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(matches!(
        u128::decode_exact(&[1; 15]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(matches!(
        i8::decode_exact(&[]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(matches!(
        i16::decode_exact(&[1]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(matches!(
        i32::decode_exact(&[1; 3]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(matches!(
        i64::decode_exact(&[1; 7]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert!(matches!(
        <[u8; 32]>::decode_exact(&[1; 31]),
        Err(Error::UnexpectedEof { .. })
    ));
}

#[test]
fn reader_and_exact_decoding() {
    let mut reader = Reader::new(&[1, 0, 2]);
    assert_eq!(u16::decode(&mut reader).unwrap(), 1);
    assert_eq!(reader.remaining(), 1);
    assert_eq!(
        reader.take(2),
        Err(Error::UnexpectedEof {
            needed: 2,
            remaining: 1
        })
    );
    assert_eq!(reader.remaining_bytes(), [2]);
    assert_eq!(u8::decode(&mut reader).unwrap(), 2);
    assert_eq!(reader.remaining(), 0);

    assert_eq!(u16::decode_exact(&[1, 0, 2]), Err(Error::TrailingBytes(1)));
    assert_eq!(
        Option::<u16>::decode_exact(&[0, 0, 0]),
        Err(Error::TrailingBytes(2))
    );
    let mut out = vec![99];
    <&u16 as Encode>::encode(&&0x1234, &mut out);
    assert_eq!(out, [99, 0x34, 0x12]);
}

#[test]
fn varint_boundaries_and_errors() {
    let cases: &[(u64, &[u8])] = &[
        (0, &[0]),
        (1, &[1]),
        (127, &[127]),
        (128, &[128, 1]),
        (255, &[255, 1]),
        (16_383, &[255, 127]),
        (16_384, &[128, 128, 1]),
        (1 << 63, &[128, 128, 128, 128, 128, 128, 128, 128, 128, 1]),
        (u64::MAX, &[255, 255, 255, 255, 255, 255, 255, 255, 255, 1]),
    ];
    for &(number, octets) in cases {
        assert_eq!(VarU64(number).encode_to_vec(), octets);
        assert_eq!(VarU64::decode_exact(octets).unwrap(), VarU64(number));
    }
    // Both sides of every one-byte growth boundary.
    for shift in (7..64).step_by(7) {
        round_trip(VarU64((1u64 << shift) - 1));
        round_trip(VarU64(1u64 << shift));
    }

    for bytes in [&[0x80, 0][..], &[0x81, 0], &[0xff, 0x80, 0]] {
        assert_eq!(VarU64::decode_exact(bytes), Err(Error::NonMinimalVarint));
    }
    let mut ten = [0xff; 10];
    ten[9] = 0;
    assert_eq!(VarU64::decode_exact(&ten), Err(Error::NonMinimalVarint));
    ten[9] = 2;
    assert_eq!(VarU64::decode_exact(&ten), Err(Error::VarintOverflow));
    assert_eq!(
        VarU64::decode_exact(&[0x80; 10]),
        Err(Error::VarintOverflow)
    );
    let mut eleven = [0x80; 11];
    eleven[10] = 1;
    assert_eq!(VarU64::decode_exact(&eleven), Err(Error::VarintOverflow));
    assert!(matches!(
        VarU64::decode_exact(&[0x80; 9]),
        Err(Error::UnexpectedEof { .. })
    ));
    assert_eq!(VarU64::decode_exact(&[0, 0]), Err(Error::TrailingBytes(1)));
}

#[test]
fn bool_and_option_tags() {
    assert_eq!(false.encode_to_vec(), [0]);
    assert_eq!(true.encode_to_vec(), [1]);
    round_trip(false);
    round_trip(true);
    assert_eq!(None::<u16>.encode_to_vec(), [0]);
    assert_eq!(Some(0x1234u16).encode_to_vec(), [1, 0x34, 0x12]);
    round_trip(None::<u16>);
    round_trip(Some(0x1234u16));
    for tag in 2..=255 {
        assert_eq!(bool::decode_exact(&[tag]), Err(Error::InvalidBool(tag)));
        assert_eq!(
            Option::<u16>::decode_exact(&[tag]),
            Err(Error::InvalidOptionTag(tag))
        );
    }
    assert!(matches!(
        Option::<u16>::decode_exact(&[1]),
        Err(Error::UnexpectedEof { .. })
    ));
}

#[test]
fn byte_and_string_limits() {
    let value = BoundedBytes::<3>::new(vec![1, 0, 255]).unwrap();
    assert_eq!(value.encode_to_vec(), [3, 1, 0, 255]);
    assert_eq!(value.as_slice(), [1, 0, 255]);
    round_trip(value.clone());
    assert_eq!(value.into_inner(), [1, 0, 255]);
    round_trip(BoundedBytes::<0>::new(Vec::new()).unwrap());
    assert_eq!(
        BoundedBytes::<2>::new(vec![0; 3]),
        Err(Error::LengthLimit { length: 3, max: 2 })
    );
    assert_eq!(
        BoundedBytes::<2>::decode_exact(&[3, 0, 0, 0]),
        Err(Error::LengthLimit { length: 3, max: 2 })
    );
    assert_eq!(
        BoundedBytes::<4>::decode_exact(&[0x80, 0]),
        Err(Error::NonMinimalVarint)
    );

    let text = BoundedString::<3>::new("é!".into()).unwrap();
    assert_eq!(text.encode_to_vec(), [3, 0xc3, 0xa9, b'!']);
    assert_eq!(text.as_str(), "é!");
    round_trip(text.clone());
    assert_eq!(text.into_inner(), "é!");
    round_trip(BoundedString::<0>::new(String::new()).unwrap());
    assert_eq!(
        BoundedString::<1>::new("é".into()),
        Err(Error::LengthLimit { length: 2, max: 1 })
    );
    assert_eq!(
        BoundedString::<1>::decode_exact(&[2, 0xc3, 0xa9]),
        Err(Error::LengthLimit { length: 2, max: 1 })
    );
    assert_eq!(
        BoundedString::<4>::decode_exact(&[1, 0xff]),
        Err(Error::InvalidUtf8)
    );
    assert_eq!(
        BoundedString::<4>::decode_exact(&[2, 0xc0, 0xaf]),
        Err(Error::InvalidUtf8)
    );
    assert_eq!(
        BoundedString::<4>::decode_exact(&[3, b'e', 0xcc, 0x81]),
        Err(Error::NonNfcString)
    );
    assert_eq!(
        BoundedString::<4>::new("e\u{301}".into()),
        Err(Error::NonNfcString)
    );
    // A standalone combining mark is already NFC.
    round_trip(BoundedString::<4>::new("\u{301}".into()).unwrap());
}

#[test]
fn length_prefixes_are_checked_before_allocating() {
    let bytes = VarU64(1_000_000_000).encode_to_vec();
    assert_eq!(
        BoundedBytes::<1_000_000_000>::decode_exact(&bytes),
        Err(Error::UnexpectedEof {
            needed: 1_000_000_000,
            remaining: 0
        })
    );
    assert_eq!(
        BoundedString::<1_000_000_000>::decode_exact(&bytes),
        Err(Error::UnexpectedEof {
            needed: 1_000_000_000,
            remaining: 0
        })
    );

    // The element decoder must never be reached for an impossible count.
    #[derive(Debug, PartialEq)]
    struct NeverDecode;
    impl Decode for NeverDecode {
        const MIN_ENCODED_LEN: usize = 2;

        fn decode(_: &mut Reader<'_>) -> Result<Self, Error> {
            panic!("length preflight should reject the collection")
        }
    }

    assert_eq!(
        List::<NeverDecode, 1_000_000_000>::decode_exact(&bytes),
        Err(Error::UnexpectedEof {
            needed: 2_000_000_000,
            remaining: 0
        })
    );
    assert_eq!(
        SortedSet::<NeverDecode, 1_000_000_000>::decode_exact(&bytes),
        Err(Error::UnexpectedEof {
            needed: 2_000_000_000,
            remaining: 0
        })
    );
    assert_eq!(
        List::<NeverDecode, 1>::decode_exact(&[2, 0, 0, 0, 0]),
        Err(Error::LengthLimit { length: 2, max: 1 })
    );

    let overflow_count = VarU64(usize::MAX as u64).encode_to_vec();
    assert_eq!(
        List::<NeverDecode, { usize::MAX }>::decode_exact(&overflow_count),
        Err(Error::LengthOverflow)
    );
    assert_eq!(
        BoundedBytes::<{ usize::MAX }>::decode_exact(&overflow_count),
        Err(Error::UnexpectedEof {
            needed: usize::MAX,
            remaining: 0
        })
    );

    // A count can fit the minimum length and still fail individual decoding.
    assert!(matches!(
        List::<BoundedBytes<8>, 8>::decode_exact(&[2, 5, 0]),
        Err(Error::UnexpectedEof { .. })
    ));
}

#[test]
fn lists_and_sorted_sets() {
    let list = List::<u16, 2>::new(vec![1, 256]).unwrap();
    assert_eq!(list.encode_to_vec(), [2, 1, 0, 0, 1]);
    assert_eq!(list.as_slice(), [1, 256]);
    round_trip(list.clone());
    assert_eq!(list.into_inner(), [1, 256]);
    round_trip(List::<u16, 0>::new(Vec::new()).unwrap());
    assert_eq!(
        List::<u8, 1>::new(vec![0, 1]),
        Err(Error::LengthLimit { length: 2, max: 1 })
    );
    assert_eq!(
        List::<u8, 1>::decode_exact(&[2, 0, 1]),
        Err(Error::LengthLimit { length: 2, max: 1 })
    );

    // Numeric order is different from little-endian wire order.
    let set = SortedSet::<u16, 2>::new(vec![256, 1]).unwrap();
    assert_eq!(set.encode_to_vec(), [2, 0, 1, 1, 0]);
    assert_eq!(set.as_slice(), [256, 1]);
    round_trip(set.clone());
    assert_eq!(set.into_inner(), [256, 1]);
    round_trip(SortedSet::<u16, 0>::new(Vec::new()).unwrap());
    assert_eq!(
        SortedSet::<u16, 2>::new(vec![1, 256]),
        Err(Error::NonIncreasingSet)
    );
    assert_eq!(
        SortedSet::<u16, 2>::new(vec![1, 1]),
        Err(Error::NonIncreasingSet)
    );
    assert_eq!(
        SortedSet::<u16, 2>::decode_exact(&[2, 1, 0, 0, 1]),
        Err(Error::NonIncreasingSet)
    );
    assert_eq!(
        SortedSet::<u16, 2>::decode_exact(&[2, 1, 0, 1, 0]),
        Err(Error::NonIncreasingSet)
    );
    assert_eq!(
        SortedSet::<u8, 1>::decode_exact(&[2, 0, 1]),
        Err(Error::LengthLimit { length: 2, max: 1 })
    );

    // Variable-width elements are compared with their complete encoding,
    // including the length prefix.
    let short = BoundedBytes::<2>::new(vec![255]).unwrap();
    let long = BoundedBytes::<2>::new(vec![0, 0]).unwrap();
    round_trip(SortedSet::<_, 2>::new(vec![short, long]).unwrap());
}

#[test]
fn zero_width_items() {
    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Empty {}
    impl_nbe_struct!(Empty {});

    let list = List::<Empty, 2>::new(vec![Empty {}, Empty {}]).unwrap();
    assert_eq!(list.encode_to_vec(), [2]);
    round_trip(list);
    round_trip(SortedSet::<[u8; 0], 1>::new(vec![[]]).unwrap());
    assert_eq!(
        SortedSet::<[u8; 0], 2>::decode_exact(&[2]),
        Err(Error::NonIncreasingSet)
    );
    assert_eq!(
        List::<Empty, 0>::decode_exact(&[1]),
        Err(Error::LengthLimit { length: 1, max: 0 })
    );
}

#[test]
fn macros_and_version_prefix() {
    let empty = Choice::Empty;
    let pair = Choice::Pair(-2, VarU64(128));
    let named = Choice::Named {
        label: BoundedString::new("x".into()).unwrap(),
        flag: true,
    };
    assert_eq!(empty.encode_to_vec(), [0]);
    assert_eq!(pair.encode_to_vec(), [4, 0xfe, 0xff, 0x80, 1]);
    assert_eq!(named.encode_to_vec(), [19, 1, b'x', 1]);
    for tag in [1, 3, 5, 255] {
        assert_eq!(
            Choice::decode_exact(&[tag]),
            Err(Error::UnknownEnumTag(tag))
        );
    }
    round_trip(empty.clone());
    round_trip(pair.clone());
    round_trip(named.clone());
    let object: Object = Versioned(Record {
        choices: List::new(vec![empty, pair, named]).unwrap(),
        bytes: Some(BoundedBytes::new(vec![255]).unwrap()),
    });
    let encoded = object.encode_to_vec();
    assert_eq!(
        encoded,
        [
            3, 0, 3, 0, 4, 0xfe, 0xff, 0x80, 1, 19, 1, b'x', 1, 1, 1, 255
        ]
    );
    round_trip(object);
    for end in 0..encoded.len() {
        assert!(Object::decode_exact(&encoded[..end]).is_err());
    }
    let mut wrong_version = encoded.clone();
    wrong_version[0] = 4;
    assert_eq!(
        Object::decode_exact(&wrong_version),
        Err(Error::UnsupportedVersion {
            expected: 3,
            actual: 4
        })
    );
    let mut trailing = encoded;
    trailing.push(0);
    assert_eq!(
        Object::decode_exact(&trailing),
        Err(Error::TrailingBytes(1))
    );
}

proptest! {
    #[test]
    fn integer_round_trips(
        a in any::<u8>(), b in any::<u16>(), c in any::<u32>(),
        d in any::<u64>(), e in any::<u128>(), f in any::<i8>(),
        g in any::<i16>(), h in any::<i32>(), i in any::<i64>(),
    ) {
        round_trip(a);
        round_trip(b);
        round_trip(c);
        round_trip(d);
        round_trip(e);
        round_trip(f);
        round_trip(g);
        round_trip(h);
        round_trip(i);
    }

    #[test]
    fn primitive_round_trips(
        number in any::<u64>(), flag in any::<bool>(), bytes in any::<[u8; 32]>(),
        optional in proptest::option::of(any::<u128>()),
    ) {
        round_trip(VarU64(number));
        round_trip(flag);
        round_trip(bytes);
        round_trip(optional);
    }

    #[test]
    fn collection_round_trips(
        bytes in proptest::collection::vec(any::<u8>(), 0..=128),
        chars in proptest::collection::vec(any::<char>(), 0..=24),
        numbers in proptest::collection::vec(any::<u16>(), 0..=32),
        optional in proptest::collection::vec(proptest::option::of(any::<u64>()), 0..=32),
    ) {
        round_trip(BoundedBytes::<128>::new(bytes).unwrap());
        let normalized: String = chars.into_iter().nfc().collect();
        round_trip(BoundedString::<512>::new(normalized).unwrap());
        round_trip(List::<_, 32>::new(optional.into_iter().map(|value| value.map(VarU64)).collect()).unwrap());
        let mut sorted = numbers;
        sorted.sort_unstable_by_key(|number| number.to_le_bytes());
        sorted.dedup();
        round_trip(SortedSet::<_, 32>::new(sorted).unwrap());
    }

    #[test]
    fn macro_object_round_trips(
        number in any::<i16>(), count in any::<u64>(), flag in any::<bool>(),
        text in "[a-z]{0,32}", bytes in proptest::collection::vec(any::<u8>(), 0..=16),
    ) {
        let object: Object = Versioned(Record {
            choices: List::new(vec![
                Choice::Empty,
                Choice::Pair(number, VarU64(count)),
                Choice::Named { label: BoundedString::new(text).unwrap(), flag },
            ]).unwrap(),
            bytes: Some(BoundedBytes::new(bytes).unwrap()),
        });
        round_trip(object);
    }

    #[test]
    fn successful_decodes_are_canonical(bytes in proptest::collection::vec(any::<u8>(), 0..=128)) {
        fn canonical<T: Decode + Encode>(bytes: &[u8]) -> bool {
            match decode_exact::<T>(bytes) {
                Ok(value) => value.encode_to_vec() == bytes,
                Err(_) => true,
            }
        }
        prop_assert!(canonical::<VarU64>(&bytes));
        prop_assert!(canonical::<bool>(&bytes));
        prop_assert!(canonical::<Option<VarU64>>(&bytes));
        prop_assert!(canonical::<BoundedBytes<64>>(&bytes));
        prop_assert!(canonical::<BoundedString<64>>(&bytes));
        prop_assert!(canonical::<List<VarU64, 32>>(&bytes));
        prop_assert!(canonical::<SortedSet<VarU64, 32>>(&bytes));
        prop_assert!(canonical::<Choice>(&bytes));
        prop_assert!(canonical::<Object>(&bytes));
    }
}
