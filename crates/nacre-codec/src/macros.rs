/// Implement NBE encoding and decoding for a named-field struct.
///
/// List the fields and their types in their declared wire order.
///
/// ```
/// use nacre_codec::{impl_nbe_struct, Encode, Decode};
///
/// #[derive(Debug, PartialEq)]
/// struct Point {
///     x: i32,
///     y: i32,
/// }
/// impl_nbe_struct!(Point { x: i32, y: i32 });
///
/// let point = Point { x: -1, y: 3 };
/// assert_eq!(Point::decode_exact(&point.encode_to_vec()).unwrap(), point);
/// ```
#[macro_export]
macro_rules! impl_nbe_struct {
    ($name:ident { $($field:ident : $ty:ty),* $(,)? }) => {
        impl $crate::Encode for $name {
            fn encode(&self, out: &mut ::std::vec::Vec<u8>) {
                let _ = &out;
                $(<$ty as $crate::Encode>::encode(&self.$field, out);)*
            }
        }

        impl $crate::Decode for $name {
            const MIN_ENCODED_LEN: usize = 0usize
                $(.saturating_add(<$ty as $crate::Decode>::MIN_ENCODED_LEN))*;

            fn decode(reader: &mut $crate::Reader<'_>) -> ::core::result::Result<Self, $crate::Error> {
                let _ = &reader;
                ::core::result::Result::Ok(Self {
                    $($field: <$ty as $crate::Decode>::decode(reader)?),*
                })
            }
        }
    };
}

/// Implement NBE encoding and decoding for an explicitly tagged enum.
///
/// Supports unit, tuple and named-field variants. Tags are u8 literals;
/// duplicate tags are a compile error.
///
/// ```
/// use nacre_codec::{impl_nbe_enum, Encode, Decode};
///
/// #[derive(Debug, PartialEq)]
/// enum Message {
///     Empty,
///     Value(u64),
///     Named { enabled: bool },
/// }
/// impl_nbe_enum!(Message {
///     0 => Empty,
///     3 => Value(value: u64),
///     7 => Named { enabled: bool },
/// });
///
/// let message = Message::Named { enabled: true };
/// assert_eq!(message.encode_to_vec(), [7, 1]);
/// assert_eq!(Message::decode_exact(&[7, 1]).unwrap(), message);
/// ```
///
/// ```compile_fail
/// use nacre_codec::impl_nbe_enum;
///
/// enum Duplicate {
///     A,
///     B,
/// }
/// impl_nbe_enum!(Duplicate { 0 => A, 0 => B });
/// ```
#[macro_export]
macro_rules! impl_nbe_enum {
    ($name:ident {
        $($tag:literal => $variant:ident
            $(($($tuple:ident : $tuple_ty:ty),* $(,)?))?
            $({$($field:ident : $field_ty:ty),* $(,)?})?
        ),+ $(,)?
    }) => {
        impl $crate::Encode for $name {
            fn encode(&self, out: &mut ::std::vec::Vec<u8>) {
                match self {
                    $(Self::$variant $(($($tuple),*))? $({$($field),*})? => {
                        <u8 as $crate::Encode>::encode(&$tag, out);
                        $($(<$tuple_ty as $crate::Encode>::encode($tuple, out);)*)?
                        $($(<$field_ty as $crate::Encode>::encode($field, out);)*)?
                    }),+
                }
            }
        }

        impl $crate::Decode for $name {
            const MIN_ENCODED_LEN: usize = 1;

            #[deny(unreachable_patterns)]
            fn decode(reader: &mut $crate::Reader<'_>) -> ::core::result::Result<Self, $crate::Error> {
                match <u8 as $crate::Decode>::decode(reader)? {
                    $($tag => ::core::result::Result::Ok(Self::$variant
                        $(($(<$tuple_ty as $crate::Decode>::decode(reader)?),*))?
                        $({$($field: <$field_ty as $crate::Decode>::decode(reader)?),*})?
                    )),+,
                    #[allow(unreachable_patterns)]
                    tag => ::core::result::Result::Err($crate::Error::UnknownEnumTag(tag)),
                }
            }
        }
    };
}
