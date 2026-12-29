use super::*;
use crate::local::{
    codec::{STORED_PAGE_BYTES, decode_document},
    manifest::schema::JSON_BYTES,
};

pub(super) const CODECS: &[Codec] = &[
    Codec::new(
        "Artifact",
        Id::Api,
        cap::<{ JSON_BYTES as u64 }>,
        json::<Artifact>,
    ),
    Codec::new(
        "Completion",
        Id::Api,
        cap::<{ JSON_BYTES as u64 }>,
        json::<Completion>,
    ),
    Codec::new("Id", Id::Api, cap::<{ JSON_BYTES as u64 }>, json::<JobId>),
    Codec::new(
        "Service",
        Id::Api,
        cap::<{ JSON_BYTES as u64 }>,
        json::<Service>,
    ),
    Codec::new(
        "Status",
        Id::Api,
        cap::<{ JSON_BYTES as u64 }>,
        json::<Status>,
    ),
    Codec::new(
        "Verdict",
        Id::Api,
        cap::<{ JSON_BYTES as u64 }>,
        json::<Verdict>,
    ),
    Codec::pages("Page<Metric>", pages::<Metric>),
    Codec::pages("Page<Entry>", pages::<Entry>),
];

trait Shape {
    const NAME: &'static str;
}

macro_rules! shapes {
    ($($type:ident => $name:literal),+ $(,)?) => {$(
        struct $type;
        impl Shape for $type {
            const NAME: &'static str = $name;
        }
    )+};
}

shapes! {
    Artifact => "Artifact",
    Completion => "Completion",
    JobId => "Id",
    Service => "Service",
    Status => "Status",
    Verdict => "Verdict",
    Metric => "Page<Metric>",
    Entry => "Page<Entry>",
}

fn json<T: Shape>(_: &Context<'_>, bytes: u64, input: &mut dyn Read) -> Result<()> {
    let raw = read_bytes(bytes, input)?;
    decode_document(&raw, T::NAME)?;
    Ok(())
}

fn pages<T: Shape>(mut bytes: u64, input: &mut dyn Read) -> Result<u64> {
    let mut first_size = None;
    let mut count = 0_u64;
    loop {
        require(bytes >= 4)?;
        let mut prefix = [0; 4];
        input.read_exact(&mut prefix).map_err(read_error)?;
        let length = u64::from(u32::from_le_bytes(prefix));
        bytes -= 4;
        require(length <= bytes)?;
        if length > STORED_PAGE_BYTES as u64 {
            return Err(Code::TooLarge);
        }
        let raw = read_bytes(length, &mut input.take(length))?;
        let page = decode_document(&raw, T::NAME)?;
        count += 1;
        let size = page
            .get("items")
            .and_then(|v| v.as_array())
            .ok_or(Code::Internal)?
            .len();
        let limit = *first_size.get_or_insert(size);
        bytes -= length;
        let final_page = page
            .get("next_cursor")
            .is_some_and(|v| *v == crate::local::codec::Value::Null);
        if final_page {
            require(size <= limit && (limit == 0 || size > 0) && bytes == 0)?;
            return Ok(count);
        }
        require(size == limit && size > 0)?;
    }
}
