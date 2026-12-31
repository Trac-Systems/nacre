//! Stateless continuations for immediate collections on the checked branch.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nacre_codec::{Decode, Encode, Hash, Reader};
use nacre_exam::CatalogSource;
use nacre_order::node::{At, BranchSnapshot, Coordinator, Failure, ReadPin, Select};

use super::{
    branch,
    codec::{OperationCodec, Value, write_value},
    manifest::{
        Output,
        schema::{Code, PAGE_DEFAULT, PAGE_MAX, PAGE_MIN},
    },
};

type Result<T> = std::result::Result<T, Code>;

const BODY_BYTES: usize = 2 * (4 + 4 + 8 + 32) + 32 + 3 * 8;
const TAG_BYTES: usize = 32;
const CURSOR_BYTES: usize = BODY_BYTES + TAG_BYTES;
const BOUND_CURSOR_BYTES: usize = CURSOR_BYTES + 32;

fn point_bound(codec: &OperationCodec) -> bool {
    codec.operation().name == "exam/inventory"
}

pub(crate) struct Pager {
    key: [u8; 32],
    pub(super) budget_observation: Option<super::capacity::Observation>,
}

#[derive(Clone, Copy)]
struct Cursor {
    snapshot: BranchSnapshot,
    at: At,
    offset: u64,
    sequence: u64,
    binding: Option<Hash>,
}

struct Request {
    select: Select,
    cursor: Option<Cursor>,
    limit: usize,
}

#[derive(Debug)]
pub(crate) struct Page<T> {
    pub(crate) items: Vec<T>,
    pub(crate) next_cursor: Option<String>,
}

impl Page<Value> {
    pub(crate) fn into_value(self) -> Value {
        Value::Object(
            [
                ("items".to_owned(), Value::Array(self.items)),
                (
                    "next_cursor".to_owned(),
                    self.next_cursor.map_or(Value::Null, Value::String),
                ),
            ]
            .into(),
        )
    }
}

impl Pager {
    /// Page an ordered local collection and reject a continuation if its
    /// contents have changed since the preceding page.
    pub(super) fn page_slice<T, V>(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        admitted: (BranchSnapshot, At),
        (items, digest): (&[T], blake3::Hash),
        mut value: impl FnMut(&T) -> Result<V>,
    ) -> Result<Page<V>> {
        let version = u64::from_le_bytes(digest.as_bytes()[..8].try_into().expect("eight bytes"));
        self.page_keyed(principal, codec, input, admitted, |limit, after| {
            let start = match after {
                None => 0,
                Some((offset, saved)) if saved == version => {
                    usize::try_from(offset).map_err(|_| Code::StaleCursor)?
                }
                Some(_) => return Err(Code::StaleCursor),
            };
            let end = items.len().min(start.saturating_add(limit as usize));
            let page = items
                .get(start..end)
                .ok_or(Code::StaleCursor)?
                .iter()
                .map(&mut value)
                .collect::<Result<Vec<_>>>()?;
            Ok((page, (end < items.len()).then_some((end as u64, version))))
        })
    }

    /// Keep one pager for the lifetime of the daemon. A restart expires its
    /// previous cursors, and the pager holds no per-client state.
    pub(crate) fn new() -> std::io::Result<Self> {
        let mut key = [0; 32];
        let draw = getrandom::fill;
        #[cfg(all(unix, nacre_nt1_cli_test))]
        let draw = |key: &mut [u8]| {
            super::daemon::descriptor_fixture::random_source("pager-random", || draw(key))
        };
        draw(&mut key).map_err(super::private::random_io)?;
        Ok(Self::with_key(key))
    }

    fn with_key(key: [u8; 32]) -> Self {
        Self {
            key,
            budget_observation: None,
        }
    }

    pub(super) fn continuation(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
    ) -> Result<Option<(BranchSnapshot, At)>> {
        Ok(self
            .request(principal, codec, input)?
            .cursor
            .map(|cursor| (cursor.snapshot, cursor.at)))
    }

    /// The caller supplies the authenticated principal and the decoded input.
    /// The reader returns up to count items from offset, including one lookahead
    /// item if available. The read uses the pinned endpoint for every lookup.
    pub(crate) fn page<S: CatalogSource, D: Clone, T>(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        node: &Coordinator<S, D>,
        read: impl FnOnce(&ReadPin<'_, D>, u64, usize) -> Result<Vec<T>>,
    ) -> Result<Page<T>> {
        self.page_on(principal, codec, input, node, None, read)
    }

    /// Reopen the selection saved by admission for the first page. When the
    /// input carries a cursor, the cursor's authenticated selection is used.
    pub(crate) fn page_admitted<S: CatalogSource, D: Clone, T>(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        node: &Coordinator<S, D>,
        admitted: (BranchSnapshot, At),
        read: impl FnOnce(&ReadPin<'_, D>, u64, usize) -> Result<Vec<T>>,
    ) -> Result<Page<T>> {
        self.page_on(principal, codec, input, node, Some(admitted), read)
    }

    fn page_on<S: CatalogSource, D: Clone, T>(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        node: &Coordinator<S, D>,
        admitted: Option<(BranchSnapshot, At)>,
        read: impl FnOnce(&ReadPin<'_, D>, u64, usize) -> Result<Vec<T>>,
    ) -> Result<Page<T>> {
        self.page_with(
            principal,
            codec,
            input,
            |snapshot, select| {
                let saved = snapshot
                    .map(|snapshot| (snapshot, select))
                    .or(admitted.map(|(snapshot, at)| (snapshot, Select::At(at))));
                let pin = match saved {
                    Some((snapshot, select)) => node.read_on(snapshot, select),
                    None => node.read(select),
                }?;
                Ok((pin.snapshot(), pin.at(), pin))
            },
            read,
        )
    }

    fn page_with<P, T>(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        pin: impl FnOnce(
            Option<BranchSnapshot>,
            Select,
        ) -> nacre_order::node::Result<(BranchSnapshot, At, P)>,
        read: impl FnOnce(&P, u64, usize) -> Result<Vec<T>>,
    ) -> Result<Page<T>> {
        let request = self.request(principal, codec, input)?;
        let (snapshot, at, pin, offset) = if let Some(cursor) = request.cursor {
            let (snapshot, at, pin) =
                pin(Some(cursor.snapshot), Select::At(cursor.at)).map_err(|error| match error {
                    Failure::WrongBranch => Code::StaleCursor,
                    _ => branch::read_code(&error),
                })?;
            (snapshot, at, pin, cursor.offset)
        } else {
            let (snapshot, at, pin) =
                pin(None, request.select).map_err(|err| branch::read_code(&err))?;
            (snapshot, at, pin, 0)
        };
        let items = read(&pin, offset, request.limit + 1)?;
        self.finish(
            principal,
            codec,
            input,
            Cursor {
                snapshot,
                at,
                offset,
                sequence: 0,
                binding: None,
            },
            request.limit,
            items,
        )
    }

    /// Page an indexed collection using its creation position as the key.
    pub(super) fn page_keyed<T>(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        admitted: (BranchSnapshot, At),
        read: impl FnOnce(u32, Option<(u64, u64)>) -> Result<(Vec<T>, Option<(u64, u64)>)>,
    ) -> Result<Page<T>> {
        let request = self.request(principal, codec, input)?;
        let (snapshot, at) = admitted;
        let after = request
            .cursor
            .map(|cursor| (cursor.offset, cursor.sequence));
        let (items, next) = read(request.limit as u32, after)?;
        let next_cursor = next
            .map(|(offset, sequence)| {
                self.seal(
                    principal,
                    codec,
                    input,
                    Cursor {
                        snapshot,
                        at,
                        offset,
                        sequence,
                        binding: None,
                    },
                )
            })
            .transpose()?;
        Ok(Page { items, next_cursor })
    }

    /// Page an inventory with its full binding and the original limit
    /// authenticated by the cursor.
    pub(super) fn page_bound<T>(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        (snapshot, at, binding): (BranchSnapshot, At, Hash),
        read: impl FnOnce(u32, u64) -> Result<(Vec<T>, Option<u64>)>,
    ) -> Result<Page<T>> {
        let request = self.request(principal, codec, input)?;
        let offset = match request.cursor {
            None => 0,
            Some(cursor)
                if cursor.binding == Some(binding)
                    && cursor.snapshot == snapshot
                    && cursor.at == at =>
            {
                cursor.offset
            }
            Some(_) => return Err(Code::StaleCursor),
        };
        let (items, next) = read(request.limit as u32, offset)?;
        let next_cursor = next
            .map(|offset| {
                self.seal(
                    principal,
                    codec,
                    input,
                    Cursor {
                        snapshot,
                        at,
                        offset,
                        sequence: 0,
                        binding: Some(binding),
                    },
                )
            })
            .transpose()?;
        Ok(Page { items, next_cursor })
    }

    fn request(&self, principal: &str, codec: &OperationCodec, input: &Value) -> Result<Request> {
        if !matches!(codec.operation().output, Output::Page(_))
            && codec.operation().name != super::training_keys::MACHINES
        {
            return Err(Code::InvalidArgument);
        }
        let limit = input
            .get("limit")
            .map(|value| value.as_u32().ok_or(Code::InvalidArgument))
            .transpose()?
            .map_or(PAGE_DEFAULT, |value| value as usize);
        if !(PAGE_MIN..=PAGE_MAX).contains(&limit) {
            return Err(Code::InvalidArgument);
        }
        let select = input
            .get("source")
            .map(branch::select)
            .transpose()?
            .unwrap_or(Select::Head);
        let cursor = input
            .get("cursor")
            .map(|value| {
                let text = value.as_str().ok_or(Code::InvalidArgument)?;
                self.open(principal, codec, input, text)
            })
            .transpose()?;
        if let Some(cursor) = cursor {
            let matches = match select {
                Select::Head => cursor.at == cursor.snapshot.head,
                Select::Height(height) => cursor.at.height == height,
                Select::At(at) => cursor.at == at,
            };
            if !matches {
                return Err(Code::StaleCursor);
            }
        }
        Ok(Request {
            select,
            cursor,
            limit,
        })
    }

    fn finish<T>(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        mut cursor: Cursor,
        limit: usize,
        mut items: Vec<T>,
    ) -> Result<Page<T>> {
        if items.len() > limit + 1 {
            return Err(Code::Internal);
        }
        let next_cursor = if items.len() > limit {
            items.pop();
            cursor.offset = cursor
                .offset
                .checked_add(limit as u64)
                .ok_or(Code::Internal)?;
            Some(self.seal(principal, codec, input, cursor)?)
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    fn seal(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        cursor: Cursor,
    ) -> Result<String> {
        let mut bytes = cursor.encode();
        bytes.extend_from_slice(self.tag(principal, codec, input, &bytes)?.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    fn open(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        text: &str,
    ) -> Result<Cursor> {
        let mut bytes = [0; BOUND_CURSOR_BYTES];
        let length = if point_bound(codec) {
            BOUND_CURSOR_BYTES
        } else {
            CURSOR_BYTES
        };
        let bytes = &mut bytes[..length];
        if text.len() != (length * 8).div_ceil(6)
            || URL_SAFE_NO_PAD.decode_slice(text, bytes) != Ok(length)
        {
            return Err(Code::StaleCursor);
        }
        let (body, tag) = bytes.split_at(length - TAG_BYTES);
        let tag = blake3::Hash::from_bytes(tag.try_into().map_err(|_| Code::Internal)?);
        if self.tag(principal, codec, input, body)? != tag {
            return Err(Code::StaleCursor);
        }
        Cursor::decode_exact(body).map_err(|_| Code::StaleCursor)
    }

    fn tag(
        &self,
        principal: &str,
        codec: &OperationCodec,
        input: &Value,
        body: &[u8],
    ) -> Result<blake3::Hash> {
        let mut mac = blake3::Hasher::new_keyed(&self.key);
        mac.update(b"nacre local page v3");
        mac.update(body);
        for label in [principal, codec.operation().name] {
            mac.update(&(label.len() as u64).to_le_bytes());
            mac.update(label.as_bytes());
        }
        if point_bound(codec) {
            let limit = input
                .get("limit")
                .and_then(Value::as_u32)
                .unwrap_or(PAGE_DEFAULT as u32);
            mac.update(&limit.to_le_bytes());
        }
        // Decoded strings and sorted object keys give canonical query
        // bytes. The authenticated body stores the resolved source At.
        for (field, value) in input.as_object().ok_or(Code::InvalidArgument)? {
            if matches!(field.as_str(), "cursor" | "limit" | "source") {
                continue;
            }
            mac.update(&(field.len() as u64).to_le_bytes());
            mac.update(field.as_bytes());
            write_value(&mut mac, value, 2).map_err(|_| Code::Internal)?;
            mac.update(&[0]);
        }
        Ok(mac.finalize())
    }
}

impl Cursor {
    fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(CURSOR_BYTES);
        for at in [self.snapshot.head, self.at] {
            at.network.encode(&mut bytes);
            at.fork.encode(&mut bytes);
            at.height.encode(&mut bytes);
            at.block_id.encode(&mut bytes);
        }
        self.snapshot.split_id.encode(&mut bytes);
        self.snapshot.revision.encode(&mut bytes);
        self.offset.encode(&mut bytes);
        self.sequence.encode(&mut bytes);
        if let Some(binding) = self.binding {
            binding.encode(&mut bytes);
        }
        bytes
    }
}

impl Decode for Cursor {
    const MIN_ENCODED_LEN: usize = BODY_BYTES;
    const MAX_ENCODED_LEN: usize = BODY_BYTES + 32;

    fn decode(reader: &mut Reader<'_>) -> std::result::Result<Self, nacre_codec::Error> {
        fn at(reader: &mut Reader<'_>) -> std::result::Result<At, nacre_codec::Error> {
            Ok(At {
                network: u32::decode(reader)?,
                fork: u32::decode(reader)?,
                height: u64::decode(reader)?,
                block_id: Decode::decode(reader)?,
            })
        }
        let head = at(reader)?;
        let at = at(reader)?;
        let split_id = Decode::decode(reader)?;
        let revision = u64::decode(reader)?;
        let offset = u64::decode(reader)?;
        let sequence = u64::decode(reader)?;
        let binding = (reader.remaining() != 0)
            .then(|| Hash::decode(reader))
            .transpose()?;
        Ok(Self {
            snapshot: BranchSnapshot {
                head,
                split_id,
                revision,
            },
            at,
            offset,
            sequence,
            binding,
        })
    }
}

#[cfg(test)]
pub(super) mod tests;
