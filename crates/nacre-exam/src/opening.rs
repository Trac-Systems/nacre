//! Recover the verbatim loss problem from an agreed 57 transaction.

use nacre_codec::{
    BoundedBytes, Decode, Hash, HashContext, List, Reader, SortedSet, VarU64, Versioned, h,
    hash_object,
};

use crate::{
    Body, Document, Entry, Error, IndexedEntry, LossDocument, Problem, Result, Source,
    catalog::{comparison_id, token_key},
    require, valid_ids, version, window_shape,
};

pub(crate) const MAX_OPEN_BYTES: usize = 32768;

/// An authenticated opening from the branch archive. Supply the complete
/// Tx core (without the SignedTx framing) at its actual execution position.
/// Execution and receipt authentication, including outcome 0, belong to the
/// ledger. Resolution checks the Tx ID and uses the committed IDs directly.
///
/// `tx_version` is the Tx version of the rules that included the opening
/// (08 §5): the core decodes under the rules of its inclusion block, never
/// under a version inferred from the catalog at the draw.
#[derive(Clone, Debug)]
pub struct Opening<'a> {
    pub height: u64,
    pub index: u32,
    pub tx: &'a [u8],
    pub tx_version: u16,
}

/// Derived preimages in opening order. The transaction archive retains the
/// original, notices, provenance and proofs under tx_id.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DerivedEntry {
    pub tx_id: Hash,
    pub source: Source,
    pub document: Document,
    pub problem: Problem,
    pub indexed: IndexedEntry,
    pub(crate) normalized: Hash,
    pub(crate) token_key: Hash,
}

fn blob<const N: usize>(reader: &mut Reader<'_>, expected: Hash) -> Result<Vec<u8>> {
    let before = reader.remaining_bytes();
    let data = Versioned::<BoundedBytes<N>, 1>::decode(reader)?
        .0
        .into_inner();
    let wire = &before[..before.len() - reader.remaining()];
    require(
        !data.is_empty() && h(HashContext::ExamBlob, wire) == expected,
        "opening blob",
    )?;
    Ok(data)
}

impl Opening<'_> {
    /// Decode the Document of a checked posting for a private exclusion index.
    /// `tx_version` is the Tx version of the checked rules at the posting height.
    pub fn contributor_document(
        &self,
        tx_id: Hash,
        base: Hash,
        tx_version: u16,
    ) -> Result<(Hash, Document)> {
        self.contributor_loss_document(tx_id, base, tx_version)
            .map(|(id, _, document)| (id, document))
    }

    /// The same checked Document and the loss kind of its referring Problem.
    pub fn contributor_loss_document(
        &self,
        tx_id: Hash,
        base: Hash,
        tx_version: u16,
    ) -> Result<(Hash, u8, Document)> {
        let posting = self.derive_for_version(tx_id, base, tx_version)?;
        let id = hash_object(HashContext::ExamDocument, &posting.document);
        Ok((id, posting.problem.kind, posting.document))
    }

    #[cfg(test)]
    pub(crate) fn derive(&self, tx_id: Hash, base: Hash) -> Result<DerivedEntry> {
        self.derive_for_version(tx_id, base, self.tx_version)
    }

    pub(crate) fn derive_for_version(
        &self,
        tx_id: Hash,
        base: Hash,
        tx_version: u16,
    ) -> Result<DerivedEntry> {
        require(self.tx.len() <= 65536, "opening Tx size")?;
        if h(HashContext::Tx, self.tx) != tx_id {
            return Err(Error::WrongOpening(tx_id));
        }
        let tail = action_and_memo(self.tx, tx_version)?;
        let limit = tail.len().min(MAX_OPEN_BYTES);
        let mut reader = Reader::new(&tail[..limit]);
        require(u8::decode(&mut reader)? == 57, "opening tag")?;
        reader.take(64)?; // seal Tx ID and salt, already checked by the ledger
        require(Hash::decode(&mut reader)? == base, "opening base")?;
        let kind = u8::decode(&mut reader)?;
        let (minimum, _) = window_shape(kind).ok_or(Error::Invalid("opening kind"))?;

        // Limit the embedded Source itself before allocating its strings.
        let mut bounded = Reader::new(&reader.remaining_bytes()[..reader.remaining().min(4096)]);
        let source = Source::decode(&mut bounded)?;
        let consumed = reader.remaining().min(4096) - bounded.remaining();
        let source_id = h(HashContext::ExamSource, reader.take(consumed)?);
        require(source.transform.as_str() == "verbatim", "opening transform")?;
        let original = blob::<8192>(&mut reader, source.original)?;
        require(std::str::from_utf8(&original).is_ok(), "opening UTF-8")?;
        blob::<4096>(&mut reader, source.notices)?;
        blob::<4096>(&mut reader, source.provenance)?;
        let tokens = List::<u32, 4096>::decode(&mut reader)?.into_inner();
        u128::decode(&mut reader)?; // deposit
        BoundedBytes::<256>::decode_exact(&tail[limit - reader.remaining()..])?;
        require(tokens.len() >= minimum as usize, "opening window")?;
        valid_ids(&tokens)?;

        let family = source.original;
        let sources = SortedSet::new(vec![source_id])?;
        let ids = tokens.len() as u32;
        let document = Document {
            sources: sources.clone(),
            rendered: family,
            tokens: List::new(tokens)?,
        };
        let document_id = hash_object(HashContext::ExamDocument, &document);
        let problem = Problem {
            family,
            sources,
            kind,
            body: Body::Loss(document_id),
        };
        let indexed = IndexedEntry {
            entry: Entry {
                family,
                problem: hash_object(HashContext::ExamProblem, &problem),
            },
            loss: Some(LossDocument {
                document: document_id,
                ids,
            }),
        };
        Ok(DerivedEntry {
            tx_id,
            normalized: comparison_id(&original)?,
            token_key: token_key(document.tokens.as_slice())?,
            source,
            document,
            problem,
            indexed,
        })
    }
}

// Walk the two variable-width participant fields in 08 §5 to locate the
// action unambiguously. This is framing only. The ledger checked the rules,
// signatures, disposition and tokenization before reporting the opening ID.
fn action_and_memo(tx: &[u8], tx_version: u16) -> Result<&[u8]> {
    let mut reader = Reader::new(tx);
    version(&mut reader, tx_version)?;
    reader.take(8 + 32 + 2 + 8)?; // Net, sender, lane, nonce
    require(u8::decode(&mut reader)? == 0, "opening signer")?;
    if bool::decode(&mut reader)? {
        skip_rule(&mut reader, true)?;
    }
    reader.take(16 + 16 + 8 + 8)?; // max_base_fee, tip, unit_limit, valid_until
    if bool::decode(&mut reader)? {
        reader.take(32 + 2 + 8)?; // sponsor, lane, nonce
        if bool::decode(&mut reader)? {
            skip_rule(&mut reader, true)?;
        }
    }
    require(VarU64::decode(&mut reader)?.0 == 1, "sole opening")?;
    Ok(reader.remaining_bytes())
}

fn skip_rule(reader: &mut Reader<'_>, recovery: bool) -> Result<()> {
    fn key(reader: &mut Reader<'_>) -> Result<()> {
        let bytes = match u8::decode(reader)? {
            0 => 1952 + 32,
            1 => 32 + 32,
            2 => 33,
            _ => return Err(Error::Invalid("opening public key")),
        };
        reader.take(bytes)?;
        Ok(())
    }
    match u8::decode(reader)? {
        0 => key(reader)?,
        1 => {
            reader.take(2)?;
            let n = VarU64::decode(reader)?.0;
            require((1..=3).contains(&n), "opening threshold keys")?;
            for _ in 0..n {
                key(reader)?;
                reader.take(2)?;
            }
        }
        2 if recovery => {
            skip_rule(reader, false)?;
            skip_rule(reader, false)?;
            reader.take(4)?;
        }
        _ => return Err(Error::Invalid("opening authority")),
    }
    Ok(())
}
