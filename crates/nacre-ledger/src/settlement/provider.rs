//! Tag 53 checks statements against settled service history before scoring.
use super::{
    HeightJournal, Outcome, SettlementError, WalletEvent, WalletKind, dispatch::writes,
    objects::require,
};
use crate::{
    ActiveProvider, DISPUTE_WINDOW, Ledger, LedgerKey as Key, LedgerLeaf as Leaf, ProviderVerdict,
    PublicKey, STAKE_EXIT, Stake, Stored,
};
use nacre_codec::{BoundedBytes, Decode, Encode, Error, Hash, HashContext, List, Reader, h};
use nacre_crypto::{Net, SigningMessage, SigningPurpose, Witness};
use nacre_scorer::{
    Mode, Scorer,
    cost::{WorkCost, packed_bytes},
    jobs,
};
use nacre_store::{Manifest, RELEASE_BYTES, Release, Store};
use std::collections::BTreeMap;

const ESCROW: u128 = 1_000_000;
const FREEZE: u64 = 4032;
const MAX_TOKENS: usize = 32768;
const RECEIPT_BYTES: usize = 10 + 72 + RELEASE_BYTES + 160;
const MISSING: Error = Error::InvalidValue("missing-data");

/// A settled ancestor on the filing branch with its own domain and score cap.
pub struct ServiceBlock<'a> {
    pub release: Release,
    pub ledger: &'a Ledger,
    pub score_budget: u128,
    pub check_load: u128,
    /// Number of permanent test jobs reserved beside two panels and one
    /// position. Zero on earlier networks.
    pub test_reserve: u128,
}

/// The recent band: anchors within 16 heights of the release, with filings
/// through release+16. Earlier networks allow only this band.
pub fn recent_deadline(anchor: u64, release: u64) -> Option<u64> {
    (release <= anchor && anchor - release < DISPUTE_WINDOW)
        .then(|| release.checked_add(DISPUTE_WINDOW))
        .flatten()
}

/// IDs must come from the selected branch even when a snapshot is unavailable.
pub trait ServiceHistory {
    fn id_at(&self, height: u64) -> Option<Hash>;
    fn block_at(&self, height: u64) -> Option<ServiceBlock<'_>>;

    /// The exact checked Release at a height of this branch. Old stable
    /// choices need only this record, not the settled state.
    fn release_at(&self, height: u64) -> Option<Release> {
        self.block_at(height).map(|block| block.release)
    }

    /// Last filing height for a request naming a listed release of height
    /// `release` at checked anchor height `anchor`, using eligibility as
    /// known at that anchor. Ok(None) means the release is in no band.
    fn service_deadline(&self, anchor: u64, release: u64) -> Result<Option<u64>, Error> {
        Ok(recent_deadline(anchor, release))
    }

    /// Distinct stable choices at a checked anchor, newest first. Earlier
    /// networks have none.
    fn stable_choices(&self, anchor: u64) -> Result<Vec<u64>, Error> {
        let _ = anchor;
        Ok(Vec::new())
    }
}

/// Resolve Request.anchor on the filing branch: the anchor is one of the 16
/// heights before the filing, at or above the requested release, and the
/// requested release's band at that anchor sets the single deadline.
fn service_anchor(
    history: &dyn ServiceHistory,
    anchor: Hash,
    release: u64,
    filing: u64,
) -> Result<(u64, u64), Error> {
    let first = filing.saturating_sub(DISPUTE_WINDOW).max(release);
    let height = (first..filing)
        .find(|&s| history.id_at(s) == Some(anchor))
        .ok_or(Error::InvalidValue("dispute anchor"))?;
    let deadline = history
        .service_deadline(height, release)?
        .ok_or(Error::InvalidValue("dispute release band"))?;
    require(filing <= deadline, "dispute filing window")?;
    Ok((height, deadline))
}

fn manifest(store: &Store, release: Release) -> Result<Manifest, Error> {
    store
        .read_manifest(release.point.model)
        .map_err(|_| MISSING)
}

fn score_error(error: nacre_scorer::Error) -> Error {
    if error.is_local_failure() {
        MISSING
    } else {
        Error::InvalidValue("provider dispute scoring")
    }
}

fn job(model: &Manifest, length: usize) -> Result<u128, Error> {
    let cost = WorkCost::new(model.config()).map_err(score_error)?;
    let cold = cost
        .cold(model.stats().encoded_bytes)
        .map_err(score_error)?;
    let prefix = cost.prefix(length).map_err(score_error)?;
    cold.checked_add(prefix).ok_or(Error::LengthOverflow)
}

fn protects(
    service: &Manifest,
    anchor: &ServiceBlock<'_>,
    release: &Manifest,
    work: u128,
) -> Result<bool, Error> {
    // All supported rules share the tokenizer, storage and scorer pins.
    if service.format() != release.format() || service.config().profile != release.config().profile
    {
        return Ok(false);
    }
    let panel = service
        .config()
        .worst_panel_work()
        .map_err(|_| Error::InvalidValue("service panel work"))?;
    let (panel, tests) = if anchor.test_reserve == 0 {
        (panel, 0)
    } else {
        let cost = WorkCost::new(service.config()).map_err(score_error)?;
        let panel = cost.with_safety_panel(panel).map_err(score_error)?;
        let tests = cost
            .safety_job()
            .map_err(score_error)?
            .checked_mul(anchor.test_reserve)
            .ok_or(Error::LengthOverflow)?;
        (panel, tests)
    };
    Ok(panel
        .checked_mul(2)
        .and_then(|w| w.checked_add(tests))
        .and_then(|w| w.checked_add(1 << 30))
        .and_then(|w| w.checked_add(work))
        .is_some_and(|w| w <= anchor.score_budget))
}

#[cfg(test)]
#[test]
fn founding_service_capacity_reserves_four_tests() {
    use nacre_codec::VarU64;

    let mut reader = Reader::new(include_bytes!(
        "../../tests/fixtures/provider-dispute-parity.nbe"
    ));
    assert!(VarU64::decode(&mut reader).unwrap().0 > 0);
    let raw = BoundedBytes::<33_554_432>::decode(&mut reader).unwrap();
    let release =
        Manifest::read_sized_at_format(raw.as_slice(), raw.as_slice().len() as u128, 1).unwrap();
    let config = release.config();
    let cost = WorkCost::new(config).unwrap();
    let a = cost.prefix(256).unwrap()
        + 64 * (cost.prefix(320).unwrap() - cost.prefix(256).unwrap())
        + 2 * 134_217_728;
    let panel = config.worst_panel_work().unwrap() + 8 * a;
    let work = config.service_work().unwrap();
    let budget = 2 * panel + 4 * a + (1 << 30) + work;
    let ledger = Ledger::new();
    let mut anchor = ServiceBlock {
        release: Release::new(
            nacre_codec::Network::Mainnet.id(),
            0,
            [1; 32],
            nacre_store::Point {
                height: 0,
                model: release.model_hash(),
            },
        )
        .unwrap(),
        ledger: &ledger,
        score_budget: budget,
        check_load: 0,
        test_reserve: 4,
    };
    assert!(protects(&release, &anchor, &release, work).unwrap());
    anchor.score_budget -= 1;
    assert!(!protects(&release, &anchor, &release, work).unwrap());
}

/// Largest applicable historical job over the last 16 service anchors before
/// `height`: recent rights through release+16 and every stable choice at
/// each anchor. Tab and provider eligibility use the service snapshot; stake
/// existence uses the supplied preflight snapshot. Heights index this one
/// branch, and no scan over the age of a fallback occurs.
pub fn historical_job_work(
    history: &dyn ServiceHistory,
    store: &Store,
    snapshot: &Ledger,
    height: u64,
) -> Result<u128, Error> {
    if !snapshot.has_stakes() {
        return Ok(0);
    }
    let mut manifests = BTreeMap::<Hash, (Manifest, u128)>::new();
    let load = |manifests: &mut BTreeMap<_, _>, release: Release| {
        let key = release.point.model;
        if let std::collections::btree_map::Entry::Vacant(slot) = manifests.entry(key) {
            let model = manifest(store, release)?;
            let work = job(&model, MAX_TOKENS - 1)?;
            slot.insert((model, work));
        }
        Ok::<_, Error>(())
    };
    let start = height.saturating_sub(DISPUTE_WINDOW);
    let mut largest = 0;
    for s in start..height.min(STAKE_EXIT) {
        let service = history.block_at(s).ok_or(MISSING)?;
        let mut eligible = false;
        for (id, original) in service.ledger.eligible_service_stakes(s)? {
            if snapshot.stake(id)?.is_some_and(|stake| {
                stake.body.owner == original.owner && stake.body.amount == original.amount
            }) {
                eligible = true;
                break;
            }
        }
        if !eligible {
            continue;
        }
        load(&mut manifests, service.release)?;
        let stable = history.stable_choices(s)?;
        let releases = (start..=s)
            .map(|r| history.block_at(r).map(|block| block.release))
            .chain(stable.into_iter().map(|r| history.release_at(r)));
        for release in releases {
            let release = release.ok_or(MISSING)?;
            load(&mut manifests, release)?;
            let (origin, work) = &manifests[&release.point.model];
            let (anchor, _) = &manifests[&service.release.point.model];
            if *work > largest && protects(anchor, &service, origin, *work)? {
                largest = *work;
            }
        }
    }
    Ok(largest)
}

fn net(reader: &mut Reader<'_>) -> Result<Net, Error> {
    if u16::decode(reader)? != 1 {
        return Err(Error::InvalidValue("service version"));
    }
    Net::new(u32::decode(reader)?, u32::decode(reader)?)
        .map_err(|_| Error::InvalidValue("service network"))
}

fn release(reader: &mut Reader<'_>) -> Result<Release, Error> {
    Release::decode_from(reader).map_err(|_| Error::InvalidValue("service release"))
}

fn consumed<'a>(start: &'a [u8], reader: &Reader<'_>) -> &'a [u8] {
    &start[..start.len() - reader.remaining()]
}

struct Request<'a> {
    raw: &'a [u8],
    net: Net,
    tab: Hash,
    sequence: u64,
    owner: Hash,
    epoch: u64,
    anchor: Hash,
    release: Release,
    quote: Hash,
    prompt: List<u32, { nacre_scorer::T }>,
    seed: Option<Hash>,
    limit: usize,
    maxima: [u128; 2],
}

impl<'a> Request<'a> {
    fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let start = r.remaining_bytes();
        Ok(Self {
            net: net(r)?,
            tab: Hash::decode(r)?,
            sequence: u64::decode(r)?,
            owner: Hash::decode(r)?,
            epoch: u64::decode(r)?,
            anchor: Hash::decode(r)?,
            release: release(r)?,
            quote: Hash::decode(r)?,
            prompt: List::decode(r)?,
            seed: Option::decode(r)?,
            limit: u32::decode(r)? as usize,
            maxima: [u128::decode(r)?, u128::decode(r)?],
            raw: consumed(start, r),
        })
    }
}

struct Quote<'a> {
    raw: &'a [u8],
    net: Net,
    owner: Hash,
    epoch: u64,
    peer: Hash,
    releases: Vec<Release>,
    prices: [u128; 2],
    context: usize,
    cap: usize,
    until: u64,
}

impl<'a> Quote<'a> {
    fn read(r: &mut Reader<'a>) -> Result<Self, Error> {
        let start = r.remaining_bytes();
        let net = net(r)?;
        let owner = Hash::decode(r)?;
        let epoch = u64::decode(r)?;
        let peer = Hash::decode(r)?;
        let count = u8::decode(r)?;
        require(count <= 4, "quote release count")?;
        let mut previous = None;
        let releases = (0..count)
            .map(|_| {
                let start = r.remaining_bytes();
                let release = release(r)?;
                let wire = consumed(start, r);
                require(
                    previous.is_none_or(|prior| prior < wire),
                    "quote release order",
                )?;
                previous = Some(wire);
                Ok(release)
            })
            .collect::<Result<_, Error>>()?;
        let prices = [u128::decode(r)?, u128::decode(r)?];
        let context = u32::decode(r)? as usize;
        let cap = u32::decode(r)? as usize;
        r.take(4)?; // Advisory queue length.
        let until = u64::decode(r)?;
        Ok(Self {
            raw: consumed(start, r),
            net,
            owner,
            epoch,
            peer,
            releases,
            prices,
            context,
            cap,
            until,
        })
    }
}

fn read_signature(r: &mut Reader<'_>, signature_bytes: usize) -> Result<(), Error> {
    let count = nacre_codec::VarU64::decode(r)?.0;
    require(count <= signature_bytes as u64, "service signature length")?;
    let signature = r.take(count as usize)?;
    nacre_crypto::Sig::from_content(signature, signature_bytes)
        .map_err(|_| Error::InvalidValue("service signature"))?;
    Ok(())
}

/// Canonical 14 Announcement framing. Authenticating the signature requires
/// the provider's registered key and its checked epoch at the chosen anchor.
pub fn read_announcement(r: &mut Reader<'_>, signature_bytes: usize) -> Result<Net, Error> {
    let quote = Quote::read(r)?;
    require(
        !quote.releases.is_empty()
            && (1..quote.context).contains(&quote.cap)
            && quote.context <= nacre_scorer::T,
        "quote bounds",
    )?;
    read_signature(r, signature_bytes)?;
    Ok(quote.net)
}

/// Typed fields of one canonical Announcement. Authentication still needs the
/// provider record at the chosen anchor.
pub struct AnnouncementView<'a> {
    pub core: &'a [u8],
    pub witness: &'a [u8],
    pub net: Net,
    pub owner: Hash,
    pub epoch: u64,
    pub peer: Hash,
    pub releases: Vec<Release>,
    pub prices: [u128; 2],
    pub max_context: u32,
    pub max_output: u32,
    pub valid_until: u64,
}

impl AnnouncementView<'_> {
    /// The unsigned quote ID that requests bind.
    pub fn id(&self) -> Hash {
        h(HashContext::ProviderQuote, self.core)
    }

    /// Verify 09 provider-announce under this provider signing key.
    pub fn verify(&self, signing: &[u8]) -> Result<(), Error> {
        let key = PublicKey::from_nbe(signing)
            .map_err(|_| Error::InvalidValue("provider signing key"))?;
        let message =
            SigningMessage::from_core(self.net, SigningPurpose::ProviderAnnounce, self.core)
                .map_err(|_| Error::InvalidValue("provider signature domain"))?;
        let witness =
            Witness::from_nbe(self.witness).map_err(|_| Error::InvalidValue("provider witness"))?;
        key.verify(&message, &witness)
            .map_err(|_| Error::InvalidValue("provider signature"))
    }
}

/// Parse a complete Announcement with the same bounds as the object codec.
pub fn announcement_view(
    bytes: &[u8],
    signature_bytes: usize,
) -> Result<AnnouncementView<'_>, Error> {
    let mut r = Reader::new(bytes);
    let quote = Quote::read(&mut r)?;
    require(
        !quote.releases.is_empty()
            && (1..quote.context).contains(&quote.cap)
            && quote.context <= nacre_scorer::T,
        "quote bounds",
    )?;
    let signature = r.remaining_bytes();
    read_signature(&mut r, signature_bytes)?;
    require(r.remaining() == 0, "trailing announcement bytes")?;
    let mut framed = Reader::new(signature);
    let count = nacre_codec::VarU64::decode(&mut framed)?.0 as usize;
    Ok(AnnouncementView {
        core: quote.raw,
        witness: framed.take(count)?,
        net: quote.net,
        owner: quote.owner,
        epoch: quote.epoch,
        peer: quote.peer,
        releases: quote.releases,
        prices: quote.prices,
        max_context: quote.context as u32,
        max_output: quote.cap as u32,
        valid_until: quote.until,
    })
}

/// Fields of a tag 53 ProviderDispute that a local review shows before
/// disclosure. Consensus still checks every signature and the token.
#[derive(Clone)]
pub struct DisputeView {
    pub net: Net,
    pub tab: Hash,
    pub sequence: u64,
    pub owner: Hash,
    pub epoch: u64,
    pub anchor: Hash,
    pub release: Release,
    pub quote: Hash,
    pub quote_net: Net,
    pub quote_releases: Vec<Release>,
    pub quote_valid_until: u64,
    pub quote_peer: Hash,
    pub prompt: usize,
    pub output: usize,
    pub limit: usize,
    pub position: u32,
    pub reason: u8,
    pub request_hash: Hash,
    pub output_hash: Hash,
}

/// Parse tag 53 fields with the consensus evidence reader.
pub fn dispute_view(fields: &[u8]) -> Result<DisputeView, Error> {
    let evidence = Evidence::read(fields)?;
    let request = &evidence.request;
    Ok(DisputeView {
        net: request.net,
        tab: request.tab,
        sequence: request.sequence,
        owner: request.owner,
        epoch: request.epoch,
        anchor: request.anchor,
        release: request.release,
        quote: request.quote,
        quote_net: evidence.quote.net,
        quote_releases: evidence.quote.releases,
        quote_valid_until: evidence.quote.until,
        quote_peer: evidence.quote.peer,
        prompt: request.prompt.as_slice().len(),
        output: evidence.output.as_slice().len(),
        limit: request.limit,
        position: evidence.position,
        reason: evidence.reason,
        request_hash: h(HashContext::InferRequest, request.raw),
        output_hash: evidence.output_hash,
    })
}

/// Private evidence check without the token replay: whether the quote,
/// receipt and preimages are authentic under the provider key at the service
/// anchor, and whether the authentic receipt matches its request.
pub fn check_dispute_receipt(fields: &[u8], signing: &[u8]) -> Result<(bool, bool), Error> {
    let evidence = Evidence::read(fields)?;
    let req = &evidence.request;
    let key =
        PublicKey::from_nbe(signing).map_err(|_| Error::InvalidValue("provider signing key"))?;
    let request_hash = h(HashContext::InferRequest, req.raw);
    let authentic =
        evidence.preimages_match(request_hash) && evidence.verify_signatures(&key).is_ok();
    Ok((
        authentic,
        authentic && evidence.receipt_matches(request_hash),
    ))
}

/// Refusals from the evidence-only checks in 14 §5 steps 1–2.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisputePreflightError {
    InvalidArgument,
    WrongBranch,
    Expired,
    StaleReference,
    Unverified,
    MissingData,
}

/// Check evidence for a filing at the next height of the pinned head.
/// This checks historical eligibility and authentication before a checker
/// receives the evidence or its own grant is charged. `net` is the domain
/// of the outer filing. The signed request keeps the domain of its service
/// block S, which a split after S changes, and each listed release keeps
/// the domain of its own height.
pub fn check_dispute_preflight(
    fields: &[u8],
    net: Net,
    history: &dyn ServiceHistory,
    store: &Store,
    head: u64,
) -> Result<(), DisputePreflightError> {
    use DisputePreflightError as Refusal;

    let evidence = Evidence::read(fields).map_err(|_| Refusal::InvalidArgument)?;
    let req = &evidence.request;
    if req.net.network_id() != net.network_id() {
        return Err(Refusal::WrongBranch);
    }
    if !evidence.position_in_output() {
        return Err(Refusal::InvalidArgument);
    }
    evidence
        .check_bounds()
        .map_err(|_| Refusal::InvalidArgument)?;
    let released = req.release.point.height;
    if released > head {
        return Err(Refusal::StaleReference);
    }
    let filing = head.checked_add(1).ok_or(Refusal::InvalidArgument)?;
    match service_anchor(history, req.anchor, released, filing) {
        Ok((anchor, _)) => {
            let service = history.release_at(anchor).ok_or(Refusal::MissingData)?;
            if (service.network.id(), service.fork) != (req.net.network_id(), req.net.fork_id()) {
                return Err(Refusal::WrongBranch);
            }
        }
        Err(MISSING) => return Err(Refusal::MissingData),
        Err(Error::InvalidValue("dispute filing window")) => return Err(Refusal::Expired),
        // An anchor outside the last 16 heights is past every deadline.
        Err(_) if head >= released.saturating_add(DISPUTE_WINDOW) => {
            return Err(Refusal::Expired);
        }
        Err(_) => return Err(Refusal::StaleReference),
    }
    let origin = history.release_at(released).ok_or(Refusal::MissingData)?;
    if origin != req.release {
        return Err(Refusal::StaleReference);
    }
    let request_hash = h(HashContext::InferRequest, req.raw);
    if !evidence.preimages_match(request_hash) {
        return Err(Refusal::Unverified);
    }
    evidence
        .check_quote()
        .map_err(|_| Refusal::InvalidArgument)?;
    let historical = evidence
        .historical_eligibility(history, store, head + 1)
        .map_err(|error| match error {
            MISSING => Refusal::MissingData,
            Error::InvalidValue(_) => Refusal::StaleReference,
            _ => Refusal::Unverified,
        })?;
    evidence
        .check_context(&historical.model)
        .map_err(|_| Refusal::InvalidArgument)?;
    let (record, _) = historical.provider;
    let key = PublicKey::from_nbe(record.body.signing.as_slice())
        .map_err(|_| Refusal::InvalidArgument)?;
    evidence
        .verify_signatures(&key)
        .map_err(|_| Refusal::Unverified)
}

/// The challenge escrow and freeze of 14 §5.
pub const CHALLENGE_ESCROW: u128 = ESCROW;
pub const FREEZE_BLOCKS: u64 = FREEZE;

/// 14 §3 response cost, rounded upward once over both token counts.
pub fn service_cost(prices: [u128; 2], input: usize, output: usize) -> Option<u128> {
    cost(prices, input, output)
}

pub fn read_service_request(r: &mut Reader<'_>) -> Result<Net, Error> {
    let request = Request::read(r)?;
    require(
        request.sequence > 0
            && !request.prompt.as_slice().is_empty()
            && request.limit > 0
            && request
                .prompt
                .as_slice()
                .len()
                .saturating_add(request.limit)
                <= nacre_scorer::T
            && request
                .prompt
                .as_slice()
                .iter()
                .all(|&id| (id as usize) < nacre_scorer::V),
        "service request bounds",
    )?;
    Ok(request.net)
}

pub fn read_service_response(r: &mut Reader<'_>, signature_bytes: usize) -> Result<Net, Error> {
    require(u16::decode(r)? == 1, "service response version")?;
    let output = r.remaining_bytes();
    let generation = nacre_scorer::Generation::decode(r)?;
    let output = consumed(output, r);
    let net = net(r)?;
    r.take(32 + 8 + 32)?;
    release(r)?;
    r.take(32)?;
    require(u64::decode(r)? > 0, "response sequence")?;
    r.take(32)?;
    let output_hash = Hash::decode(r)?;
    u32::decode(r)?;
    let count = u32::decode(r)?;
    require(
        output_hash == h(HashContext::InferOutput, output)
            && count as usize == generation.ids.len(),
        "response output",
    )?;
    r.take(3 * 16)?;
    read_signature(r, signature_bytes)?;
    Ok(net)
}

pub fn read_signed_total(r: &mut Reader<'_>, signature_bytes: usize) -> Result<Net, Error> {
    let net = net(r)?;
    r.take(32)?;
    require(u64::decode(r)? > 0, "total sequence")?;
    r.take(16)?;
    read_signature(r, signature_bytes)?;
    Ok(net)
}

struct Evidence<'a> {
    receipt: &'a [u8],
    receipt_sig: BoundedBytes<8192>,
    request: Request<'a>,
    quote: Quote<'a>,
    quote_sig: BoundedBytes<8192>,
    output: List<u32, { nacre_scorer::T }>,
    reason: u8,
    output_hash: Hash,
    position: u32,
}

struct HistoricalEvidence<'a> {
    service: ServiceBlock<'a>,
    provider: ActiveProvider,
    model: Manifest,
}

impl<'a> Evidence<'a> {
    fn read(fields: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(fields);
        let receipt = r.take(RECEIPT_BYTES)?;
        let receipt_sig = BoundedBytes::decode(&mut r)?;
        let request = Request::read(&mut r)?;
        let quote = Quote::read(&mut r)?;
        let quote_sig = BoundedBytes::decode(&mut r)?;
        let start = r.remaining_bytes();
        let output = List::decode(&mut r)?;
        let reason = u8::decode(&mut r)?;
        let output_hash = h(HashContext::InferOutput, consumed(start, &r));
        let position = u32::decode(&mut r)?;
        Ok(Self {
            receipt,
            receipt_sig,
            request,
            quote,
            quote_sig,
            output,
            reason,
            output_hash,
            position,
        })
    }

    fn position_in_output(&self) -> bool {
        (self.position as usize) < self.output.as_slice().len()
    }

    fn check_bounds(&self) -> Result<(), Error> {
        let req = &self.request;
        let prompt = req.prompt.as_slice();
        let output = self.output.as_slice();
        require(
            req.sequence > 0
                && !prompt.is_empty()
                && req.limit > 0
                && prompt
                    .len()
                    .checked_add(req.limit.max(output.len()))
                    .is_some_and(|n| n <= MAX_TOKENS)
                && prompt
                    .iter()
                    .chain(output)
                    .all(|&id| (id as usize) < nacre_scorer::V),
            "dispute request bounds",
        )
    }

    fn preimages_match(&self, request_hash: Hash) -> bool {
        let req = &self.request;
        let hash_offset = RECEIPT_BYTES - 120;
        self.receipt[2..10] == req.raw[2..10]
            && self.receipt[hash_offset..hash_offset + 32] == request_hash
            && self.receipt[hash_offset + 32..hash_offset + 64] == self.output_hash
            && req.quote == h(HashContext::ProviderQuote, self.quote.raw)
    }

    fn check_quote(&self) -> Result<(), Error> {
        let req = &self.request;
        let quote = &self.quote;
        require(
            quote.net == req.net
                && quote.owner == req.owner
                && quote.epoch == req.epoch
                && quote.releases.contains(&req.release)
                && req.limit <= quote.cap
                && quote.cap < quote.context
                && quote.context <= nacre_scorer::T
                && req.prompt.as_slice().len() + req.limit <= quote.context
                && quote
                    .prices
                    .iter()
                    .zip(req.maxima)
                    .all(|(&price, max)| price <= max),
            "dispute quote",
        )
    }

    fn historical_eligibility<'h>(
        &self,
        history: &'h dyn ServiceHistory,
        store: &Store,
        height: u64,
    ) -> Result<HistoricalEvidence<'h>, Error> {
        let req = &self.request;
        let quote = &self.quote;
        let released = req.release.point.height;
        let (anchor, _) = service_anchor(history, req.anchor, released, height)?;
        let service = history.block_at(anchor).ok_or(MISSING)?;
        require(
            service.release.block_id == req.anchor
                && service.release.point.height == anchor
                && service.release.network.id() == req.net.network_id()
                && service.release.fork == req.net.fork_id()
                && anchor <= quote.until,
            "dispute service domain or quote expiry",
        )?;
        let provider = service
            .ledger
            .active_provider(req.owner, anchor)?
            .ok_or(Error::InvalidValue("inactive service provider"))?;
        let (record, _) = &provider;
        require(
            record.body.epoch == req.epoch && record.body.peer == quote.peer,
            "dispute provider epoch or peer",
        )?;
        let Some(Leaf::Tab(tab)) = service.ledger.get(&Key::Tab(req.tab))? else {
            return Err(Error::InvalidValue("missing service tab"));
        };
        require(
            tab.body.provider == req.owner
                && anchor < tab.body.expiry
                && cost(quote.prices, req.prompt.as_slice().len(), req.limit)
                    .is_some_and(|n| n <= tab.body.deposit),
            "dispute tab eligibility or funding",
        )?;

        let mut missing = false;
        for &origin in &quote.releases {
            let r = origin.point.height;
            require(
                history.service_deadline(anchor, r)?.is_some(),
                "quote release band",
            )?;
            require(
                history.id_at(r) == Some(origin.block_id),
                "quote release branch",
            )?;
            if let Some(historical) = history.release_at(r) {
                require(historical == origin, "quote release mismatch")?;
            } else {
                missing = true;
            }
        }
        if missing {
            return Err(MISSING);
        }

        let service_model = manifest(store, service.release)?;
        let mut model = None;
        for &origin in &quote.releases {
            let candidate = manifest(store, origin)?;
            let maximum = job(&candidate, MAX_TOKENS - 1)?;
            require(
                protects(&service_model, &service, &candidate, maximum)?,
                "unprotected quote release",
            )?;
            if origin == req.release {
                model = Some(candidate);
            }
        }
        let model = model.expect("request release is in quote");
        Ok(HistoricalEvidence {
            service,
            provider,
            model,
        })
    }

    fn verify_signatures(&self, key: &PublicKey) -> Result<(), Error> {
        verify(
            key,
            self.request.net,
            SigningPurpose::ProviderAnnounce,
            self.quote.raw,
            &self.quote_sig,
        )?;
        verify(
            key,
            self.request.net,
            SigningPurpose::ProviderResponse,
            self.receipt,
            &self.receipt_sig,
        )
    }

    fn check_context(&self, model: &Manifest) -> Result<usize, Error> {
        let prefix = self.request.prompt.as_slice().len() + self.position as usize;
        require(prefix <= model.config().t, "dispute model context")?;
        Ok(prefix)
    }

    fn preflight(
        &self,
        history: &dyn ServiceHistory,
        store: &Store,
        ledger: &Ledger,
        reporter: Hash,
        height: u64,
    ) -> Result<Prepared, Error> {
        let req = &self.request;
        require(
            self.position_in_output() && ledger.spendable(reporter)? >= ESCROW,
            "dispute position or escrow",
        )?;
        self.check_bounds()?;
        let request_hash = h(HashContext::InferRequest, req.raw);
        require(self.preimages_match(request_hash), "dispute preimage")?;
        self.check_quote()?;
        let HistoricalEvidence {
            service,
            provider: (record, past_stake),
            model,
        } = self.historical_eligibility(history, store, height)?;
        let key = PublicKey::from_nbe(record.body.signing.as_slice())
            .map_err(|_| Error::InvalidValue("provider signing key"))?;
        self.verify_signatures(&key)?;

        let stake_id = record.body.stake;
        let stake = ledger
            .stake(stake_id)?
            .ok_or(Error::InvalidValue("missing disputed stake"))?;
        require(
            stake.body.owner == req.owner
                && stake.body.provider
                && stake.body.amount == past_stake.body.amount,
            "disputed stake changed",
        )?;
        let mut id = Vec::with_capacity(132);
        req.owner.encode(&mut id);
        stake_id.encode(&mut id);
        request_hash.encode(&mut id);
        self.output_hash.encode(&mut id);
        self.position.encode(&mut id);
        let verdict = Key::ProviderVerdict(h(HashContext::DisputeId, &id));
        require(ledger.get(&verdict)?.is_none(), "repeat provider dispute")?;

        let prefix = self.check_context(&model)?;
        let work = job(&model, prefix)?;
        require(work <= service.score_budget, "service score budget")?;
        let config = model.config();
        let causal = WorkCost::new(config)
            .and_then(|cost| cost.prefix(prefix))
            .map_err(score_error)?;
        let check_work = packed_bytes(config)
            .map_err(score_error)?
            .checked_mul(service.check_load)
            .and_then(|load| load.checked_add(causal))
            .ok_or(Error::LengthOverflow)?;
        Ok(Prepared {
            model,
            work,
            check_work,
            claim: DisputeClaim {
                verdict,
                stake_id,
                stake,
            },
            request_hash,
        })
    }

    fn conforms(&self, store: &Store, prepared: &Prepared) -> Result<bool, Error> {
        let req = &self.request;
        let output = self.output.as_slice();
        let position = self.position as usize;
        let scorer = Scorer::from_store(store, &prepared.model).map_err(score_error)?;
        let mut session = scorer.session().map_err(score_error)?;
        let mut prefix = req.prompt.as_slice().to_vec();
        prefix.extend_from_slice(&output[..position]);
        let hidden = session.prefill_hidden(&prefix).map_err(score_error)?;
        let logits = session.logits_for(&hidden).map_err(score_error)?;
        let mode = req.seed.map_or(Mode::Greedy, Mode::Seeded);
        let predicted = jobs::sample(&logits, mode, self.position).map_err(score_error)?;

        Ok(predicted == output[position] && self.receipt_matches(prepared.request_hash))
    }

    /// Counts, stop placement, reason, prices and the exact bill against the
    /// signed receipt and request, without replaying the token.
    fn receipt_matches(&self, request_hash: Hash) -> bool {
        let req = &self.request;
        let output = self.output.as_slice();
        let Some((&last, rest)) = output.split_last() else {
            return false;
        };
        let framing = output.len() <= req.limit
            && rest.iter().all(|id| !jobs::STOPS.contains(id))
            && if jobs::STOPS.contains(&last) {
                self.reason == 0
            } else {
                self.reason == 1 && output.len() == req.limit
            };
        let mut expected = req.raw[..10].to_vec();
        req.owner.encode(&mut expected);
        req.epoch.encode(&mut expected);
        req.anchor.encode(&mut expected);
        expected.extend(req.release.encode());
        req.tab.encode(&mut expected);
        req.sequence.encode(&mut expected);
        request_hash.encode(&mut expected);
        self.output_hash.encode(&mut expected);
        (req.prompt.as_slice().len() as u32).encode(&mut expected);
        (output.len() as u32).encode(&mut expected);
        for price in self.quote.prices {
            price.encode(&mut expected);
        }
        let bill_matches = cost(self.quote.prices, req.prompt.as_slice().len(), output.len())
            .is_some_and(|bill| {
                bill.encode(&mut expected);
                expected == self.receipt
            });
        framing && bill_matches
    }
}

/// Split the prices into quotient and remainder before multiplying. The
/// remainders times the bounded token counts fit without a widened type.
fn cost(prices: [u128; 2], input: usize, output: usize) -> Option<u128> {
    const SCALE: u128 = 1_000_000;
    let [a, b] = prices;
    let (n, m) = (input as u128, output as u128);
    (a / SCALE)
        .checked_mul(n)?
        .checked_add((b / SCALE).checked_mul(m)?)?
        .checked_add(((a % SCALE) * n + (b % SCALE) * m).div_ceil(SCALE))
}

fn verify(
    public: &PublicKey,
    net: Net,
    purpose: SigningPurpose,
    raw: &[u8],
    signature: &BoundedBytes<8192>,
) -> Result<(), Error> {
    let message = SigningMessage::from_core(net, purpose, raw)
        .map_err(|_| Error::InvalidValue("provider signature domain"))?;
    let witness = Witness::from_nbe(signature.as_slice())
        .map_err(|_| Error::InvalidValue("provider witness"))?;
    public
        .verify(&message, &witness)
        .map_err(|_| Error::InvalidValue("provider signature"))
}

struct Prepared {
    model: Manifest,
    work: u128,
    check_work: u128,
    claim: DisputeClaim,
    request_hash: Hash,
}

struct Effect {
    ledger: Ledger,
    units: u64,
    burn: u128,
    reward: u128,
}

struct DisputeClaim {
    verdict: Key,
    stake_id: Hash,
    stake: Stored<Stake>,
}

impl DisputeClaim {
    fn effect(
        &self,
        before: &Ledger,
        height: u64,
        reporter: Hash,
        violation: bool,
    ) -> Result<Effect, Error> {
        let owner = self.stake.body.owner;
        let mut ledger = before.clone();
        let mut keys = vec![Key::Account(reporter), Key::Account(owner), self.verdict];
        let (reward, burn) = if violation {
            let slashed = Key::Stake(self.stake_id);
            ledger.remove_object(slashed)?;
            ledger.change_storage_deposit(self.stake.depositor, self.stake.deposit, 0)?;
            keys.push(slashed);
            let reward = self.stake.body.amount / 2;
            ledger.credit(reporter, reward)?;
            let mut current = ledger
                .provider(owner)?
                .ok_or(Error::InvalidValue("missing current provider"))?;
            if height < STAKE_EXIT
                && let Some(mut other) = ledger.stake(current.body.stake)?
                && other.body.release.is_none()
            {
                other.body.release = height.checked_add(other.body.delay.max(DISPUTE_WINDOW));
                require(other.body.release.is_some(), "replacement exit overflow")?;
                let key = Key::Stake(current.body.stake);
                ledger.write_object(key, Leaf::Stake(Box::new(other)), true)?;
                keys.push(key);
            }
            current.body.status = 1;
            current.body.frozen = current
                .body
                .frozen
                .max(height.checked_add(FREEZE).ok_or(Error::LengthOverflow)?);
            let key = Key::Provider(owner);
            ledger.write_object(key, Leaf::Provider(Box::new(current)), true)?;
            keys.push(key);
            (reward, self.stake.body.amount - reward)
        } else {
            ledger.debit(reporter, ESCROW)?;
            ledger.credit(owner, ESCROW)?;
            (0, 0)
        };
        let due = ledger.write_provider_verdict(
            self.verdict,
            ProviderVerdict {
                filing: height,
                stake: self.stake_id,
                reporter,
                violation,
                reward,
                burned: burn,
            },
        )?;
        keys.push(due);
        Ok(Effect {
            units: writes(before, &ledger, &keys, false)?,
            ledger,
            burn,
            reward,
        })
    }
}

/// An unsponsored Master filing on the reporter's lane zero. The response
/// and its signature have yet to arrive, so size them for all requested IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisputeFilingPlan {
    pub reporter: Hash,
    pub provider: Hash,
    pub epoch: u64,
    pub request_bytes: usize,
    pub quote_bytes: usize,
    pub output_limit: usize,
    pub fee_cap: u128,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisputeFilingPreview {
    pub reporter: Hash,
    pub auth_epoch: u64,
    pub nonce: u64,
    pub signed_bytes: usize,
    pub fee_reserve: u128,
    pub verdict_units: [u64; 2],
}

impl DisputeFilingPlan {
    /// Apply both verdict effects to scratch state after withholding the full
    /// fee reserve. No provider response or transaction signature is needed
    /// to measure the largest valid filing and its effects.
    pub fn preview(
        self,
        service: &ServiceBlock<'_>,
        opening: &Ledger,
        height: u64,
        base_rate: u128,
        policy: crate::AuthorityPolicy,
    ) -> Result<DisputeFilingPreview, Error> {
        use crate::auth::maximum_witness_len;

        let reserve = crate::auth::fee_reserve(base_rate, crate::TX_UNITS, 0)?;
        let needed = reserve.checked_add(ESCROW).ok_or(Error::LengthOverflow)?;
        require(
            opening.spendable(self.reporter)? >= needed,
            "dispute filing funds",
        )?;
        require(reserve <= self.fee_cap, "dispute filing fee cap")?;
        let body = opening
            .account(self.reporter)?
            .ok_or(Error::InvalidValue("dispute filing authority"))?;
        let authority = body
            .auth
            .as_ref()
            .ok_or(Error::InvalidValue("dispute filing authority"))?;
        policy.validate_rule(authority)?;
        require(body.lanes[0] < u64::MAX, "dispute filing authority")?;
        let primary = match authority {
            crate::AuthRule::Recovery { primary, .. } => primary.as_ref(),
            rule => rule,
        };
        let witnesses = match primary {
            crate::AuthRule::Single(key) => 1 + maximum_witness_len(key),
            crate::AuthRule::Threshold { keys, .. } => {
                1 + keys
                    .as_slice()
                    .iter()
                    .map(|entry| maximum_witness_len(&entry.key))
                    .sum::<usize>()
            }
            crate::AuthRule::Recovery { .. } => {
                return Err(Error::InvalidValue("dispute filing authority"));
            }
        };
        let (provider, original) = service
            .ledger
            .active_provider(self.provider, service.release.point.height)?
            .filter(|(provider, _)| provider.body.epoch == self.epoch)
            .ok_or(Error::InvalidValue("dispute filing provider"))?;
        let provider_key = PublicKey::from_nbe(provider.body.signing.as_slice())
            .map_err(|_| Error::InvalidValue("provider signing key"))?;
        let receipt_signature = maximum_witness_len(&provider_key);
        require(
            receipt_signature <= policy.caps.sig_bytes,
            "dispute filing signature bytes",
        )?;

        let stake_id = provider.body.stake;
        let stake = opening
            .stake(stake_id)?
            .filter(|stake| {
                stake.body.owner == self.provider
                    && stake.body.provider
                    && stake.body.amount == original.body.amount
            })
            .ok_or(Error::InvalidValue("dispute filing stake"))?;
        require(
            (1..=MAX_TOKENS).contains(&self.output_limit),
            "dispute output extent",
        )?;
        let signed_bytes =
            // Outer version, fixed core framing (installed Master, no sponsor,
            // single action and an empty memo), action tag and absent payer.
            (2usize + 105 + 1 + 1 + witnesses)
            .checked_add(RECEIPT_BYTES + nacre_codec::VarU64(receipt_signature as u64).encode_to_vec().len() + receipt_signature)
            .and_then(|bytes| bytes.checked_add(self.request_bytes))
            .and_then(|bytes| bytes.checked_add(self.quote_bytes))
            .and_then(|bytes| bytes.checked_add(nacre_codec::VarU64(self.output_limit as u64).encode_to_vec().len() + self.output_limit * 4 + 1 + 4))
            .ok_or(Error::LengthOverflow)?;
        require(
            signed_bytes <= policy.large_tx_bytes.min(196_608),
            "dispute filing bytes",
        )?;

        let mut ledger = opening.clone();
        let nonce = body.lanes[0];
        let auth_epoch = body.auth_epoch;
        let mut included = body;
        included.lanes[0] += 1;
        ledger.update_account(self.reporter, included)?;
        ledger.debit(self.reporter, reserve)?;
        // The verdict hashes an as-yet unknown output. Use an unused key
        // with the same wire length in the scratch journal.
        let verdict = Key::ProviderVerdict(
            (0..=u64::MAX)
                .find_map(|ordinal| {
                    let mut id = [0; 32];
                    id[..8].copy_from_slice(&ordinal.to_le_bytes());
                    match ledger.get(&Key::ProviderVerdict(id)) {
                        Ok(None) => Some(Ok(id)),
                        Ok(Some(_)) => None,
                        Err(error) => Some(Err(error)),
                    }
                })
                .ok_or(Error::LengthOverflow)??,
        );
        let claim = DisputeClaim {
            verdict,
            stake_id,
            stake,
        };
        let mut verdict_units = [0; 2];
        for (slot, violation) in verdict_units.iter_mut().zip([false, true]) {
            let effect = claim.effect(&ledger, height, self.reporter, violation)?;
            let units = 2000 + 16 * signed_bytes as u64 + effect.units;
            require(units <= crate::TX_UNITS, "dispute filing units")?;
            let fee = crate::auth::fee_reserve(base_rate, units, 0)?;
            let refund = reserve.checked_sub(fee).ok_or(Error::LengthOverflow)?;
            effect
                .ledger
                .spendable(self.reporter)?
                .checked_add(refund)
                .ok_or(Error::LengthOverflow)?;
            *slot = units;
        }
        Ok(DisputeFilingPreview {
            reporter: self.reporter,
            auth_epoch,
            nonce,
            signed_bytes,
            fee_reserve: reserve,
            verdict_units,
        })
    }
}

/// Check the actual quoted layouts against the historical service cap and
/// price the latest possible causal position in the requested output.
pub fn service_purchase_work(
    store: &Store,
    anchor: &ServiceBlock<'_>,
    releases: &[Release],
    requested: Release,
    context: usize,
) -> Result<u128, Error> {
    let service_model = manifest(store, anchor.release)?;
    let mut selected = None;
    for &release in releases {
        let version = store.pin(&release, |_| Ok(())).map_err(|_| MISSING)?;
        let model = version.manifest();
        let maximum = job(model, MAX_TOKENS - 1)?;
        require(
            protects(&service_model, anchor, model, maximum)?,
            "unprotected quote release",
        )?;
        if release == requested {
            require(
                (2..=MAX_TOKENS).contains(&context) && context - 1 <= model.config().t,
                "dispute model context",
            )?;
            selected = Some(job(model, context - 1)?);
        }
    }
    selected.ok_or(Error::InvalidValue("release absent from quote"))
}

impl HeightJournal<'_> {
    /// Settle the verified sole tag-53 action and return its consensus and
    /// local scoring work. Known evidence failures receive a fee-only receipt.
    pub fn execute_provider_dispute(
        &mut self,
        history: &dyn ServiceHistory,
        store: &Store,
        available_work: u128,
    ) -> Result<(u128, u128), SettlementError> {
        self.execute_provider_dispute_with_check(history, store, available_work, |_| Ok(()))
    }

    /// The caller can admit local memory for the authenticated historical
    /// model before the scorer is constructed.
    pub fn execute_provider_dispute_with_check(
        &mut self,
        history: &dyn ServiceHistory,
        store: &Store,
        available_work: u128,
        check: impl FnOnce(&Manifest) -> Result<(), Error>,
    ) -> Result<(u128, u128), SettlementError> {
        let r = self
            .reservation
            .as_ref()
            .ok_or(Error::InvalidValue("missing fee reservation"))?;
        require(r.authority.action_tags() == [53], "provider dispute route")?;
        let units = r.authority.intrinsic + 1000;
        let limit = r.unit_limit;
        if units > limit {
            self.exhausted(limit)?;
            return Ok((0, 0));
        }
        let evidence = Evidence::read(&r.authority.ordinary[0])?;
        let reporter = r.authority.sender();
        let preflight = evidence
            .preflight(history, store, &self.ledger, reporter, self.height)
            .and_then(|prepared| {
                let good = prepared
                    .claim
                    .effect(&self.ledger, self.height, reporter, false)?;
                let bad = prepared
                    .claim
                    .effect(&self.ledger, self.height, reporter, true)?;
                Ok((prepared, good, bad))
            });
        let (prepared, good, bad) = match preflight {
            Ok(value) => value,
            Err(error @ (MISSING | Error::AllocationFailed)) => return Err(error.into()),
            Err(_) => {
                self.reverted(units)?;
                return Ok((0, 0));
            }
        };
        if good.units.max(bad.units) > limit - units {
            self.exhausted(limit)?;
            return Ok((0, 0));
        }
        for effect in [&good, &bad] {
            r.check_refund(
                &effect.ledger,
                r.payer,
                self.parent.state.base_rate,
                units + effect.units,
            )?;
        }
        require(
            prepared.work <= available_work,
            "provider dispute block score budget",
        )?;
        check(&prepared.model)?;
        let effect = if evidence.conforms(store, &prepared)? {
            good
        } else {
            bad
        };
        let transaction = r.transaction;
        self.complete(
            units + effect.units,
            Outcome::Success,
            effect.ledger,
            effect.burn,
        )?;
        if effect.reward != 0 {
            self.wallet_events.push(WalletEvent::native(
                WalletKind::Reporter,
                Some(transaction),
                reporter,
                effect.reward,
                None,
            ));
        }
        Ok((prepared.work, prepared.check_work))
    }
}
