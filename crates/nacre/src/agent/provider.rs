//! Checked model-provider bindings and private attempt evidence.

use std::{collections::HashSet, net::Ipv6Addr, num::NonZeroUsize, sync::Arc};

use hyper::Uri;
use nacre_codec::{BoundedString, Hash};
use nacre_crypto::Net;
use nacre_edit::{Limits, Origin, Recipe};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Vendor {
    Approved,
    OpenAi,
    Anthropic,
    Other,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Profile<'a> {
    pub(crate) vendor: Vendor,
    pub(crate) model_id: &'a str,
    pub(crate) endpoint: &'a str,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum Route {
    Direct,
    Redirect,
    Proxy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Unavailable,
    RosterSize,
    DuplicateApproval,
    Vendor,
    Model,
    Destination,
    Redirect,
    Proxy,
    Script,
    Consent,
    CostAuthority,
    Expired,
    Clock,
    Rules,
    EmptyText,
    TextBytes,
    TextEncoding,
    Budget(Resource),
    Allocation,
    Retry,
    Identity,
    Transport,
    ProviderFailed,
    MissingRequestId,
    DuplicateRequestId,
    RequestRecords,
    Recipe,
    Lineage,
}

pub(crate) struct Roster<'a> {
    profiles: Vec<Profile<'a>>,
    limits: Limits,
}

impl<'a> Roster<'a> {
    /// The policy owner supplies the exact roster size and the reviewed rows.
    pub(crate) fn review(
        expected: NonZeroUsize,
        approvals: &[Profile<'a>],
        limits: Limits,
    ) -> Result<Self, Error> {
        if approvals.len() != expected.get() {
            return Err(Error::RosterSize);
        }
        limits.validate().map_err(|_| Error::Rules)?;
        let mut profiles = Vec::new();
        profiles
            .try_reserve_exact(approvals.len())
            .map_err(|_| Error::Allocation)?;
        for &profile in approvals {
            if profile.vendor != Vendor::Approved {
                return Err(Error::Vendor);
            }
            check_text(profile.model_id, &limits)?;
            check_endpoint(profile.endpoint)?;
            profiles.push(profile);
        }
        profiles.sort_unstable_by_key(|profile| profile.model_id);
        if profiles.windows(2).any(|p| p[0].model_id == p[1].model_id) {
            return Err(Error::DuplicateApproval);
        }
        Ok(Self { profiles, limits })
    }

    fn check(&self, claimed: Profile<'_>) -> Result<(), Error> {
        if claimed.vendor != Vendor::Approved {
            return Err(Error::Vendor);
        }
        let index = self
            .profiles
            .binary_search_by_key(&claimed.model_id, |p| p.model_id)
            .map_err(|_| Error::Model)?;
        if self.profiles[index].endpoint != claimed.endpoint {
            return Err(Error::Destination);
        }
        Ok(())
    }
}

fn check_endpoint(endpoint: &str) -> Result<(), Error> {
    if !endpoint.starts_with("https://") || endpoint.contains('#') {
        return Err(Error::Destination);
    }
    let uri: Uri = endpoint.parse().map_err(|_| Error::Destination)?;
    let authority = uri.authority().ok_or(Error::Destination)?;
    let host = authority.host();
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    let dns = !name.is_empty()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        });
    let ipv6 = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .is_some_and(|host| host.parse::<Ipv6Addr>().is_ok());
    if authority.as_str().contains('@')
        || !(dns || ipv6)
        || (authority.as_str().len() > host.len() && authority.port_u16().unwrap_or(0) == 0)
    {
        return Err(Error::Destination);
    }
    if ["openai.com", "anthropic.com"].iter().any(|domain| {
        name == *domain
            || name
                .strip_suffix(domain)
                .is_some_and(|sub| sub.ends_with('.'))
    }) {
        return Err(Error::Vendor);
    }
    Ok(())
}

fn check_text(text: &str, limits: &Limits) -> Result<(), Error> {
    if text.is_empty() {
        return Err(Error::EmptyText);
    }
    if text.len() as u128 > limits.text_bytes {
        return Err(Error::TextBytes);
    }
    BoundedString::<4096>::new(text.to_owned()).map_err(|_| Error::TextEncoding)?;
    Ok(())
}

fn check_route(route: Route) -> Result<(), Error> {
    match route {
        Route::Direct => Ok(()),
        Route::Redirect => Err(Error::Redirect),
        Route::Proxy => Err(Error::Proxy),
    }
}

/// Checked by the job owner from admission and its isolated process binding.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Job {
    pub(crate) id: Hash,
    pub(crate) principal: Hash,
    pub(crate) grant: Hash,
    pub(crate) net: Net,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Binding<'a> {
    pub(crate) job: Job,
    pub(crate) profile: Profile<'a>,
}

#[derive(Clone, Copy)]
pub(crate) enum Program<'a> {
    Script,
    Model(Profile<'a>),
}

#[derive(Clone, Copy)]
pub(crate) struct Consent<'a> {
    pub(crate) binding: Binding<'a>,
    pub(crate) expires_ms: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Payment {
    pub(crate) account: Hash,
    pub(crate) key_id: u32,
    pub(crate) currency: Hash,
}

#[derive(Clone, Copy)]
pub(crate) struct CostAuthority<'a> {
    pub(crate) binding: Binding<'a>,
    pub(crate) payment: Payment,
    pub(crate) expires_ms: u64,
    pub(crate) ceiling: Budget,
}

/// Read from the trusted owner at the effect boundary, including on retries.
#[derive(Clone, Copy)]
pub(crate) struct Approval<'a> {
    pub(crate) consent: Option<Consent<'a>>,
    pub(crate) cost: Option<CostAuthority<'a>>,
}

impl Approval<'_> {
    fn check(
        self,
        binding: Binding<'_>,
        payment: Payment,
        through_ms: u64,
    ) -> Result<(Budget, u64), Error> {
        let consent = self
            .consent
            .filter(|approval| approval.binding == binding)
            .ok_or(Error::Consent)?;
        let cost = self
            .cost
            .filter(|cost| cost.binding == binding && cost.payment == payment)
            .ok_or(Error::CostAuthority)?;
        let expiry = consent.expires_ms.min(cost.expires_ms);
        if through_ms >= expiry {
            return Err(Error::Expired);
        }
        Ok((cost.ceiling, expiry))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Resource {
    Requests,
    RequestBytes,
    ResponseBytes,
    Tokens,
    Millis,
    Money,
}

const RESOURCES: [Resource; 6] = [
    Resource::Requests,
    Resource::RequestBytes,
    Resource::ResponseBytes,
    Resource::Tokens,
    Resource::Millis,
    Resource::Money,
];

/// Cumulative requests, request bytes, response bytes, combined tokens,
/// elapsed milliseconds and minor units of the approved currency.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Budget(pub(crate) [u128; RESOURCES.len()]);

impl Budget {
    fn add(self, charge: Self, first: Self, live: Self) -> Result<Self, Error> {
        let mut sum = Self::default();
        for (i, resource) in RESOURCES.into_iter().enumerate() {
            sum.0[i] = self.0[i]
                .checked_add(charge.0[i])
                .filter(|&value| value <= first.0[i].min(live.0[i]))
                .ok_or(Error::Budget(resource))?;
        }
        Ok(sum)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Demand {
    pub(crate) response_bytes: u64,
    pub(crate) input_tokens: u64,
    pub(crate) output_tokens: u64,
    pub(crate) millis: u64,
    pub(crate) money: u128,
}

impl Demand {
    fn charge(self, request_bytes: usize) -> Budget {
        Budget([
            1,
            request_bytes as u128,
            self.response_bytes.into(),
            u128::from(self.input_tokens) + u128::from(self.output_tokens),
            self.millis.into(),
            self.money,
        ])
    }

    fn check_reply(self, measured: Self) -> Result<(), Error> {
        for (used, cap, resource) in [
            (
                measured.response_bytes,
                self.response_bytes,
                Resource::ResponseBytes,
            ),
            (measured.input_tokens, self.input_tokens, Resource::Tokens),
            (measured.output_tokens, self.output_tokens, Resource::Tokens),
            (measured.millis, self.millis, Resource::Millis),
        ] {
            if used > cap {
                return Err(Error::Budget(resource));
            }
        }
        if measured.money > self.money {
            return Err(Error::Budget(Resource::Money));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Attempt {
    pub(crate) job: Job,
    pub(crate) number: u64,
    pub(crate) retry_of: Option<u64>,
}

pub(crate) struct Exchange<'a> {
    pub(crate) binding: Binding<'a>,
    pub(crate) attempt: Attempt,
    pub(crate) payment: Payment,
    pub(crate) upper: Demand,
    pub(crate) request: &'a [u8],
}

pub(crate) struct Reply<'a> {
    pub(crate) profile: Profile<'a>,
    pub(crate) route: Route,
    pub(crate) attempt: Attempt,
    pub(crate) request_id: Option<&'a str>,
    pub(crate) body: &'a [u8],
    pub(crate) reached: Demand,
    pub(crate) completed: bool,
}

/// The checked host owns this boundary. Route inspection has no side effects.
/// Reserve commits the checked attempt and upper charge before any exchange.
/// Exchange enforces the pinned destination and upper bounds before I/O. It
/// reports observed identity and metering independently of the response body.
/// The request ID comes from authenticated provider metadata.
/// Only an in-process test implementation exists.
pub(crate) trait Transport {
    type Permit;

    fn route(&self, profile: Profile<'_>) -> Route;
    fn reserve(
        &mut self,
        attempt: Attempt,
        binding: Binding<'_>,
        payment: Payment,
        upper: Budget,
    ) -> Result<Self::Permit, Error>;
    fn exchange(&mut self, permit: Self::Permit, exchange: Exchange<'_>) -> Option<Reply<'_>>;
}

pub(crate) struct AttemptRecord {
    pub(crate) attempt: Attempt,
    pub(crate) request_hash: Hash,
    pub(crate) reserved: Budget,
    pub(crate) request_id: Option<Arc<str>>,
    pub(crate) response_hash: Option<Hash>,
    pub(crate) reached: Option<Demand>,
    pub(crate) result: Result<(), Error>,
}

pub(crate) struct Run<'a> {
    binding: Binding<'a>,
    payment: Payment,
    ceiling: Budget,
    expiry_ms: u64,
    used: Budget,
    ready_ms: u64,
    rules: Limits,
    attempts: Vec<AttemptRecord>,
    ids: HashSet<Arc<str>>,
}

impl<'a> Run<'a> {
    pub(crate) fn open(
        roster: Option<&Roster<'_>>,
        job: Job,
        program: Program<'a>,
        payment: Payment,
        approval: Approval<'_>,
        now_ms: u64,
    ) -> Result<Self, Error> {
        let Program::Model(profile) = program else {
            return Err(Error::Script);
        };
        let roster = roster.ok_or(Error::Unavailable)?;
        roster.check(profile)?;
        let binding = Binding { job, profile };
        let (ceiling, expiry_ms) = approval.check(binding, payment, now_ms)?;
        Ok(Self {
            binding,
            payment,
            ceiling,
            expiry_ms,
            used: Budget::default(),
            ready_ms: now_ms,
            rules: roster.limits,
            attempts: Vec::new(),
            ids: HashSet::new(),
        })
    }

    /// The owner supplies a monotone clock and current authority. The approved
    /// upper charge remains held for any outcome with unverified usage.
    pub(crate) fn attempt<'t>(
        &mut self,
        transport: &'t mut impl Transport,
        approval: Approval<'_>,
        now_ms: u64,
        retry: bool,
        upper: Demand,
        request: &[u8],
    ) -> Result<&'t [u8], Error> {
        if now_ms < self.ready_ms {
            return Err(Error::Clock);
        }
        let end_ms = now_ms
            .checked_add(upper.millis)
            .ok_or(Error::Budget(Resource::Millis))?;
        if end_ms >= self.expiry_ms {
            return Err(Error::Expired);
        }
        let (live, _) = approval.check(self.binding, self.payment, end_ms)?;
        let charge = upper.charge(request.len());
        let held = self.used.add(charge, self.ceiling, live)?;
        check_route(transport.route(self.binding.profile))?;

        let request_hash = *blake3::hash(request).as_bytes();
        let retry_of = if retry {
            let last = self.attempts.last().ok_or(Error::Retry)?;
            if last.request_hash != request_hash
                || !matches!(last.result, Err(Error::Transport | Error::ProviderFailed))
            {
                return Err(Error::Retry);
            }
            Some(last.attempt.number)
        } else {
            None
        };
        let number = u64::try_from(held.0[0]).map_err(|_| Error::Budget(Resource::Requests))?;
        let attempt = Attempt {
            job: self.binding.job,
            number,
            retry_of,
        };
        self.attempts
            .try_reserve(1)
            .map_err(|_| Error::Allocation)?;
        self.ids.try_reserve(1).map_err(|_| Error::Allocation)?;
        let permit = transport.reserve(attempt, self.binding, self.payment, charge)?;
        let previous = std::mem::replace(&mut self.used, held);
        self.ready_ms = end_ms;
        self.attempts.push(AttemptRecord {
            attempt,
            request_hash,
            reserved: charge,
            request_id: None,
            response_hash: None,
            reached: None,
            result: Err(Error::Transport),
        });
        let record = self.attempts.last_mut().expect("attempt was recorded");
        let result = (|| {
            let reply = transport
                .exchange(
                    permit,
                    Exchange {
                        binding: self.binding,
                        attempt,
                        payment: self.payment,
                        upper,
                        request,
                    },
                )
                .ok_or(Error::Transport)?;
            check_route(reply.route)?;
            if reply.attempt != attempt || reply.profile != self.binding.profile {
                return Err(Error::Identity);
            }
            let id = reply.request_id.ok_or(Error::MissingRequestId)?;
            check_text(id, &self.rules)?;
            if self.ids.contains(id) {
                return Err(Error::DuplicateRequestId);
            }
            let id = Arc::<str>::from(id);
            self.ids.insert(Arc::clone(&id));
            record.request_id = Some(id);

            let reached = reply.reached;
            record.reached = Some(reached);
            if reply.body.len() as u128 > reached.response_bytes.into() {
                return Err(Error::Budget(Resource::ResponseBytes));
            }
            upper.check_reply(reached)?;
            self.used = previous.add(reached.charge(request.len()), self.ceiling, live)?;
            self.ready_ms = now_ms + reached.millis;
            record.response_hash = Some(*blake3::hash(reply.body).as_bytes());
            if !reply.completed {
                return Err(Error::ProviderFailed);
            }
            Ok(reply.body)
        })();
        record.result = result.map(|_| ());
        result
    }

    pub(crate) fn used(&self) -> Budget {
        self.used
    }

    /// Private operator evidence. No request or response body is retained here.
    pub(crate) fn attempts(&self) -> &[AttemptRecord] {
        &self.attempts
    }

    pub(crate) fn lineage(&self) -> Result<Lineage<'_>, Error> {
        if self.attempts.is_empty() {
            return Err(Error::RequestRecords);
        }
        if self.attempts.iter().any(|record| {
            record.request_id.is_none()
                || !matches!(record.result, Ok(()) | Err(Error::ProviderFailed))
        }) {
            return Err(Error::Lineage);
        }
        Ok(Lineage {
            binding: self.binding,
            attempts: &self.attempts,
            rules: self.rules,
        })
    }
}

/// Borrows the checked attempt sequence, so it remains immutable while used.
/// The artifact importer must verify any separately stored ordered log in full.
pub(crate) struct Lineage<'a> {
    binding: Binding<'a>,
    attempts: &'a [AttemptRecord],
    rules: Limits,
}

impl Lineage<'_> {
    pub(crate) fn binding(&self) -> Binding<'_> {
        self.binding
    }

    pub(crate) fn attempts(&self) -> &[AttemptRecord] {
        self.attempts
    }

    pub(crate) fn inline_origin(&self) -> Result<Origin, Error> {
        self.check_count(self.attempts.len())?;
        let mut requests = Vec::new();
        requests
            .try_reserve_exact(self.attempts.len())
            .map_err(|_| Error::Allocation)?;
        for record in self.attempts {
            let id = record.request_id.as_deref().ok_or(Error::Lineage)?;
            requests.push(id.to_owned());
        }
        Ok(Origin::Model {
            model_id: self.binding.profile.model_id.to_owned(),
            requests,
        })
    }

    pub(crate) fn verify_inline(&self, recipe: &Recipe) -> Result<(), Error> {
        let Origin::Model { model_id, requests } = &recipe.contributor else {
            return Err(Error::Lineage);
        };
        self.check_count(requests.len())?;
        if recipe.method.starts_with("log/")
            || model_id != self.binding.profile.model_id
            || requests.len() != self.attempts.len()
            || !self
                .attempts
                .iter()
                .zip(requests)
                .all(|(record, claimed)| record.request_id.as_deref() == Some(claimed.as_str()))
        {
            return Err(Error::Lineage);
        }
        recipe.encode(&self.rules).map_err(|_| Error::Recipe)?;
        Ok(())
    }

    fn check_count(&self, count: usize) -> Result<(), Error> {
        if count == 0 || count as u128 > self.rules.requests {
            return Err(Error::RequestRecords);
        }
        Ok(())
    }
}
