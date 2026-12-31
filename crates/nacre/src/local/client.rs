//! Operations using only the scoped bearer handle issued by the launcher.

use std::{fmt::Write as _, io};

#[cfg(unix)]
use tokio::net::UnixStream;
#[cfg(unix)]
type PrivateStream = UnixStream;
#[cfg(windows)]
use nacre_host::windows::pipe::ApiClient as PrivateStream;

#[cfg(unix)]
use crate::failure::RefusalReason;
use crate::failure::{Failure, write_json_envelope};

#[cfg(windows)]
use super::grants;
#[cfg(all(test, windows))]
use super::{
    auth::{Auth, Client as ClientKind},
    manifest::entries::CONTROLS,
    roots::Root,
};

use super::{
    auth::decision,
    codec::{ControlCodec, OperationCodec, Value, write_value},
    connection,
    http::{self, Reply},
    manifest::schema::{Code, PAGE_MAX},
    mining_reads::{EXPOSURE, STATUS},
};

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Client {
    handle: String,
}

impl Client {
    pub(super) fn new(handle: &str) -> Result<Self, Failure> {
        super::grants::fingerprint(handle).map_err(|_| Failure::Interface(Code::Internal))?;
        Ok(Self {
            handle: handle.into(),
        })
    }

    pub(super) fn matches_handle(&self, handle: &str) -> bool {
        use subtle::ConstantTimeEq;

        bool::from(self.handle.as_bytes().ct_eq(handle.as_bytes()))
    }

    #[cfg(all(test, windows))]
    pub(super) async fn attach(
        data: &Root,
        config: &Root,
        client: ClientKind,
        operations: &[&str],
        seconds: u32,
    ) -> Result<Self, Failure> {
        let subject = grants::launcher_subject(config, client)?;
        let codec = ControlCodec(&CONTROLS[0]);
        let request = codec.encode_request(&Value::Object(
            [
                ("principal".into(), Value::String(subject.principal)),
                ("client".into(), Value::String(client.as_str().into())),
                (
                    "network".into(),
                    Value::Integer(i64::from(subject.net.network_id())),
                ),
                (
                    "fork".into(),
                    Value::Integer(i64::from(subject.net.fork_id())),
                ),
                (
                    "operations".into(),
                    Value::Array(
                        operations
                            .iter()
                            .map(|name| Value::String((*name).into()))
                            .collect(),
                    ),
                ),
                ("seconds".into(), Value::Integer(i64::from(seconds))),
            ]
            .into(),
        ))?;

        let stream = connection::connect(data).await?;
        let bootstrap = Auth::read_bootstrap_for_request(data)?;
        let reply = connection::exchange(stream, codec.0.path, &bootstrap, &request).await?;
        let response = Response::decode(reply, |raw| codec.decode_response(raw))?.into_data()?;
        Self::new(grants::text(&response, "handle")?)
    }

    pub(super) async fn request(
        &self,
        stream: PrivateStream,
        codec: &OperationCodec,
        body: &[u8],
    ) -> Result<Response, Failure> {
        let path = format!("/v1/{}", codec.operation().name);
        let reply = connection::exchange(stream, &path, &self.handle, body).await?;
        Response::decode(reply, |raw| codec.decode_response(raw))
    }

    pub(super) async fn request_with_header(
        &self,
        stream: PrivateStream,
        codec: &OperationCodec,
        body: &[u8],
        header: decision::Header<'_>,
    ) -> Result<Response, Failure> {
        let path = format!("/v1/{}", codec.operation().name);
        let reply = connection::exchange_with_decision(
            stream,
            http::PRIVATE_HOST,
            &path,
            &self.handle,
            body,
            Some(header),
        )
        .await?;
        Response::decode(reply, |raw| codec.decode_response(raw))
    }

    pub(super) async fn review(
        &self,
        stream: PrivateStream,
        codec: &OperationCodec,
        body: &[u8],
        bootstrap: &str,
    ) -> Result<decision::Review, Failure> {
        let path = format!("/v1/{}", codec.operation().name);
        let reply = connection::exchange_with_decision(
            stream,
            http::PRIVATE_HOST,
            &path,
            &self.handle,
            body,
            Some(decision::Header::Review(bootstrap)),
        )
        .await?;
        if reply.status == http::status(None) {
            serde_json::from_slice(&reply.body).map_err(|_| Code::Internal.into())
        } else {
            Response::decode(reply, |raw| codec.decode_response(raw))?.into_data()?;
            Err(Code::Internal.into())
        }
    }

    pub(super) async fn control(
        &self,
        stream: PrivateStream,
        codec: ControlCodec,
        body: &Value,
    ) -> Result<Value, Failure> {
        let body = codec.encode_request(body)?;
        let reply = connection::exchange(stream, codec.0.path, &self.handle, &body).await?;
        Response::decode(reply, |raw| codec.decode_response(raw))?.into_data()
    }
}

pub(super) struct Response {
    bytes: Vec<u8>,
    value: Value,
    error: Option<Code>,
}

impl Response {
    pub(super) fn decode(
        reply: Reply,
        decode: impl FnOnce(&[u8]) -> Result<Value, Code>,
    ) -> Result<Self, Failure> {
        let invalid = || Failure::Interface(Code::Internal);
        let value = decode(&reply.body).map_err(|_| invalid())?;
        let error = if value.get("ok").and_then(Value::as_bool) == Some(true) {
            None
        } else {
            Some(
                value
                    .get("error")
                    .and_then(|error| error.get("code"))
                    .and_then(Value::as_str)
                    .and_then(Code::parse)
                    .ok_or_else(invalid)?,
            )
        };
        if reply.status != http::status(error) {
            return Err(invalid());
        }
        Ok(Self {
            bytes: reply.body,
            value,
            error,
        })
    }

    /// Preserve checked data and allowlisted diagnostics.
    pub(super) fn into_safe_bytes(self) -> Result<Vec<u8>, Code> {
        match self.error {
            None => Ok(self.bytes),
            Some(code) => super::codec::encode_error_with_text(
                code,
                self.value
                    .get("error")
                    .and_then(|error| error.get("deadline")),
                self.error_text(code),
            ),
        }
    }

    pub(super) fn needs_attachment(&self) -> bool {
        matches!(self.error, Some(Code::Unauthenticated | Code::Expired))
    }

    fn error_hint(&self) -> &str {
        self.value
            .get("error")
            .and_then(|error| error.get("hint"))
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    fn error_text(&self, code: Code) -> (&str, &str) {
        super::diagnostic::safe_text(code, self.error_hint())
    }

    pub(super) fn into_data(self) -> Result<Value, Failure> {
        if let Some(code) = self.error {
            #[cfg(windows)]
            return Err(Failure::Interface(code));
            #[cfg(unix)]
            return Err(Failure::DaemonReply {
                code,
                reason: RefusalReason::from_hint(code, self.error_hint()),
                envelope: self.bytes,
            });
        }
        if let Value::Object(mut value) = self.value
            && let Some(data) = value.remove("data")
        {
            return Ok(data);
        }
        Err(Failure::Interface(Code::Internal))
    }

    pub(super) fn mining_display(&self, codec: &OperationCodec) -> Option<MiningDisplay<'_>> {
        if codec.operation().name != STATUS || self.error.is_some() {
            return None;
        }
        let status = self.value.get("data")?;
        Some(MiningDisplay {
            status,
            at: status.get("at")?,
            payout: status.get("payout")?,
            current: status.get("grant").filter(|grant| grant.as_str().is_some()),
        })
    }

    pub(super) fn genesis_display(&self, codec: &OperationCodec) -> Option<String> {
        if self.error.is_some() || !super::status::is_read(codec.operation().name) {
            return None;
        }
        let genesis = self.value.get("data")?.get("genesis")?.as_str()?;
        Some(format!("Genesis: {genesis}\n"))
    }

    pub(super) fn report(
        self,
        json: bool,
        status: bool,
        companion: Option<&str>,
    ) -> std::process::ExitCode {
        let output = if !json && self.error.is_some() {
            self.write_output(json, io::stderr().lock())
        } else {
            let mut out = io::stdout().lock();
            let result = if !json
                && status
                && self.error.is_none()
                && let Some(data) = self.value.get("data")
            {
                human_status(data)
                    .and_then(|text| io::Write::write_all(&mut out, text.as_bytes()))
                    .map(|()| std::process::ExitCode::SUCCESS)
            } else {
                self.write_output(json, &mut out)
            };
            result.and_then(|code| {
                if let Some(companion) = companion {
                    io::Write::write_all(&mut out, companion.as_bytes())?;
                }
                Ok(code)
            })
        };
        output.unwrap_or_else(|error| {
            #[cfg(unix)]
            return Failure::startup_io(error, Failure::OutputUnavailable).report(json);
            #[cfg(windows)]
            return grants::host_io(error, Code::Unavailable).report(json);
        })
    }

    pub(super) fn write_output(
        &self,
        json: bool,
        mut out: impl io::Write,
    ) -> io::Result<std::process::ExitCode> {
        if json {
            write_json_envelope(out, &self.bytes)?;
        } else {
            out.write_all(self.human_text()?.as_bytes())?;
        }
        Ok(std::process::ExitCode::from(if self.error.is_some() {
            3
        } else {
            0
        }))
    }

    fn human_text(&self) -> io::Result<String> {
        let mut output = String::new();
        if let Some(code) = self.error {
            let (message, hint) = self.error_text(code);
            writeln!(output, "{message}").expect("write to string");
            if !hint.is_empty() {
                writeln!(output, "{hint}").expect("write to string");
            }
            if let Some(deadline) = self
                .value
                .get("error")
                .and_then(|error| error.get("deadline"))
                && deadline != &Value::Null
            {
                render_field(&mut output, Some("deadline"), deadline)?;
            }
        } else {
            let data = self.value.get("data").ok_or(io::ErrorKind::InvalidData)?;
            return human_result(data);
        }
        Ok(output)
    }
}

/// The human companion of `exam/plan` (spec 13 §2). The closed ExamPlan reply
/// stays as it is. The cancellation comes from the live trial list and the
/// frozen roster from exam/plan-view (spec 05 Plan and View reads), both read
/// at the reply's own At, so from the same branch and anchor.
pub(super) struct PlanDisplay<'a> {
    plan: &'a Value,
}

impl Response {
    pub(super) fn plan_display(&self, codec: &OperationCodec) -> Option<PlanDisplay<'_>> {
        (codec.operation().name == "exam/plan" && self.error.is_none())
            .then(|| self.value.get("data"))
            .flatten()
            .map(|plan| PlanDisplay { plan })
    }
}

impl PlanDisplay<'_> {
    pub(super) fn request(&self) -> Option<(OperationCodec, Vec<u8>)> {
        let codec = OperationCodec::new("chain/trials").ok()?;
        let input = super::daemon::object([
            (
                "source",
                super::daemon::object([("at", self.plan.get("at")?.clone())]),
            ),
            ("limit", Value::Integer(PAGE_MAX as i64)),
        ]);
        let body = codec.encode_request(&input).ok()?;
        Some((codec, body))
    }

    /// Read every plan-view row of a policy-1 plan, page by page at the reply's
    /// own At. None under policy 0, which has no roster.
    pub(super) fn roster(
        &self,
        mut fetch: impl FnMut(&OperationCodec, &[u8]) -> Result<Response, Failure>,
    ) -> Option<Result<Vec<Value>, Failure>> {
        if self.plan.get("enabled") != Some(&Value::Bool(true)) {
            return None;
        }
        let codec = OperationCodec::new("exam/plan-view").ok()?;
        let source = super::daemon::object([("at", self.plan.get("at")?.clone())]);
        let start = self.plan.get("deadline")?.get("start")?.clone();
        let (_, levels) = self.plan_levels()?;
        // Seven header rows, eleven per family and at most two five-row bands.
        let pages = (7 + 21 * levels.len()).div_ceil(PAGE_MAX);
        let mut rows = Vec::new();
        let mut cursor = None;
        for _ in 0..pages {
            let mut fields = std::collections::BTreeMap::from([
                ("source".to_owned(), source.clone()),
                ("start".to_owned(), start.clone()),
                ("limit".to_owned(), Value::Integer(PAGE_MAX as i64)),
            ]);
            if let Some(cursor) = cursor.take() {
                fields.insert("cursor".to_owned(), Value::String(cursor));
            }
            let body = codec.encode_request(&Value::Object(fields)).ok()?;
            let page = match fetch(&codec, &body).and_then(Response::into_data) {
                Ok(page) => page,
                Err(failure) => return Some(Err(failure)),
            };
            rows.extend(page.get("items")?.as_array()?.iter().cloned());
            match page.get("next_cursor") {
                Some(Value::String(next)) => cursor = Some(next.clone()),
                _ => return Some(Ok(rows)),
            }
        }
        Some(Err(Failure::Interface(Code::LimitExceeded)))
    }

    pub(super) fn budget_display(
        &self,
        fetch: impl FnOnce(&OperationCodec, &[u8]) -> Result<Response, Failure>,
    ) -> Option<String> {
        if self.plan.get("enabled") != Some(&Value::Bool(true)) {
            return None;
        }
        let codec = OperationCodec::new("compute/budget").ok()?;
        let input = super::daemon::object([
            (
                "source",
                super::daemon::object([("at", self.plan.get("at")?.clone())]),
            ),
            ("start", self.plan.get("deadline")?.get("start")?.clone()),
        ]);
        let body = codec.encode_request(&input).ok()?;
        let costs = fetch(&codec, &body).and_then(Response::into_data);
        Some(
            costs
                .ok()
                .and_then(|page| self.rows(page.get("items")?.as_array()?))
                .and_then(|rows| Self::render_costs(&rows))
                .unwrap_or_else(|| "Generated class costs: unavailable\n".to_owned()),
        )
    }

    fn render_costs(rows: &[(String, i128)]) -> Option<String> {
        let value = |name: &str| {
            rows.iter()
                .find(|(row, _)| row == name)
                .map(|&(_, value)| value)
        };
        let height = value("workload.parent-height")?;
        let mut text = format!("Generated class costs at parent height {height}\n");
        for class in super::capacity::ANSWER_CLASSES {
            let cost = |name| value(&format!("workload.class.{class}.{name}"));
            writeln!(
                text,
                "  {class}: construction {}, production {}, checker {}, sampled causal {}",
                cost("construction")?,
                cost("production")?,
                cost("checker")?,
                cost("sampled-causal")?,
            )
            .ok()?;
        }
        Some(text)
    }

    fn number(value: Option<&Value>) -> Option<u64> {
        value?.as_str()?.parse().ok()
    }

    /// The (name, value) rows of one roster read at the reply's own At.
    fn rows(&self, rows: &[Value]) -> Option<Vec<(String, i128)>> {
        let at = self.plan.get("at")?;
        rows.iter()
            .map(|row| {
                (row.get("at")? == at).then_some(())?;
                let name = row.get("name")?.as_str()?.to_owned();
                Some((name, row.get("value")?.as_str()?.parse().ok()?))
            })
            .collect()
    }

    /// Plan-view rows: the plan header, then each family in registry order with
    /// its weight, generator version, class, level, factor and quota, then
    /// its scheduled bands with their caps.
    fn render_roster(text: &mut String, rows: &[(String, i128)]) -> Option<()> {
        type Fields<'a> = Vec<(&'a str, i128)>;
        // One family: its ID, its fields, then each band's label and fields.
        type Family<'a> = (&'a str, Fields<'a>, Vec<(&'a str, Fields<'a>)>);
        let value = |name: &str| {
            rows.iter()
                .find(|(row, _)| row == name)
                .map(|&(_, value)| value)
        };
        let next = value("plan/next_update")?;
        writeln!(
            text,
            "Plan: anchor {}, start {}, scale {}, rows {}, families {} ({} enabled), next update {}",
            value("plan/anchor")?,
            value("plan/start")?,
            value("plan/scale")?,
            value("plan/rows")?,
            value("plan/families")?,
            value("plan/enabled")?,
            if next < 0 {
                "none".to_owned()
            } else {
                next.to_string()
            },
        )
        .ok()?;
        let mut families: Vec<Family<'_>> = Vec::new();
        for (name, value) in rows {
            let Some(rest) = name.strip_prefix("family/") else {
                continue;
            };
            let (id, field) = rest.split_once('/')?;
            if families.last().is_none_or(|(last, ..)| *last != id) {
                families.push((id, Vec::new(), Vec::new()));
            }
            let (_, fields, bands) = families.last_mut()?;
            match field.split_once('/') {
                Some((band, field)) => {
                    if bands.last().is_none_or(|(last, _)| *last != band) {
                        bands.push((band, Vec::new()));
                    }
                    bands.last_mut()?.1.push((field, *value));
                }
                None => fields.push((field, *value)),
            }
        }
        let field = |fields: &Fields<'_>, name: &str| {
            fields
                .iter()
                .find(|(field, _)| *field == name)
                .map(|&(_, value)| value)
        };
        for (id, fields, bands) in &families {
            writeln!(
                text,
                "Family {id}: {}, generator {}, class {}, weight {}/{}, level {}, factor {}, rows {}, quota {} jobs, input IDs {}, generation IDs {}",
                if field(fields, "enabled")? == 1 {
                    "enabled"
                } else {
                    "disabled"
                },
                field(fields, "generator")?,
                if field(fields, "class")? == 1 {
                    "retrieval"
                } else {
                    "short"
                },
                field(fields, "weight_numerator")?,
                field(fields, "weight_denominator")?,
                field(fields, "level")?,
                field(fields, "factor")?,
                field(fields, "rows")?,
                field(fields, "quota")?,
                field(fields, "input_ids")?,
                field(fields, "generation_ids")?,
            )
            .ok()?;
            for (band, fields) in bands {
                writeln!(
                    text,
                    "  Band {band}: factor {}, quota {} jobs, first position {}, input IDs {}, generation IDs {}",
                    field(fields, "factor")?,
                    field(fields, "quota")?,
                    field(fields, "first")?,
                    field(fields, "input_ids")?,
                    field(fields, "generation_ids")?,
                )
                .ok()?;
            }
        }
        Some(())
    }

    /// Whether a scheduled transition at t with a < t ≤ b cancelled the
    /// trial. Within its window a start is live exactly while no executed
    /// transition follows it, and exam/plan refuses a start at t itself.
    fn status(&self, trials: &Result<Response, Failure>) -> &'static str {
        let deadline = self.plan.get("deadline");
        let start = Self::number(deadline.and_then(|d| d.get("start")));
        let last = Self::number(deadline.and_then(|d| d.get("last")));
        let height = Self::number(self.plan.get("at").and_then(|at| at.get("height")));
        let (Some(start), Some(last), Some(height)) = (start, last, height) else {
            return "unknown";
        };
        if height < start {
            return "registration upcoming";
        }
        if self
            .plan
            .get("draw")
            .is_some_and(|draw| draw.as_str().is_some())
        {
            return "draw released";
        }
        if height > last {
            return "ended without a draw at this height";
        }
        let live = trials
            .as_ref()
            .ok()
            .filter(|response| response.error.is_none())
            .and_then(|response| response.value.get("data")?.get("items")?.as_array())
            .map(|items| {
                items
                    .iter()
                    .any(|item| Self::number(item.get("start")) == Some(start))
            });
        match live {
            Some(true) => "awaiting draw release",
            Some(false) => "cancelled by a scheduled transition; no draw is released",
            None => "unknown (the live trial list is unavailable)",
        }
    }

    /// Plan 2: version, u32 scale, counted levels in registry order.
    fn levels(raw: &[u8]) -> Option<(u32, Vec<u8>)> {
        use nacre_codec::{Decode, Reader, VarU64};

        let mut reader = Reader::new(raw);
        (u16::decode(&mut reader).ok()? == 2).then_some(())?;
        let scale = u32::decode(&mut reader).ok()?;
        let count = usize::try_from(VarU64::decode(&mut reader).ok()?.0).ok()?;
        let levels = reader.take(count).ok()?.to_vec();
        (reader.remaining() == 0).then_some((scale, levels))
    }

    fn plan_levels(&self) -> Option<(u32, Vec<u8>)> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        let raw = URL_SAFE_NO_PAD
            .decode(self.plan.get("plan")?.as_str()?)
            .ok()?;
        Self::levels(&raw)
    }

    pub(super) fn render(
        &self,
        trials: Result<Response, Failure>,
        roster: Option<Result<Vec<Value>, Failure>>,
    ) -> String {
        let mut text = format!("Trial: {}\n", self.status(&trials));
        let start = Self::number(self.plan.get("deadline").and_then(|d| d.get("start")));
        let rows = Self::number(self.plan.get("rows"));
        let (Some(start), Some(rows)) = (start, rows) else {
            return text;
        };
        if self.plan.get("plan") == Some(&Value::Null) {
            let _ = writeln!(text, "Policy 0: {rows} stored rows, no Plan");
            return text;
        }
        let Some((scale, levels)) = self.plan_levels() else {
            text.push_str("Plan: undecodable\n");
            return text;
        };
        if scale == 0 {
            text.push_str("Generated answer credit: off\n");
        }
        if let Some(Ok(rows)) = &roster
            && let Some(rows) = self.rows(rows)
        {
            let mut shown = String::new();
            if Self::render_roster(&mut shown, &rows).is_some() {
                text.push_str(&shown);
                return text;
            }
        }
        let anchor = start.saturating_sub(1);
        // X = t + 24 for the least positive multiple t of 144 with X > A.
        let next = (anchor.saturating_sub(24) / 144 + 1)
            .checked_mul(144)
            .and_then(|t| t.checked_add(24));
        let _ = writeln!(
            text,
            "Plan: anchor {anchor}, start {start}, scale {scale}, rows {rows}, families {}, next update {}",
            levels.len(),
            next.map_or_else(|| "none".to_owned(), |next| next.to_string()),
        );
        // Levels follow registry order, disabled entries included.
        for (position, &level) in levels.iter().enumerate() {
            let factor = nacre_rules::outcome::FACTORS
                .get(usize::from(level))
                .copied()
                .unwrap_or_default();
            let _ = writeln!(text, "Family {position}: level {level}, factor {factor}");
        }
        if roster.is_some() {
            // Weights, generator versions, classes, quotas and caps need the
            // frozen roster rows of exam/plan-view.
            text.push_str("Frozen roster: unavailable\n");
        }
        text
    }
}

pub(super) struct MiningDisplay<'a> {
    status: &'a Value,
    at: &'a Value,
    payout: &'a Value,
    current: Option<&'a Value>,
}

impl MiningDisplay<'_> {
    pub(super) fn request(&self, cursor: Option<&str>) -> (OperationCodec, Vec<u8>) {
        let codec = OperationCodec::new(EXPOSURE).expect("mining exposure codec");
        let source = super::daemon::object([("at", self.at.clone())]);
        let mut fields = std::collections::BTreeMap::from([
            ("payout".into(), self.payout.clone()),
            ("source".into(), source),
        ]);
        if let Some(cursor) = cursor {
            fields.insert("cursor".into(), Value::String(cursor.into()));
            fields.insert("limit".into(), Value::Integer(PAGE_MAX as i64));
        }
        let body = codec
            .encode_request(&Value::Object(fields))
            .expect("checked mining selector");
        (codec, body)
    }

    fn current_row<'a>(&self, response: &'a Response) -> Option<&'a Value> {
        let grant = self.current?;
        self.rows(response)?
            .iter()
            .find(|row| row.get("grant") == Some(grant) && row.get("closed") == Some(&Value::Null))
    }

    fn rows<'a>(&self, response: &'a Response) -> Option<&'a [Value]> {
        let rows = response.value.get("data")?.get("items")?.as_array()?;
        (response.error.is_none() && rows.iter().all(|row| row.get("at") == Some(self.at)))
            .then_some(rows)
    }

    pub(super) fn continuation(
        &self,
        first: &Result<Response, Failure>,
    ) -> Option<(OperationCodec, Vec<u8>)> {
        let response = first.as_ref().ok()?;
        self.rows(response)?;
        if self.current.is_some() && self.current_row(response).is_none() {
            // Read at most one more page. Use its cursor to leave any
            // remaining history available for explicit pagination.
            Some(self.request(Some(Self::cursor(response)?)))
        } else {
            None
        }
    }

    fn cursor(response: &Response) -> Option<&str> {
        response.value.get("data")?.get("next_cursor")?.as_str()
    }

    pub(super) fn render(
        &self,
        first: Result<Response, Failure>,
        current: Option<Result<Response, Failure>>,
    ) -> String {
        let mut text = String::new();
        if first
            .as_ref()
            .is_ok_and(|response| self.rows(response).is_some())
        {
            let closed = [Some(&first), current.as_ref()]
                .into_iter()
                .flatten()
                .filter_map(|page| page.as_ref().ok())
                .filter_map(|response| self.rows(response))
                .flatten()
                .filter(|row| row.get("closed") != Some(&Value::Null))
                .cloned()
                .collect();
            text.push_str("Mining exposure\n");
            render_field(&mut text, Some("items"), &Value::Array(closed))
                .expect("checked mining exposure rows");
        }
        text.push_str(&self.render_summary(Some(first), current));
        text
    }

    pub(super) fn render_summary(
        &self,
        first: Option<Result<Response, Failure>>,
        current: Option<Result<Response, Failure>>,
    ) -> String {
        let mut text = String::new();
        if let Some(grant) = self.current.and_then(Value::as_str) {
            let height = self
                .at
                .get("height")
                .and_then(Value::as_str)
                .expect("checked height");
            let id = self
                .at
                .get("block_id")
                .and_then(Value::as_str)
                .expect("checked block ID");
            let checked = self
                .status
                .get("remaining_risk")
                .and_then(Value::as_str)
                .expect("checked current amount");
            let row = current
                .as_ref()
                .and_then(|page| self.checked_row(page))
                .or_else(|| first.as_ref().and_then(|page| self.checked_row(page)));
            let rollback = row
                .and_then(|row| row.get("rollback_risk")?.as_str())
                .unwrap_or("unavailable");
            writeln!(
                text,
                "Current grant {grant} at height {height}, block {id}, current amount {checked}, rollback risk {rollback}."
            )
            .expect("write to string");
        }
        if let Some(closed) = self.status.get("last_closed")
            && let Some(grant) = closed.get("grant").and_then(Value::as_str)
        {
            let returned = closed
                .get("returned")
                .and_then(Value::as_str)
                .expect("checked return");
            let lost = closed
                .get("lost")
                .and_then(Value::as_str)
                .expect("checked loss");
            let rollback = closed
                .get("rollback_risk")
                .and_then(Value::as_str)
                .expect("checked rollback risk");
            writeln!(text, "Last closed grant {grant}, returned {returned}, lost {lost}, rollback risk {rollback}.")
                .expect("write to string");
        }
        let latest = [current.as_ref(), first.as_ref()]
            .into_iter()
            .flatten()
            .filter_map(|page| page.as_ref().ok())
            .find(|response| self.rows(response).is_some());
        if let Some(cursor) = latest.and_then(Self::cursor) {
            let escaped: String = cursor.chars().flat_map(char::escape_debug).collect();
            writeln!(text, "Mining exposure continuation cursor: {escaped}")
                .expect("write to string");
        }
        for page in [first, current].into_iter().flatten() {
            match page {
                Ok(response) => {
                    let code = match response.error {
                        Some(code) => code,
                        None if self.rows(&response).is_none() => Code::Unavailable,
                        None => continue,
                    };
                    writeln!(text, "Mining exposure unavailable ({}).", code.as_str())
                        .expect("write to string");
                    if response.error.is_some()
                        && let (_, hint) = response.error_text(code)
                        && !hint.is_empty()
                    {
                        writeln!(text, "{hint}").expect("write to string");
                    }
                }
                Err(failure) => {
                    let code = failure.details().1;
                    writeln!(text, "Mining exposure unavailable ({}).", code.as_str())
                        .expect("write to string");
                    #[cfg(unix)]
                    if let Some(reason) = failure.reason() {
                        writeln!(text, "{}", reason.text().1).expect("write to string");
                    }
                }
            }
        }
        text
    }

    fn checked_row<'a>(&self, page: &'a Result<Response, Failure>) -> Option<&'a Value> {
        self.current_row(page.as_ref().ok()?)
    }
}

pub(super) fn human_result(data: &Value) -> io::Result<String> {
    let mut output = String::new();
    if let Some(fields) = data.as_object().filter(|fields| !fields.is_empty()) {
        for (key, value) in fields {
            render_field(&mut output, Some(key), value)?;
        }
    } else {
        render_field(&mut output, None, data)?;
    }
    Ok(output)
}

pub(super) fn human_status(data: &Value) -> io::Result<String> {
    let Some(fields) = data.as_object() else {
        return human_result(data);
    };
    let mut output = String::new();
    for (key, value) in fields {
        if key == "genesis"
            && let Some(genesis) = value.as_str()
        {
            writeln!(output, "Genesis: {genesis}").expect("write to string");
        } else {
            render_field(&mut output, Some(key), value)?;
        }
    }
    Ok(output)
}

fn render_field(output: &mut String, label: Option<&str>, value: &Value) -> io::Result<()> {
    if let Some(label) = label {
        let label = match label {
            "work_account" => "Local job ID — never send money here",
            "training_account" => "Training account",
            other => other,
        };
        write!(output, "{label}: ").expect("write to string");
    }
    let mut bytes = Vec::new();
    write_value(&mut bytes, value, 0)?;
    let value = String::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidData)?;
    // JSON escapes C0 controls. Debug escaping also makes C1 controls and
    // invisible Unicode formatting characters visible in terminal output.
    for ch in value.chars() {
        if matches!(ch, '\\' | '"' | '\'') {
            output.push(ch);
        } else {
            output.extend(ch.escape_debug());
        }
    }
    output.push('\n');
    Ok(())
}

#[cfg(all(test, unix))]
pub(super) mod tests;
