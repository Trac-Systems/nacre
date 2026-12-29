//! Follow bounded ancestry pages from a locally approved header feed.

use std::io;

use nacre_codec::{Decode, Hash, HashContext, Reader, VarU64, h};
use nacre_order::{BlockHeader, BlockVersion, HeaderEnvelope, OrderParameters, node::At};
use nacre_rules::Genesis;

use crate::{failure::Failure, status::local_genesis};

use super::{
    admit::{Check, Identity, Policy},
    branch,
    codec::{Value, decode_document},
    jobs::{Allowance, progress_value},
    launch_job::LaunchJobs,
    manifest::schema::Code,
    owners::header_len,
    private,
    registry::Start,
    roots::Root,
    sampler::Sampler,
    stop::Stop,
    units::WorkHeight,
};

const DIRECTORY: &str = "light";
const TRUST: &str = "trust.json";
const PAGE_HEADERS: u64 = 128;

#[derive(Eq, PartialEq)]
struct Trust {
    source: String,
    at: At,
}

#[derive(Clone, Copy)]
pub(super) struct Tip {
    pub(super) at: At,
    pub(super) claimed_work: u128,
    pub(super) improvements: u64,
}

pub(super) struct Light {
    pub(super) data: Root,
    definition: Genesis,
    table: OrderParameters,
    page_bytes: u64,
    pub(super) genesis: Tip,
    linked: Tip,
    pub(super) selected: Tip,
    trust: Option<Trust>,
    trust_lost: bool,
    rejected_page: bool,
    pub(super) sampler: Option<Sampler>,
    pub(super) stop: Stop,
}

impl Light {
    pub(super) fn open(data: &Root, sampler: bool) -> Result<Self, Failure> {
        let (definition, parameters) = local_genesis(data)?;
        let at = At {
            network: definition.network.id(),
            fork: 0,
            height: 0,
            block_id: definition.hash(),
        };
        let genesis = Tip {
            at,
            claimed_work: 0,
            improvements: 0,
        };
        let page_bytes = (36 + PAGE_HEADERS * BlockHeader::MAX_ENCODED_LEN as u64).min(
            u64::try_from(parameters.value(6, "ObjectLimit").ok_or(Code::Unverified)?)
                .map_err(|_| Code::Unverified)?,
        );
        let table = OrderParameters::from_checked(&parameters).map_err(|_| Code::Unverified)?;
        let input = if sampler {
            None
        } else {
            directory(data).map_err(Failure::input_io)?
        };
        let trust = trust(input.as_ref(), at)?;
        let mut light = Self {
            data: data.clone(),
            definition,
            table,
            page_bytes,
            genesis,
            linked: genesis,
            selected: genesis,
            trust,
            trust_lost: false,
            rejected_page: false,
            sampler: sampler.then(|| Sampler::open(data, at)),
            stop: Stop::new(),
        };
        light.follow(input.as_ref());
        Ok(light)
    }

    pub(super) fn refresh(&mut self) {
        if self.trust_lost || self.stop.check_open().is_err() {
            return;
        }
        let input = directory(&self.data).map_err(Failure::input_io);
        match input.and_then(|input| Ok((trust(input.as_ref(), self.genesis.at)?, input))) {
            Ok((trust, input)) if trust == self.trust => self.follow(input.as_ref()),
            _ => {
                self.trust_lost = true;
                self.selected = self.genesis;
            }
        }
    }

    fn follow(&mut self, input: Option<&Root>) {
        let Some((directory, height)) = input.zip(self.linked.at.height.checked_add(1)) else {
            return;
        };
        let file = format!("{height:020}.nbe");
        match private::read(directory, &file, self.page_bytes) {
            Ok(raw) => self.rejected_page = self.apply_page(&raw).is_err(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => self.rejected_page = true,
        }
    }

    fn apply_page(&mut self, raw: &[u8]) -> Result<(), Code> {
        let bad = Code::Unverified;
        let mut reader = Reader::new(raw);
        let expected = if self.table.is_founding() {
            BlockVersion::Founding
        } else {
            BlockVersion::Prepared
        };
        let version = u16::decode(&mut reader).map_err(|_| bad)?;
        let ancestor = Hash::decode(&mut reader).map_err(|_| bad)?;
        let count = VarU64::decode(&mut reader).map_err(|_| bad)?.0;
        if version != expected as u16
            || ancestor != self.linked.at.block_id
            || !(1..=PAGE_HEADERS).contains(&count)
        {
            return Err(bad);
        }

        // Publish only after every link on the page checks. A configured
        // point may select its exact prefix even if the page extends past it.
        let mut linked = self.linked;
        let mut selected = self.selected;
        for _ in 0..count {
            let len = header_len(reader.remaining_bytes()).map_err(|_| bad)?;
            let raw = reader.take(len).map_err(|_| bad)?;
            let envelope = if expected == BlockVersion::Founding {
                HeaderEnvelope::decode_bounded(raw, &self.table)
            } else {
                BlockHeader::decode_with(raw, &self.table)
                    .map(|header| HeaderEnvelope::new(expected, header))
            }
            .map_err(|_| bad)?;
            let header = envelope.fields();
            let previous = linked.at;
            if header.genesis != self.genesis.at.block_id
                || header.network != previous.network
                || header.fork != previous.fork
                || header.parent != previous.block_id
                || previous.height.checked_add(1) != Some(header.height)
                || header.rules != self.definition.rules
                || header.parameters != self.definition.parameters
                || header.pool != self.definition.pool
                || header.guards != self.definition.guards
            {
                return Err(bad);
            }
            linked = Tip {
                at: At {
                    height: header.height,
                    block_id: h(HashContext::BlockHeader, raw),
                    ..previous
                },
                claimed_work: linked.claimed_work + u128::from(header.work),
                improvements: header.improvements,
            };
            if let Some(trust) = &self.trust
                && trust.at.height == linked.at.height
            {
                if trust.at != linked.at {
                    return Err(bad);
                }
                selected = linked;
            }
        }
        if reader.remaining() != 0 {
            return Err(bad);
        }
        self.linked = linked;
        self.selected = selected;
        Ok(())
    }

    /// The obligation store an interrupted full node left on this root. Stop
    /// decides from it (spec 13 §6) and status reports it (spec 13 §1.1). Light
    /// has no checked branch on which to settle these duties.
    pub(super) fn duties(&self) -> Result<Option<super::obligations::Obligations>, Code> {
        super::obligations::Obligations::open_existing(&self.data)
    }

    pub(super) fn trust_status(&self) -> String {
        if self.trust_lost {
            return "The light trust policy changed or became unreadable. Restart to authenticate a boundary.".into();
        }
        match &self.trust {
            Some(trust) if trust.at == self.selected.at => format!(
                "Selected tip pinned by {} at height {}. Settlement and work claims depend on that source.",
                trust.source, trust.at.height
            ),
            Some(trust) => format!(
                "Waiting for linked headers to the tip pinned by {} at height {}. Selection stays at genesis.",
                trust.source, trust.at.height
            ),
            None => "Genesis is the only selected point. Configure a named source and exact tip to select later headers.".into(),
        }
    }

    pub(super) fn warning(&self) -> String {
        use std::fmt::Write as _;

        let mut warning = if self.linked.at.height == 0 {
            "Header linking only. Puzzle, retarget, transition and score checks are disabled."
                .into()
        } else {
            format!(
                "Puzzle, retarget, transition and score checks skipped at heights 1 through {}.",
                self.linked.at.height
            )
        };
        if self.linked.at.height > self.selected.at.height {
            let id = blake3::Hash::from_bytes(self.linked.at.block_id);
            let _ = write!(
                warning,
                " Linked tip {} at height {} is outside the selected trust boundary.",
                id, self.linked.at.height
            );
        }
        if self.rejected_page {
            let _ = write!(warning, " The next header page was rejected.");
        }
        warning
    }
}

fn directory(data: &Root) -> io::Result<Option<Root>> {
    match data.open_dir(DIRECTORY) {
        Ok(dir) => {
            private::check_private_dir(&dir)?;
            Ok(Some(dir))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn trust(directory: Option<&Root>, genesis: At) -> Result<Option<Trust>, Failure> {
    let Some(directory) = directory else {
        return Ok(None);
    };
    let raw = match private::read(directory, TRUST, 8192) {
        Ok(raw) => raw,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Failure::input_io(error)),
    };
    let value = decode_document(&raw, "{version:U,source:Label,genesis:H,at:At}")
        .map_err(|_| Code::Unverified)?;
    if value.get("version") != Some(&Value::Integer(1)) {
        return Err(Code::Unverified.into());
    }
    let source = value
        .get("source")
        .and_then(Value::as_str)
        .ok_or(Code::Unverified)?;
    let at = branch::at(value.get("at").ok_or(Code::Unverified)?)?;
    let genesis_id = blake3::Hash::from_bytes(genesis.block_id).to_hex();
    if value.get("genesis").and_then(Value::as_str) != Some(genesis_id.as_str())
        || (at.network, at.fork) != (genesis.network, genesis.fork)
        || (at.height == 0 && at != genesis)
    {
        return Err(Code::WrongBranch.into());
    }
    Ok(Some(Trust {
        source: source.into(),
        at,
    }))
}

#[derive(PartialEq, Eq)]
pub(super) enum Intent {
    Status,
    Principal(String),
    Job { principal: String, id: Hash },
    Stop,
}

impl Policy for Light {
    type Intent = Intent;
    type HumanReview = ();

    fn height(&self) -> Result<WorkHeight, Code> {
        Ok(WorkHeight::new(self.genesis.at.height))
    }

    fn approval_point(&self) -> Result<At, Code> {
        Ok(self.genesis.at)
    }

    fn check_open(&self) -> Result<(), Code> {
        self.stop.check_open()
    }

    fn local_control(&self, check: &Check<'_, (), Intent>) -> Result<Option<Intent>, Code> {
        Ok(
            (check.operation == "node/stop" && matches!(check.identity, Identity::Scoped { .. }))
                .then_some(Intent::Stop),
        )
    }

    fn read(&self, check: &Check<'_, (), Intent>) -> Result<Intent, Code> {
        let Identity::Scoped { invoking, .. } = check.identity else {
            return Err(Code::PermissionDenied);
        };
        match check.operation {
            "node/status" | "node/start-info" => Ok(Intent::Status),
            "node/principal" => Ok(Intent::Principal(invoking.principal.to_owned())),
            "verify/block" | super::item_disputes::VERIFY => Err(Code::Unverified),
            "jobs/status" => {
                let id = check
                    .input
                    .get("job_id")
                    .and_then(Value::as_str)
                    .ok_or(Code::InvalidArgument)?;
                let id = *blake3::Hash::from_hex(id)
                    .map_err(|_| Code::InvalidArgument)?
                    .as_bytes();
                Ok(Intent::Job {
                    principal: invoking.principal.to_owned(),
                    id,
                })
            }
            _ => Err(Code::Unsupported),
        }
    }

    fn read_live(&self, check: &Check<'_, (), Intent>, intent: &Intent) -> Result<(), Code> {
        (self.read(check)? == *intent)
            .then_some(())
            .ok_or(Code::PermissionDenied)
    }
}

pub(super) fn stop(call: Start<'_>) -> Result<Value, Code> {
    let (light, Intent::Stop, control) = call.into_control::<Light>()? else {
        return Err(Code::Internal);
    };
    // Light has the data writer lock, but no checked branch on which to settle duties.
    if let Some(store) = light.duties()?
        && store.has_pending()
    {
        *control.deadline = store.nearest().map(super::trials::deadline_value);
        return Err(Code::Busy);
    }
    control
        .journal
        .flush()
        .map_err(super::spend::journal_error)?;
    Ok(light.stop.accept())
}

pub(in crate::local) fn job_status(call: Start<'_>) -> Result<Value, Code> {
    let (light, Intent::Job { principal, id }, _) = call.into_parts::<Light>()? else {
        return Err(Code::Internal);
    };
    let progress = LaunchJobs::open(&light.data)?
        .ok_or(Code::NotFound)?
        .progress(*id, principal, &mut Allowance::measure()?)?;
    let at = progress.at.unwrap_or(light.genesis.at);
    if at != light.genesis.at && at != light.selected.at {
        return Err(Code::WrongBranch);
    }
    Ok(progress_value(
        (*id, Some("node/start")),
        at,
        progress.state,
        progress.done,
        1,
        Value::Null,
        progress.error,
    ))
}

#[cfg(test)]
#[path = "../../tests/support/light.rs"]
mod fixture;

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use nacre_crypto::Net;
    use serde_json::json;

    use super::*;
    use crate::local::{
        admit::{Admission, Hosting},
        auth::{Auth, Peer},
        codec::OperationCodec,
        connection, daemon,
        fixture_daemon::fixture::TempTree,
        founding_home,
        journal::Journal,
        status,
    };

    /// A new owner-only directory: 0700 on Unix, a private child on Windows.
    fn private_dir(path: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut fs::DirBuilder::new(), 0o700)
            .create(path)
            .unwrap();
        #[cfg(windows)]
        {
            use nacre_host::windows::files::{Directory, Name};

            let name = Name::native(path.file_name().unwrap()).unwrap();
            Directory::open(path.parent().unwrap())
                .unwrap()
                .create_private_child(&name)
                .unwrap();
        }
    }

    #[test]
    fn founding_followers_open_and_link_versioned_headers() {
        use nacre_codec::{Encode, Network};
        use nacre_model::Profile;

        let tree = TempTree::new();
        let inputs = tree.0.join(crate::status::INITIAL_INPUTS);
        private_dir(&inputs);
        let bundle = founding_home::write_founding_definition(
            &inputs,
            Network::Mainnet,
            Profile::Nacre,
            private_dir,
        );
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let genesis = bundle.genesis;
        // The test-only production founding on the synthetic policy 3 catalog.
        assert_eq!(
            genesis.pool,
            founding_home::text_catalog::text_catalog().pool
        );
        assert_eq!(
            blake3::Hash::from_bytes(genesis.hash()).to_hex().as_str(),
            "f21bf9334c03743168cab0beb886699de6cfca64e715392104d71f3f4cd794cd"
        );
        for sampler in [false, true] {
            let light = Light::open(&data, sampler).unwrap();
            assert_eq!(light.selected.at.block_id, genesis.hash());
            assert_eq!(light.selected.at.height, 0);
            assert_eq!(light.sampler.is_some(), sampler);
        }

        let input = tree.0.join(DIRECTORY);
        private_dir(&input);
        let one = fixture::header(&genesis, genesis.hash(), 1);
        let two = fixture::header(&genesis, one.founding_id(), 2);
        fixture::write(
            &input.join(TRUST),
            fixture::policy(&genesis, 2, two.founding_id())
                .to_string()
                .as_bytes(),
        );
        let next = input.join("00000000000000000001.nbe");
        let mut light = Light::open(&data, false).unwrap();
        let mut page = 8_u16.encode_to_vec();
        genesis.hash().encode(&mut page);
        VarU64(2).encode(&mut page);
        for bad in [
            fixture::page(genesis.hash(), &[one.clone(), two.clone()]),
            [page.as_slice(), &one.founding_bytes(), &two.encode_to_vec()].concat(),
        ] {
            fixture::write(&next, &bad);
            light.refresh();
            assert!(light.rejected_page);
            assert_eq!(light.linked.at.height, 0);
        }
        page.extend(one.founding_bytes());
        page.extend(two.founding_bytes());
        fixture::write(&next, &page);
        light.refresh();
        assert!(!light.rejected_page);
        assert_eq!(light.linked.at.block_id, two.founding_id());
        assert_eq!(light.selected.at, light.linked.at);
        assert_eq!(light.selected.claimed_work, 2 * u128::from(u64::MAX));
    }

    #[test]
    fn light_boundary_checks_pages_and_keeps_verified_work_empty() {
        let tree = TempTree::new();
        let data = Root::approve_data(tree.0.to_str().unwrap()).unwrap();
        let genesis = fixture::genesis(&tree.0);
        let options = |check| {
            let mut fields = daemon::object([("kind", Value::String("light".into()))]);
            if let Some(check) = check {
                let Value::Object(ref mut fields) = fields else {
                    unreachable!()
                };
                fields.insert("check".into(), Value::String(check));
            }
            daemon::Options::from_fields(&fields)
        };
        assert_eq!(options(None).unwrap().check_label(), "none");
        for check in ["sample", "all", "none"] {
            assert_eq!(
                options(Some(check.into())).err(),
                Some(Code::InvalidArgument)
            );
        }
        let input = tree.0.join(DIRECTORY);
        private_dir(&input);
        let one = fixture::header(&genesis, genesis.hash(), 1);
        let two = fixture::header(&genesis, one.id(), 2);
        let policy = fixture::policy(&genesis, 1, one.id());
        let policy_file = input.join(TRUST);
        fixture::write(&policy_file, policy.to_string().as_bytes());
        let mut light = Light::open(&data, false).unwrap();
        assert_eq!(light.selected.at.height, 0);

        let next = input.join("00000000000000000001.nbe");
        for bad in [
            BlockHeader {
                parent: [11; 32],
                ..two.clone()
            },
            BlockHeader {
                height: 3,
                ..two.clone()
            },
            BlockHeader {
                network: 1,
                ..two.clone()
            },
            BlockHeader {
                fork: 1,
                ..two.clone()
            },
            BlockHeader {
                genesis: [11; 32],
                ..two.clone()
            },
            BlockHeader {
                rules: [11; 32],
                ..two.clone()
            },
        ] {
            fixture::write(&next, &fixture::page(genesis.hash(), &[one.clone(), bad]));
            light.refresh();
            assert!(light.rejected_page);
            assert_eq!(light.linked.at.height, 0);
            assert_eq!(light.selected.at.height, 0);
        }
        let page = fixture::page(genesis.hash(), &[one.clone(), two.clone()]);
        for bad in [
            fixture::page([11; 32], std::slice::from_ref(&one)),
            fixture::page(genesis.hash(), &[]),
            [page.as_slice(), &[0]].concat(),
            page[..page.len() - 1].to_vec(),
            fixture::page(
                genesis.hash(),
                &[BlockHeader {
                    nonce: 1,
                    ..one.clone()
                }],
            ),
        ] {
            fixture::write(&next, &bad);
            light.refresh();
            assert!(light.rejected_page);
            assert_eq!(light.linked.at.height, 0);
        }

        fixture::write(&next, &page);
        light.refresh();
        assert!(!light.rejected_page);
        assert_eq!(light.selected.at.block_id, one.id());
        assert_eq!(light.linked.at.block_id, two.id());
        let codec = OperationCodec::new("node/status").unwrap();
        let raw = codec.encode_result(&status::follower(&light)).unwrap();
        let reply: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        let result = &reply["data"];
        assert_eq!(result["kind"], "light");
        assert_eq!(result["check"], "none");
        assert_eq!(result["head"]["height"], "1");
        assert_eq!(result["verified"]["height"], "0");
        assert_eq!(result["finalized"], result["verified"]);
        assert_eq!(result["claimed_work"], u64::MAX.to_string());
        assert!(result["verified_work"].is_null());
        assert_eq!(result["work"]["mode"], "skipped");
        assert!(
            result["work"]["trust"]
                .as_str()
                .unwrap()
                .contains("local-operator")
        );
        assert!(
            result["warning"]
                .as_str()
                .unwrap()
                .contains("height 2 is outside")
        );

        fs::remove_file(&policy_file).unwrap();
        light.refresh();
        assert!(light.trust_lost);
        assert_eq!(light.selected.at.height, 0);
        let without_trust = Light::open(&data, false).unwrap();
        assert_eq!(without_trust.linked.at.block_id, two.id());
        assert_eq!(without_trust.selected.at.height, 0);
    }

    #[tokio::test]
    async fn light_boundary_serves_scoped_status_over_a_local_connection() {
        follower_serves_scoped_status(false).await;
    }

    #[tokio::test]
    async fn three_archives_serves_pending_status_over_a_local_connection() {
        follower_serves_scoped_status(true).await;
    }

    async fn follower_serves_scoped_status(sampler: bool) {
        let tree = TempTree::new();
        let data = tree.0.join("data");
        let config = tree.0.join("config");
        for dir in [&data, &config] {
            private_dir(dir);
        }
        let genesis = fixture::genesis(&data);
        let network = genesis.network.id();
        if sampler {
            let directory = data.join("sampler");
            private_dir(&directory);
            let pin = fixture::policy(&genesis, 1, [12; 32]);
            let archives = ["a", "b", "c"].map(|operator| {
                json!({"operator":operator,"minimum":"all","directory":tree.0.join(operator)})
            });
            let profile = json!({
                "version":1,"genesis":pin["genesis"],"split":null,"at":pin["at"],"sources":archives
            });
            fixture::write(
                &directory.join("profile.json"),
                profile.to_string().as_bytes(),
            );
        }
        let operations = [
            "chain/head",
            "node/start-info",
            "node/status",
            "node/stop",
            "verify/block",
        ];
        let scope = json!({"principal":"operator","client":"cli","network":network,
                           "fork":0,"operations":operations});
        fixture::write(
            &config.join("grants.json"),
            json!({"version":1,"grants":[scope]}).to_string().as_bytes(),
        );
        let data = Root::approve_data(data.to_str().unwrap()).unwrap();
        let auth = Auth::start(
            &data,
            Root::test_approved(&config),
            Net::new(network, 0).unwrap(),
        )
        .unwrap();
        let admission = Admission::new(
            auth,
            Journal::open(&data).unwrap(),
            Light::open(&data, sampler).unwrap(),
            Hosting::Standalone,
        );

        async fn request(
            admission: &Admission<Light>,
            path: &str,
            credential: &str,
            body: &str,
        ) -> serde_json::Value {
            #[cfg(unix)]
            let (reply, ()) = {
                let (client, server) = tokio::net::UnixStream::pair().unwrap();
                let peer = Peer::from_host_unix(&server).unwrap();
                tokio::join!(
                    connection::exchange(client, path, credential, body.as_bytes()),
                    connection::serve_one(admission, server, "localhost", Some(peer)),
                )
            };
            // The Windows host pipe's peer over an in-memory stream.
            #[cfg(windows)]
            let (reply, ()) = {
                let (client, server) = tokio::io::duplex(1 << 16);
                let peer = Peer::test_host();
                tokio::join!(
                    connection::exchange_at(client, "localhost", path, credential, body.as_bytes()),
                    connection::serve_one(admission, server, "localhost", Some(peer)),
                )
            };
            serde_json::from_slice(&reply.unwrap().body).unwrap()
        }

        let mut attach = scope;
        attach["seconds"] = json!(60);
        let bootstrap = Auth::read_bootstrap(&data).unwrap();
        let attached = request(
            &admission,
            "/v1/auth/attach",
            &bootstrap,
            &attach.to_string(),
        )
        .await;
        let handle = attached["data"]["handle"].as_str().expect("scoped handle");
        let status = request(&admission, "/v1/node/status", handle, "{}").await;
        if sampler {
            assert_eq!(status["data"]["check"], "paths");
            assert_eq!(status["data"]["head"]["height"], "1");
            assert_eq!(status["data"]["verified"]["height"], "0");
            assert_eq!(status["data"]["finalized"]["height"], "0");
            for (row, operator) in status["data"]["sources"]
                .as_array()
                .unwrap()
                .iter()
                .zip(["a", "b", "c"])
            {
                assert_eq!(row["identity"], operator);
                assert_eq!(row["error"], "missing-data");
                assert!(row["response"].is_null());
            }
            assert_eq!(status["data"]["sources"].as_array().unwrap().len(), 3);
        } else {
            assert_eq!(status["data"]["check"], "none");
            assert_eq!(status["data"]["head"]["height"], "0");
        }
        assert!(status["data"]["verified_work"].is_null());
        assert_eq!(
            crate::status::without_live_resources(
                &request(&admission, "/v1/node/start-info", handle, "{}").await
            ),
            crate::status::without_live_resources(&status)
        );
        assert_eq!(
            request(&admission, "/v1/chain/head", handle, "{}").await["error"]["code"],
            "unsupported"
        );
        assert_eq!(
            request(
                &admission,
                "/v1/verify/block",
                handle,
                r#"{"source":{"head":true}}"#
            )
            .await["error"]["code"],
            "unverified"
        );
        assert_eq!(
            request(&admission, "/v1/node/stop", handle, "{}").await["data"]["accepted"],
            true
        );
    }
}
