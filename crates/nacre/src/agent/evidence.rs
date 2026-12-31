//! Private request and reply recovery for public-provenance batch jobs.

use std::{
    io,
    time::{Duration, Instant},
};

use nacre_codec::Hash;

use super::{
    Error, MAX_BYTES, Result, client, decode,
    policy::{Job, Role},
    private, request_binding,
    scheduler::{Evidence, Outcome, Scheduler},
};
use crate::local::roots::Root;

const DIRECTORY: &str = "agent-evidence-v1";
const HEADER: usize = 64;

pub(super) struct Capture<'a> {
    scheduler: &'a Scheduler<'a>,
    path: String,
    dir: Option<Root>,
    step: usize,
    binding: Hash,
    origin: Hash,
}

impl<'a> Capture<'a> {
    pub(super) fn open(
        scheduler: &'a Scheduler<'a>,
        job: &Job,
        origin: Hash,
        binding: Hash,
    ) -> Result<Self> {
        let mut name = blake3::Hasher::new_derive_key("nacre/local/agent-evidence-run/v1");
        name.update(&origin);
        name.update(job.run.as_bytes());
        let mut capture = Self {
            scheduler,
            path: format!("{DIRECTORY}/{}", name.finalize().to_hex()),
            dir: None,
            step: job.step,
            binding,
            origin,
        };
        if let Some(dir) = capture.open_dir()?
            && capture.has_request(&dir, job)?
        {
            capture.dir = Some(dir);
        }
        Ok(capture)
    }

    fn open_dir(&self) -> Result<Option<Root>> {
        match self.scheduler.0.open_dir(&self.path) {
            Ok(dir) => {
                private::check_private_dir(&dir)?;
                Ok(Some(dir))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn request_name(&self) -> String {
        format!("request-{}", self.step)
    }

    fn has_request(&self, dir: &Root, job: &Job) -> Result<bool> {
        let saved = match private::read(dir, &self.request_name(), MAX_BYTES) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let saved: Job = decode(&saved).map_err(|_| Error::Provenance)?;
        let payload = client::payload(&saved).map_err(|_| Error::Provenance)?;
        if saved.run != job.run
            || saved.step != self.step
            || request_binding(&saved, &payload) != self.binding
        {
            return Err(Error::Provenance);
        }
        Ok(true)
    }

    /// Publish the original request after admission and before transport.
    pub(super) fn publish_request(&mut self, job: &Job, input: &[u8]) -> Result<()> {
        if self.dir.is_some() {
            return Ok(());
        }
        let dir = self.scheduler.write_scratch(|mut space| {
            let dir = match self.open_dir()? {
                Some(dir) => dir,
                None => {
                    space.charge_file(1)?;
                    let dir = self.scheduler.0.create_dir(&self.path)?;
                    private::check_private_dir(&dir)?;
                    dir
                }
            };
            if !self.has_request(&dir, job)? {
                space.charge_file(input.len())?;
                private::publish_new_durable(&dir, &self.request_name(), input)?;
            }
            Ok(dir)
        })?;
        self.dir = Some(dir);
        Ok(())
    }

    fn name(&self) -> String {
        format!("reply-{}", self.step)
    }

    fn read(&self, job: &Job) -> Result<Option<(String, client::Delivery)>> {
        let Some(dir) = &self.dir else {
            return Ok(None);
        };
        let raw = match private::read(dir, &self.name(), MAX_BYTES + HEADER as u64) {
            Ok(raw) => raw,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        if raw.get(..32) != Some(&self.binding) {
            return Err(Error::Provenance);
        }
        let key = raw
            .get(32..HEADER)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .filter(|text| text.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .ok_or(Error::Provenance)?
            .to_owned();
        let response = std::str::from_utf8(raw.get(HEADER..).ok_or(Error::Provenance)?)
            .map_err(|_| Error::Provenance)?;
        Ok(Some((key, client::checked_saved_reply(job, response)?)))
    }

    /// A reply can have been written before or after its outcome was sealed.
    /// Only the independent completion can stand in for transport entirely.
    pub(super) fn completed(&self, job: &Job, role: Role, input: Hash) -> Result<Option<String>> {
        let Some((_, delivery)) = self.read(job)? else {
            return Ok(None);
        };
        let Outcome::Completed {
            id,
            output: Some(output),
        } = &delivery.outcome
        else {
            return Err(Error::Provenance);
        };
        let evidence = [Evidence {
            step: job.step,
            id,
            input,
            output: *output,
        }];
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(job.timeout_seconds))
            .ok_or(Error::Capacity)?;
        let result = self.scheduler.settle(|state| {
            state.verify_evidence(
                &job.run,
                role,
                &job.chat.model,
                self.origin,
                &evidence,
                deadline,
            )
        });
        match result {
            Ok(()) => Ok(delivery.response),
            Err(Error::Provenance) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The saved reply, with the key of the attempt it answered.
    pub(super) fn saved(&self, job: &Job) -> Result<Option<(String, client::Delivery)>> {
        self.read(job)
    }

    /// Resume the same unresolved attempt after reserving its original key.
    pub(super) fn pending(&self, job: &Job, key: &str) -> Result<Option<client::Delivery>> {
        match self.read(job)? {
            None => Ok(None),
            Some((saved, delivery)) if saved == key => Ok(Some(delivery)),
            Some(_) => Err(Error::Provenance),
        }
    }

    pub(super) fn retain(&self, key: &str, delivery: &client::Delivery) -> Result<()> {
        let Some(reply) = &delivery.response else {
            return Ok(());
        };
        if !matches!(
            delivery.outcome,
            Outcome::Completed {
                output: Some(_),
                ..
            }
        ) || key.len() != 32
        {
            return Err(Error::Provenance);
        }
        let dir = self.dir.as_ref().ok_or(Error::Storage)?;
        self.scheduler.write_scratch(|mut space| {
            space.charge_file(HEADER + reply.len())?;
            let mut raw = Vec::with_capacity(HEADER + reply.len());
            raw.extend(self.binding);
            raw.extend(key.as_bytes());
            raw.extend(reply.as_bytes());
            private::publish_new_durable(dir, &self.name(), &raw)?;
            Ok(())
        })
    }
}
