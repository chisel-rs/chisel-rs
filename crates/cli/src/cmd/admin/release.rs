//! `chisel admin release` (decision 0021 §4 and §8, crs-rdqf.13): the admin's release desk,
//! a model directory and a release archive, offline. `plan`, `build`, `sign`, `show`, `prove`
//! and `list` run here for the CLI and for the control socket alike ([`Desk::run`]).
//!
//! The model and the archive are read from disk at every operation, so an edit to either, or
//! a release another admin added, is seen at once; nothing is cached. Signing goes through the
//! [`Signer`] seam only, after the signer's own recompile; no line carries key material. A
//! node's part travels as hex in chunks of [`MAX_TEXT`] characters, which the safe-text path
//! every line takes leaves as they are.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chisel_core::duration::parse_duration;
use chisel_core::fleet::model::Model;
use chisel_core::fleet::push::Signer;
use chisel_core::fleet::releases::{self, Archive, Error, Options, Record, Summary};
use serde_json::{Value, json};

use super::ops::{MAX_TEXT, Reply, Request, Status};

/// The model and archive releases are made from, and the key that signs them.
pub struct Desk {
    model: PathBuf,
    archive: Archive,
    signer: Option<Arc<dyn Signer>>,
    domain: Option<String>,
}

impl Desk {
    /// The desk over the model at `model` and the archive in `archive`; it cannot sign until
    /// given a signer and a domain.
    pub fn new(model: impl AsRef<Path>, archive: impl AsRef<Path>) -> Desk {
        Desk {
            model: model.as_ref().to_owned(),
            archive: Archive::open(archive),
            signer: None,
            domain: None,
        }
    }

    /// The key that signs, behind its seam.
    pub fn signer(mut self, signer: Arc<dyn Signer>) -> Desk {
        self.signer = Some(signer);
        self
    }

    /// The extension domain: release headers are signed in its namespace.
    pub fn domain(mut self, domain: impl Into<String>) -> Desk {
        self.domain = Some(domain.into());
        self
    }

    /// Runs a release request; `None` for any other request.
    pub async fn run(&self, request: &Request) -> Option<Result<Value, Error>> {
        Some(match request {
            Request::ReleasePlan { signers } => self.plan(signers),
            Request::ReleaseBuild {
                max_changed,
                signers,
                valid_for,
            } => self.build(*max_changed, signers, valid_for.as_deref()),
            Request::ReleaseSign {
                release,
                max_changed,
            } => self.sign(*release, *max_changed).await,
            Request::ReleaseShow { release, node } => self.show(*release, node.as_deref()),
            Request::ReleaseProve { release, node } => self.prove(*release, node),
            Request::ReleaseList {} => self.list(),
            _ => return None,
        })
    }

    /// The model as it is on disk now.
    fn model(&self) -> Result<Model, Error> {
        Model::load(&self.model).map_err(|e| Error::Invalid(format!("the model: {e}")))
    }

    /// The signers a release plans: those named, or the desk's own key.
    fn planned(&self, named: &[String]) -> Result<Vec<String>, Error> {
        if !named.is_empty() {
            return Ok(named.to_vec());
        }
        let own = self.signer.as_ref().and_then(|s| s.fingerprint());
        own.map(|key| vec![key]).ok_or_else(|| {
            Error::Invalid("name the release's signers with --signer, or give --key".into())
        })
    }

    /// The release a build would make now, on the archive's base.
    fn draft(
        &self,
        model: &Model,
        max_changed: usize,
        signers: &[String],
        valid_for: Option<&str>,
    ) -> Result<Record, Error> {
        let base = self.archive.base()?;
        let mut options = Options::now(max_changed, self.planned(signers)?);
        if let Some(text) = valid_for {
            let valid = parse_duration(text)
                .map_err(|e| Error::Invalid(format!("--valid-for {text:?}: {e}")))?;
            options = options.valid_for(valid)?;
        }
        releases::build(model, base.as_ref(), self.archive.next()?, &options)
    }

    fn plan(&self, signers: &[String]) -> Result<Value, Error> {
        let model = self.model()?;
        let record = self.draft(&model, usize::MAX, signers, None)?;
        Ok(described(&record, &record.summary(&model)))
    }

    fn build(
        &self,
        max_changed: usize,
        signers: &[String],
        valid_for: Option<&str>,
    ) -> Result<Value, Error> {
        let model = self.model()?;
        // The base and the next number are read under the lock, so two builds cannot take one.
        let _lock = self.archive.lock()?;
        let record = self.draft(&model, max_changed, signers, valid_for)?;
        self.archive.write(&record)?;
        Ok(described(&record, &record.summary(&model)))
    }

    async fn sign(&self, release: u64, max_changed: usize) -> Result<Value, Error> {
        let (Some(signer), Some(domain)) = (&self.signer, &self.domain) else {
            return Err(Error::Invalid(
                "release sign needs --key and --extension-domain".into(),
            ));
        };
        let model = self.model()?;
        // Read, signed and kept under the lock: a signature another signer adds meanwhile
        // waits, and is never lost.
        let _lock = self.archive.lock()?;
        let mut record = self.archive.read(release)?;
        let base = self.archive.base_of(&record)?;
        let summary = releases::sign(
            &mut record,
            &model,
            base.as_ref(),
            max_changed,
            signer.as_ref(),
            domain,
        )
        .await?;
        self.archive.write(&record)?;
        Ok(described(&record, &summary))
    }

    fn show(&self, release: Option<u64>, node: Option<&str>) -> Result<Value, Error> {
        let release = match release {
            Some(n) => n,
            None => *self
                .archive
                .list()?
                .last()
                .ok_or_else(|| Error::Invalid("the archive holds no release".into()))?,
        };
        let record = self.archive.read(release)?;
        // The model names the nodes and says who still has to sign, when it is the revision
        // the release was compiled from; the archive alone answers the rest.
        let model = self
            .model()
            .ok()
            .filter(|m| m.hash() == record.header.model);
        let mut shown = match &model {
            Some(model) => described(&record, &record.summary(model)),
            None => header(&record),
        };
        shown["model_here"] = json!(model.is_some());
        if let Some(node) = node {
            let id = id_of(model.as_ref(), &record, node)?;
            let told = record.told(&id).expect("id_of finds only kept nodes");
            shown["node"] = json!({
                "name": node, "id": id, "changed": told.changed,
                "leaf": told.leaf.to_string(), "signers": told.signers,
                "wave": told.rollout.wave, "not_before": told.rollout.not_before.to_string(),
            });
        }
        Ok(shown)
    }

    fn prove(&self, release: u64, node: &str) -> Result<Value, Error> {
        let model = self.model()?;
        let record = self.archive.read(release)?;
        let id = id_of(Some(&model), &record, node)?;
        let part = record.prove(&model, &id)?;
        let bytes = part.to_json().map_err(|e| Error::Invalid(e.to_string()))?;
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let chunks: Vec<&str> = hex
            .as_bytes()
            .chunks(MAX_TEXT)
            .map(|c| std::str::from_utf8(c).expect("hex is ASCII"))
            .collect();
        Ok(json!({
            "release": release, "node": node, "id": id,
            "root": record.header.root.to_string(),
            "leaf": record.nodes[&id].leaf.to_string(),
            "proof": part.proof.len(), "signed": record.signed(),
            "part": chunks,
        }))
    }

    fn list(&self) -> Result<Value, Error> {
        let mut releases = Vec::new();
        for release in self.archive.list()? {
            let record = self.archive.read(release)?;
            releases.push(json!({
                "release": release, "base": record.base,
                "signatures": record.header.signatures.len(),
                "nodes": record.nodes.len(), "width": record.width(),
                "issued": record.header.issued.to_string(),
                "not_after": record.header.not_after.to_string(),
            }));
        }
        Ok(json!({"releases": releases}))
    }
}

/// The reply to a release request, run on `desk`, the same for the CLI and the socket; with no
/// desk here, an error saying how to give one.
pub async fn answer(desk: Option<&Desk>, request: &Request) -> Reply {
    let cmd = request.cmd();
    let ran = match desk {
        Some(desk) => desk.run(request).await,
        None => Some(Err(Error::Invalid(
            "no release desk here: give --model <dir> and --archive <dir>".into(),
        ))),
    };
    match ran.unwrap_or_else(|| Err(Error::Invalid(format!("{cmd} is not a release request")))) {
        Ok(result) => Reply::done(cmd, Status::Ok, result),
        Err(e) => Reply::failed(Some(cmd), e.code(), &e.to_string()),
    }
}

/// The id of `node` in `record`: a name in `model`, or an id the release holds.
fn id_of(model: Option<&Model>, record: &Record, node: &str) -> Result<String, Error> {
    let id = model
        .and_then(|m| m.nodes().get(node))
        .map_or(node, |n| n.fingerprint.as_str());
    if record.nodes.contains_key(id) {
        Ok(id.to_owned())
    } else {
        Err(Error::Invalid(format!(
            "{node:?} is not a node of release {}",
            record.header.release
        )))
    }
}

/// A release's header, from the archive alone.
fn header(record: &Record) -> Value {
    let h = &record.header;
    json!({
        "release": h.release, "base": record.base, "fleet": h.fleet,
        "root": h.root.to_string(), "model": h.model,
        "issued": h.issued.to_string(), "not_after": h.not_after.to_string(),
        "signers": record.signers, "signed": record.signed(),
        "nodes": record.nodes.len(), "width": record.width(),
    })
}

/// A release's header and what its recompile found.
fn described(record: &Record, summary: &Summary) -> Value {
    let mut shown = header(record);
    let waiting: Vec<Value> = summary
        .waiting
        .iter()
        .map(|w| json!({"node": w.node, "need": w.need, "have": w.have}))
        .collect();
    shown["changed"] = json!(summary.changed);
    shown["removed"] = json!(summary.removed);
    shown["unchanged"] = json!(summary.unchanged);
    shown["authority"] = json!(summary.authority);
    shown["waiting"] = json!(waiting);
    shown
}

/// The bytes of the part a `release.prove` result carries.
pub fn part_bytes(result: &Value) -> Result<Vec<u8>, String> {
    let chunks = result["part"]
        .as_array()
        .ok_or("the reply carries no part")?;
    let mut hex = String::new();
    for chunk in chunks {
        hex.push_str(chunk.as_str().ok_or("a part chunk is not a string")?);
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    hex.as_bytes()
        .chunks(2)
        .map(|pair| match pair {
            [hi, lo] => Some(digit(*hi)? << 4 | digit(*lo)?),
            _ => None,
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or_else(|| "the part is not hex".to_owned())
}
