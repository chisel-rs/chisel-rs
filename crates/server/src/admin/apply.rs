//! The writes of the admin API (decision 0015 §8): `apply`, `confirm` and `rollback` on the
//! channel, and the node's local acts beside them: the freeze file, local approval through the
//! store's `accept` file, and grants revoked by a reload (§7). Every one is audited (§9).

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, MutexGuard};
use std::time::Duration;

use chisel_core::admin::{AdminGrant, Code, Refusal, Request};
use chisel_core::fleet::bundle::Bundle;
use chisel_core::fleet::canonical;
use chisel_core::fleet::limits::{Apply, Limits};
use chisel_core::fleet::plan::{self as planner, Plan};
use chisel_core::fleet::release::{self, Change, Digest, Form, Part};
use chisel_core::fleet::store::{self, Generation, Kind, Pending, RolledBack, Store};
use chisel_core::log::Logger;
use serde_json::{Map, Value, json};

use super::{Context, Hub, admit, audited, refusal};
use crate::log::info;
use chisel_core::watch::watch_file;

/// The longest confirm window a request may ask for.
const MAX_CONFIRM_SECS: u64 = 3600;
/// The window of an apply that may cut the admin off, whatever the request asks (0015 §6).
const MIN_CUTTING_CONFIRM_SECS: u64 = 60;

/// An apply's checks passed: what it would put in force.
struct Prepared {
    generation: Generation,
    plan: Plan,
    /// A release part's record, kept once it is in force (decision 0021 §4).
    release: Option<store::Release>,
}

impl Prepared {
    /// What the audit records of this apply, and how its answer names it: a release by its
    /// number, a bundle by its `seq`. The direct apply and the operator's accept share it.
    fn named(&self) -> (Value, Value) {
        let generation = &self.generation;
        let (seq, hash) = (generation.seq, generation.hash.as_str());
        let mut audited = audited(seq, hash, &generation.signers, &self.plan);
        let named = match &self.release {
            Some(record) => {
                merge(&mut audited, release_fields(record));
                audited.as_object_mut().map(|fields| fields.remove("seq"));
                json!({"release": record.release, "hash": hash})
            }
            None => {
                audited["form"] = "bundle".into();
                json!({"seq": seq, "hash": hash})
            }
        };
        (audited, named)
    }
}

/// The confirm window an apply may get.
#[derive(Clone, Copy)]
pub(super) enum Window {
    /// What the push asked for, raised to the floor of an apply that may cut the admin off.
    Asked(Option<u64>),
    /// None: a pull has no session to confirm from (the pull-side confirm is decision 0021
    /// §6's), so an apply that would need one is refused.
    Never,
}

impl Window {
    /// The window the sender asked for, if it could ask.
    fn asked(self) -> Option<u64> {
        match self {
            Window::Asked(secs) => secs,
            Window::Never => None,
        }
    }

    /// A held bundle's window at its accept: a pull's stays without one.
    fn held(pending: &Pending) -> Window {
        match pending.pull_fleet {
            Some(_) => Window::Never,
            None => Window::Asked(Some(pending.confirm_secs)),
        }
    }
}

/// What a verified document asks of the node.
enum Outcome {
    Apply(Box<Prepared>),
    /// A release part that changes nothing: the release accepted last (`current`), or a newer
    /// one whose view of this node is the one in force (`unchanged`), recorded and not applied.
    Current {
        verdict: &'static str,
        record: store::Release,
        signers: Vec<String>,
    },
}

/// The one apply running; dropping it lets the next one in.
struct Applying<'h>(&'h AtomicBool);

impl Drop for Applying<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Hub {
    pub(super) fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The pushed config of the generation in force; empty at 0.
    pub(super) fn fleet_in_force(&self) -> Map<String, Value> {
        let current = self.store().current();
        current.ok().flatten().map(|g| g.config).unwrap_or_default()
    }

    /// What a bundle must build on: the highest generation ever swapped in, and the hash of
    /// the one in force (`None` at 0).
    pub(super) fn chain(&self) -> Result<(u64, Option<String>), Refusal> {
        let store = self.store();
        let current = store.current().map_err(store_refusal)?;
        Ok((store.state().high, current.map(|g| g.hash)))
    }

    /// The number and hash of the generation in force: 0 and `None` before any.
    fn in_force(&self) -> Result<(u64, Option<String>), Refusal> {
        let current = self.store().current().map_err(store_refusal)?;
        Ok(current.map_or((0, None), |g| (g.seq, Some(g.hash))))
    }

    /// `config.get` (0015 §4): the node's own pushable config, and the pushed one in force with
    /// its generations and what is held for the local operator.
    pub(super) fn config_get(&self) -> Result<Value, Refusal> {
        let pushable = self.ids.pushable();
        let store = self.store();
        let current = store.current().map_err(store_refusal)?;
        let pending = store.pending().map_err(store_refusal)?;
        Ok(json!({
            "seq": store.state().current,
            "hash": pushable.hash,
            "applied": current.as_ref().map(|g| g.hash.as_str()),
            "generations": store.generations().map_err(store_refusal)?,
            "config": pushable.config,
            "fleet": current.map(|g| g.config).unwrap_or_default(),
            "pending": pending.map(|p| json!({"seq": p.seq, "hash": p.hash})),
        }))
    }

    /// `describe`'s `config`: the generation in force and when it was applied.
    pub(super) fn config_summary(&self) -> Value {
        let store = self.store();
        let current = store.current().ok().flatten();
        json!({
            "seq": store.state().current,
            "hash": self.ids.pushable().hash,
            "applied": current.map(|g| g.applied.to_string()),
        })
    }

    /// Whether the freeze file is there. It fails closed: a dangling link, or anything but a
    /// plain "not found", freezes.
    fn frozen(&self) -> bool {
        self.freeze.as_deref().is_some_and(|f| {
            !matches!(std::fs::symlink_metadata(Path::new(f)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        })
    }

    /// Room for one apply: not frozen, none running, none waiting for its confirm.
    fn begin(&self) -> Result<Applying<'_>, Refusal> {
        if self.frozen() {
            return Err(Refusal::new(Code::Denied, "the node is frozen"));
        }
        if self.applying.swap(true, Ordering::AcqRel) {
            return Err(Refusal::new(Code::Conflict, "another apply is in progress"));
        }
        let applying = Applying(&self.applying);
        if self.store().state().unconfirmed.is_some() {
            return Err(Refusal::new(
                Code::Conflict,
                "an apply is waiting for its confirm",
            ));
        }
        Ok(applying)
    }

    /// 0015 §8 steps 1 to 3 short of writing: `document`, sent by `login` holding `grant`, in a
    /// form the node takes, verified with every approval it needs (and for `fleet`, if the node
    /// knows it), planned whole, and its result loadable.
    fn prepare(
        &self,
        document: &str,
        grant: &AdminGrant,
        login: &str,
        fleet: Option<&str>,
    ) -> Result<Outcome, Refusal> {
        let limits = self.limits();
        match admit(document.as_bytes(), &limits)? {
            Form::Bundle => self
                .prepare_bundle(document, grant, login, fleet, &limits)
                .map(|prepared| Outcome::Apply(Box::new(prepared))),
            Form::Release => self.prepare_release(document, grant, login, fleet, &limits),
        }
    }

    fn prepare_bundle(
        &self,
        document: &str,
        grant: &AdminGrant,
        login: &str,
        fleet: Option<&str>,
        limits: &Limits,
    ) -> Result<Prepared, Refusal> {
        let bundle = Bundle::parse(document.as_bytes()).map_err(refusal)?;
        let need = limits.approvals_for(grant.approvals);
        let verified = self.verify(&bundle, grant, need, false, fleet)?;
        let desired = planner::merge_patch(
            &bundle.body.config,
            verified.node_override.unwrap_or(&Value::Null),
        );
        let plan = self.plan_whole(&desired, grant, login)?;
        let generation = Generation {
            seq: bundle.body.seq,
            hash: verified.hash,
            kind: Kind::Apply,
            by: login.to_owned(),
            signers: verified.signers,
            applied: jiff::Timestamp::now(),
            config: plan.fleet.clone(),
            bundle: Some(document.to_owned()),
        };
        Ok(Prepared {
            generation,
            plan,
            release: None,
        })
    }

    /// Decision 0021 §4: a release part, checked against the release the node accepted last,
    /// then planned like a bundle's config. A view already in force is recorded, not applied.
    fn prepare_release(
        &self,
        document: &str,
        grant: &AdminGrant,
        login: &str,
        fleet: Option<&str>,
        limits: &Limits,
    ) -> Result<Outcome, Refusal> {
        let part = Part::parse(document.as_bytes(), limits.max_bundle_bytes).map_err(refusal)?;
        let accepted = self.store().release().map_err(store_refusal)?;
        let held = accepted.as_ref().map(read_accepted).transpose()?;
        let expect = release::Expect {
            node: &self.node,
            domain: &self.domain,
            signers: &grant.signers,
            approvals: limits.approvals_for(grant.approvals),
            accepted: held,
            max_release_days: limits.max_release_days,
            now: jiff::Timestamp::now(),
        };
        let verified = part.verify(&expect).map_err(refusal)?;
        if fleet.is_some_and(|fleet| fleet != part.header.fleet) {
            return Err(Refusal::new(
                Code::Invalid,
                "the release is for another fleet than the node's",
            ));
        }
        let record = |view: String, generation| store::Release {
            fleet: part.header.fleet.clone(),
            release: verified.release,
            root: verified.root.to_string(),
            leaf: verified.leaf.to_string(),
            view,
            generation,
        };
        let current = |verdict, record| Outcome::Current {
            verdict,
            record,
            signers: verified.signers.clone(),
        };
        // The generation in force and its hash; the record speaks for the node only while
        // they are the ones it names, not after a rollback or a crash before the swap.
        let (running, in_force) = self.in_force()?;
        let view = match verified.change {
            Change::View(view) => view,
            Change::Current | Change::Unchanged => {
                let Some(last) = accepted.clone() else {
                    return Err(Refusal::new(Code::Invalid, "the node accepted no release"));
                };
                if last.generation != running || in_force.as_deref() != Some(last.view.as_str()) {
                    let why = format!(
                        "the node does not run its view of release {}: send its whole part",
                        last.release
                    );
                    return Err(Refusal::new(Code::Conflict, why));
                }
                if matches!(verified.change, Change::Current) {
                    return Ok(current("current", last));
                }
                return Ok(current("unchanged", record(last.view, running)));
            }
        };
        let hash = view.hash().map_err(refusal)?;
        if in_force.as_deref() == Some(hash.as_str()) {
            let same = accepted
                .as_ref()
                .is_some_and(|a| a.release == verified.release);
            let verdict = if same { "current" } else { "unchanged" };
            return Ok(current(verdict, record(hash, running)));
        }
        let plan = self.plan_whole(&view.config, grant, login)?;
        let seq = self.next_generation()?;
        let generation = Generation {
            seq,
            hash: hash.clone(),
            kind: Kind::Apply,
            by: login.to_owned(),
            signers: verified.signers.clone(),
            applied: jiff::Timestamp::now(),
            config: plan.fleet.clone(),
            bundle: Some(document.to_owned()),
        };
        Ok(Outcome::Apply(Box::new(Prepared {
            generation,
            plan,
            release: Some(record(hash, seq)),
        })))
    }

    /// The number of a generation the node makes itself: the next after the highest ever.
    fn next_generation(&self) -> Result<u64, Refusal> {
        let high = self.store().state().high;
        high.checked_add(1)
            .ok_or_else(|| Refusal::new(Code::Limit, "the node has no generation number left"))
    }

    /// [`Hub::commit`], and for a release part its record, written first so a release in force
    /// is never below the one recorded; a commit that fails puts the earlier record back.
    fn commit_part(
        self: &Arc<Self>,
        generation: &Generation,
        confirm_secs: u64,
        release: Option<&store::Release>,
    ) -> Result<(), Refusal> {
        let Some(record) = release else {
            return self.commit(generation, confirm_secs);
        };
        let before = self.store().release().map_err(store_refusal)?;
        self.store().set_release(record).map_err(store_refusal)?;
        self.commit(generation, confirm_secs).inspect_err(|_| {
            if let Err(e) = self.store().restore_release(before.as_ref()) {
                info!(self.log, "admin: cannot put back the accepted release: {e}");
            }
        })
    }

    /// [`Hub::plan_of`], refusing the whole push for any refused path, and what is planned but
    /// not applied yet.
    fn plan_whole(
        &self,
        desired: &Map<String, Value>,
        grant: &AdminGrant,
        login: &str,
    ) -> Result<Plan, Refusal> {
        let plan = self.plan_of(desired, grant, login)?;
        if let Some(refused) = plan.refused.first() {
            let why = format!("{}: {}", refused.path, refused.reason);
            return Err(Refusal::new(refused.code, why));
        }
        if plan.diff.iter().any(|c| c.path.starts_with("listen")) {
            return Err(Refusal::new(
                Code::Invalid,
                "a listen change is planned but not applied yet",
            ));
        }
        Ok(plan)
    }

    /// 0015 §8 steps 3 to 5: build the generation, swap it in on disk and in memory, and keep
    /// it unconfirmed for `confirm_secs` (rolling back when the window closes) or confirm it.
    /// A swap that does not load restores the previous generation.
    fn commit(self: &Arc<Self>, generation: &Generation, confirm_secs: u64) -> Result<(), Refusal> {
        let seq = generation.seq;
        let mut store = self.store();
        store.build(generation).map_err(store_refusal)?;
        let until = jiff::Timestamp::now() + Duration::from_secs(confirm_secs);
        store
            .swap(seq, until, &generation.by)
            .map_err(store_refusal)?;
        if let Err(e) = self.ids.set_fleet(generation.config.clone()) {
            let _ = store.roll_back();
            return Err(Refusal::new(
                Code::Invalid,
                format!("the new generation does not load: {e}"),
            ));
        }
        if confirm_secs == 0 {
            if let Err(e) = self.confirm_now(&mut store) {
                // Never left waiting for a confirm nothing will send: undo it, or let the
                // window's expiry try again.
                match store.roll_back() {
                    Ok(rolled_back) => {
                        drop(store);
                        self.rolled_back(rolled_back, "its confirm failed");
                    }
                    Err(_) => {
                        drop(store);
                        self.expire_after(seq, 1);
                    }
                }
                return Err(store_refusal(e));
            }
        } else {
            self.expire_after(seq, confirm_secs);
        }
        drop(store);
        self.emit(
            "applied",
            json!({"generation": seq, "hash": generation.hash, "confirm_secs": confirm_secs}),
        );
        Ok(())
    }

    /// Confirm the generation just swapped in.
    fn confirm_now(&self, store: &mut Store) -> Result<u64, String> {
        #[cfg(test)]
        if self.fail_confirm.load(Ordering::Acquire) {
            return Err("injected confirm failure".into());
        }
        store.confirm()
    }

    /// Close generation `seq`'s confirm window in `secs` seconds.
    fn expire_after(self: &Arc<Self>, seq: u64, secs: u64) {
        let hub = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            hub.expire(seq);
        });
    }

    /// The confirm window of generation `seq` closes now: unconfirmed, it rolls back.
    pub(crate) fn expire(&self, seq: u64) {
        let mut store = self.store();
        let state = store.state();
        if state.current != seq || state.unconfirmed.is_none() {
            return;
        }
        match store.roll_back() {
            Ok(rolled_back) => {
                drop(store);
                self.rolled_back(rolled_back, "unconfirmed");
            }
            Err(e) => info!(self.log, "admin: cannot roll back generation {seq}: {e}"),
        }
    }

    /// An unconfirmed generation was undone in the store: undo it in memory, and audit it.
    pub(super) fn rolled_back(&self, rolled_back: RolledBack, why: &str) {
        let RolledBack { from, to } = rolled_back;
        if let Err(e) = self.ids.set_fleet(self.fleet_in_force()) {
            info!(
                self.log,
                "admin: generation {to} does not load after rolling back {from}: {e}"
            );
        }
        info!(
            self.log,
            "admin: generation {from} rolled back to {to}: {why}"
        );
        let detail = json!({"from": from, "to": to});
        self.record_local("auto-rollback", None, None, Some(detail.clone()));
        self.emit("rolled-back", detail);
    }

    /// An audit entry of the node's own (0015 §9): a local act, or one done in an admin's name
    /// with no session (`identity`).
    fn record_local(
        &self,
        op: &str,
        identity: Option<&str>,
        refusal: Option<&Refusal>,
        detail: Option<Value>,
    ) {
        let who = json!({"identity": identity});
        if let Err(e) = self.audit.record(who, op, refusal, detail) {
            info!(self.log, "admin: cannot write the admin audit file: {e}");
        }
    }

    /// Watch the node's local acts until the task is dropped: the freeze file, the store's
    /// `accept` file and grants revoked by a reload. What each is watched from is read here,
    /// not on the task's first poll, so a change made once this returns is never missed.
    pub(crate) fn watch_local(
        self: Arc<Self>,
        log: Logger,
    ) -> impl Future<Output = ()> + Send + 'static {
        let freeze = self.freeze.clone().map(|path| {
            let (hub, log) = (self.clone(), log.clone());
            let was = AtomicBool::new(hub.frozen());
            watch_file(path, move || {
                let frozen = hub.frozen();
                if was.swap(frozen, Ordering::AcqRel) != frozen {
                    let (op, applies) = if frozen {
                        ("freeze", "refused")
                    } else {
                        ("thaw", "allowed again")
                    };
                    info!(log, "admin: {op}: applies are {applies}");
                    hub.record_local(op, None, None, None);
                }
            })
        });
        let accept = {
            let hub = self.clone();
            watch_file(self.accept_path(), move || hub.accept())
        };
        let revokes = self.clone().watch_revokes(log);
        async move {
            tokio::join!(
                async {
                    match freeze {
                        Some(freeze) => freeze.await,
                        None => std::future::pending().await,
                    }
                },
                accept,
                revokes
            );
        }
    }

    fn accept_path(&self) -> String {
        format!("{}/accept", self.store_path)
    }

    /// The local operator wrote a hash to the `accept` file: apply the held bundle if it is
    /// that one, re-verified now, in the name of the identity that sent it.
    fn accept(self: &Arc<Self>) {
        let path = self.accept_path();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let held = self.store().pending().ok().flatten();
        let by = held.as_ref().map(|p| p.by.clone());
        match self.accept_held(held, text.trim()) {
            Ok(detail) => self.record_local("accept", by.as_deref(), None, Some(detail)),
            Err(refusal) => self.record_local("accept", by.as_deref(), Some(&refusal), None),
        }
        let _ = std::fs::remove_file(&path);
    }

    fn accept_held(self: &Arc<Self>, held: Option<Pending>, hash: &str) -> Result<Value, Refusal> {
        let pending = held.ok_or_else(|| Refusal::new(Code::Invalid, "no bundle is held"))?;
        if pending.hash != hash {
            return Err(Refusal::new(
                Code::Conflict,
                "the held bundle is not that one",
            ));
        }
        let grant = self
            .grant_of(&pending.by)
            .map_err(|why| Refusal::new(Code::Denied, why))?;
        let _applying = self.begin()?;
        // A held pull keeps the pull's rules: the release must be for its fleet, and there is
        // no session to confirm from.
        let fleet = pending.pull_fleet.as_deref();
        let prepared = match self.prepare(&pending.bundle, &grant, &pending.by, fleet)? {
            Outcome::Apply(prepared) => *prepared,
            Outcome::Current {
                verdict,
                record,
                signers,
            } => {
                self.store().set_release(&record).map_err(store_refusal)?;
                self.store().forget_pending().map_err(store_refusal)?;
                return Ok(current_fields(&record, signers, verdict));
            }
        };
        let window = Window::held(&pending);
        refuse_unconfirmable(window, &prepared)?;
        let (mut audited, _) = prepared.named();
        let asked = window.asked();
        let confirm_secs = confirm_secs(asked, prepared.plan.confirm)?;
        let generation = &prepared.generation;
        self.commit_part(generation, confirm_secs, prepared.release.as_ref())?;
        self.store().forget_pending().map_err(store_refusal)?;
        audited["verdict"] = "applied".into();
        audited["generation"] = generation.seq.into();
        Ok(audited)
    }

    /// Audit every admin grant a reload takes away (0015 §7 `revoke`), until the task is
    /// dropped.
    fn watch_revokes(self: Arc<Self>, log: Logger) -> impl Future<Output = ()> + Send + 'static {
        let admins = |hub: &Hub| -> BTreeSet<String> {
            hub.ids.admins().into_iter().map(|(name, _)| name).collect()
        };
        let mut reloads = self.ids.subscribe();
        let mut before = admins(&self);
        async move {
            while reloads.changed().await.is_ok() {
                let now = admins(&self);
                for name in before.difference(&now) {
                    info!(log, "admin: the grant of {name} was revoked");
                    self.record_local("revoke", Some(name), None, None);
                }
                before = now;
            }
        }
    }
}

impl Hub {
    /// 0015 §8: put `document`, from `login` under `grant`, in force as a new generation, or
    /// hold it for the local operator under `apply: "local-approval"`; a push and a pull alike.
    /// `fleet` is the fleet the node knows it is in, if it does; `detail` what the audit
    /// records.
    pub(super) fn apply_document(
        self: &Arc<Self>,
        document: &str,
        grant: &AdminGrant,
        login: &str,
        fleet: Option<&str>,
        window: Window,
        detail: &mut Option<Value>,
    ) -> Result<Value, Refusal> {
        let _applying = self.begin()?;
        let local = self.limits().apply == Apply::LocalApproval;
        let asked = window.asked();
        // Keep `document` for the local operator as the generation `seq` named `hash`.
        let hold = |seq, hash: &str| {
            let pending = Pending {
                seq,
                hash: hash.to_owned(),
                by: login.to_owned(),
                bundle: document.to_owned(),
                confirm_secs: confirm_secs(asked, false)?,
                pull_fleet: match window {
                    Window::Never => fleet.map(str::to_owned),
                    Window::Asked(_) => None,
                },
            };
            self.store().hold(&pending).map_err(store_refusal)?;
            self.emit("pending", json!({"seq": seq, "hash": hash}));
            Ok::<_, Refusal>(())
        };
        let prepared = match self.prepare(document, grant, login, fleet)? {
            Outcome::Apply(prepared) => *prepared,
            // An unchanged release moves the node's release floor: under local approval the
            // operator says so first, as for any other part.
            Outcome::Current {
                verdict: "unchanged",
                record,
                signers,
            } if local => {
                hold(record.generation, &record.view)?;
                *detail = Some(current_fields(&record, signers, "pending"));
                return Ok(
                    json!({"pending": true, "release": record.release, "hash": record.view}),
                );
            }
            Outcome::Current {
                verdict,
                record,
                signers,
            } => {
                self.store().set_release(&record).map_err(store_refusal)?;
                *detail = Some(current_fields(&record, signers, verdict));
                return Ok(json!({"release": record.release, "current": true}));
            }
        };
        refuse_unconfirmable(window, &prepared)?;
        let (mut audited, named) = prepared.named();
        let Prepared {
            generation,
            plan,
            release,
        } = prepared;
        let (seq, hash) = (generation.seq, generation.hash.as_str());
        if local {
            hold(seq, hash)?;
            audited["verdict"] = "pending".into();
            *detail = Some(audited);
            let mut answer = named;
            answer["pending"] = true.into();
            return Ok(answer);
        }
        let confirm_secs = confirm_secs(asked, plan.confirm)?;
        self.commit_part(&generation, confirm_secs, release.as_ref())?;
        audited["verdict"] = "applied".into();
        audited["generation"] = seq.into();
        *detail = Some(audited);
        let mut answer = named;
        answer["generation"] = seq.into();
        answer["confirm_secs"] = confirm_secs.into();
        Ok(applied(&plan, answer))
    }
}

impl Context {
    /// `apply` (0015 §8): put a verified bundle in force as a new generation, or hold it for
    /// the local operator under `apply: "local-approval"`.
    pub(super) fn apply(
        self: &Arc<Self>,
        request: &Request,
        detail: &mut Option<Value>,
    ) -> Result<Value, Refusal> {
        let grant = self.operator("apply")?;
        let document = request
            .bundle
            .as_deref()
            .ok_or_else(|| Refusal::new(Code::Invalid, "apply needs a bundle"))?;
        self.take_write()?;
        let login = &self.peer.principal.name;
        let window = Window::Asked(request.confirm_secs);
        self.hub
            .apply_document(document, &grant, login, None, window, detail)
    }

    /// `confirm` (0015 §8 step 5): keep the generation waiting for one, on a session of the
    /// identity that applied it.
    pub(super) fn confirm(&self, detail: &mut Option<Value>) -> Result<Value, Refusal> {
        self.operator("confirm")?;
        let mut store = self.hub.store();
        let Some(unconfirmed) = &store.state().unconfirmed else {
            return Err(Refusal::new(Code::Stale, "nothing waits for a confirm"));
        };
        if unconfirmed.by != self.peer.principal.name {
            let why = format!("only a session of {} may confirm", unconfirmed.by);
            return Err(Refusal::new(Code::Denied, why));
        }
        let seq = store
            .confirm_within(jiff::Timestamp::now())
            .map_err(|why| Refusal::new(Code::Stale, why))?;
        drop(store);
        self.hub.emit("confirmed", json!({"generation": seq}));
        *detail = Some(json!({"generation": seq}));
        Ok(json!({"generation": seq}))
    }

    /// `rollback` (0015 §8): re-apply the previous generation's pushed config as a new
    /// generation, an audited apply in the requester's name.
    pub(super) fn rollback(
        self: &Arc<Self>,
        request: &Request,
        detail: &mut Option<Value>,
    ) -> Result<Value, Refusal> {
        let grant = self.operator("rollback")?;
        self.take_write()?;
        let hub = &self.hub;
        let _applying = hub.begin()?;
        let (to, config) = {
            let store = hub.store();
            let to = store
                .previous()
                .map_err(store_refusal)?
                .ok_or_else(|| Refusal::new(Code::Invalid, "there is nothing to roll back"))?;
            let config = match store.get(to).map_err(store_refusal)? {
                Some(generation) => generation.config,
                None if to == 0 => Map::new(),
                None => {
                    let why = format!("generation {to} is not kept");
                    return Err(Refusal::new(Code::Invalid, why));
                }
            };
            (to, config)
        };
        let seq = hub.next_generation()?;
        let login = &self.peer.principal.name;
        let plan = hub.plan_whole(&config, &grant, login)?;
        let record = json!({"rollback": to, "seq": seq, "by": login, "config": plan.fleet});
        let bytes = canonical::encode(&record).map_err(|e| Refusal::new(Code::Invalid, e))?;
        let generation = Generation {
            seq,
            hash: canonical::digest(&bytes),
            kind: Kind::Rollback,
            by: login.clone(),
            signers: Vec::new(),
            applied: jiff::Timestamp::now(),
            config: plan.fleet.clone(),
            bundle: None,
        };
        let confirm_secs = confirm_secs(request.confirm_secs, plan.confirm)?;
        hub.commit(&generation, confirm_secs)?;
        let paths: Vec<_> = plan.diff.iter().map(|c| c.path.as_str()).collect();
        *detail = Some(json!({"generation": seq, "to": to, "paths": paths}));
        Ok(applied(
            &plan,
            json!({"generation": seq, "to": to, "hash": generation.hash,
                   "confirm_secs": confirm_secs}),
        ))
    }
}

/// What the audit records of a release part (decision 0021 §8): its form, number and root, and
/// the node's leaf in it.
fn release_fields(record: &store::Release) -> Value {
    json!({"form": "release", "release": record.release, "root": record.root, "leaf": record.leaf})
}

/// What the audit records of a release part that applies nothing: its fields, who signed it and
/// what became of it.
fn current_fields(record: &store::Release, signers: Vec<String>, verdict: &str) -> Value {
    let mut fields = release_fields(record);
    fields["signers"] = signers.into();
    fields["verdict"] = verdict.into();
    fields
}

/// `fields`' entries put into the object `into`.
fn merge(into: &mut Value, fields: Value) {
    if let (Some(into), Value::Object(fields)) = (into.as_object_mut(), fields) {
        into.extend(fields);
    }
}

/// The answer of a write that put `plan` in force: `fields` with the plan's diff and effects.
fn applied(plan: &Plan, mut fields: Value) -> Value {
    let planned = plan.to_json();
    fields["diff"] = planned["diff"].clone();
    fields["effects"] = planned["effects"].clone();
    fields
}

/// The confirm window an apply gets: what the request asks, and at least
/// [`MIN_CUTTING_CONFIRM_SECS`] when the push may cut the admin off.
/// A pull has no session to confirm from: an apply that may cut the admin off is refused.
fn refuse_unconfirmable(window: Window, prepared: &Prepared) -> Result<(), Refusal> {
    if matches!(window, Window::Never) && prepared.plan.confirm {
        return Err(Refusal::new(
            Code::Denied,
            "the change may cut the admin off and needs a confirm, which a pull cannot give",
        ));
    }
    Ok(())
}

pub(super) fn confirm_secs(asked: Option<u64>, cutting: bool) -> Result<u64, Refusal> {
    let asked = asked.unwrap_or(0);
    if asked > MAX_CONFIRM_SECS {
        return Err(Refusal::new(
            Code::Invalid,
            format!("confirm_secs is over {MAX_CONFIRM_SECS}"),
        ));
    }
    Ok(if cutting {
        asked.max(MIN_CUTTING_CONFIRM_SECS)
    } else {
        asked
    })
}

/// The accepted release as a part is checked against it; a record whose digests do not read
/// fails closed.
fn read_accepted(record: &store::Release) -> Result<release::Accepted<'_>, Refusal> {
    let digest = |text: &str| {
        Digest::parse(text).ok_or_else(|| store_refusal("the accepted release is damaged".into()))
    };
    Ok(release::Accepted {
        fleet: &record.fleet,
        release: record.release,
        root: digest(&record.root)?,
        leaf: digest(&record.leaf)?,
    })
}

fn store_refusal(error: String) -> Refusal {
    Refusal::new(Code::Invalid, format!("the generation store: {error}"))
}
