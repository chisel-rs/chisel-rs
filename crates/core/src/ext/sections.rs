//! Policy sections of the extension API (decision 0016 §6): an extension's permissions live in
//! the identities file as opaque sections the core stores and the extension validates, and a
//! reload publishes them all or not at all.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use serde_json::Value;
use tokio::sync::watch;

use super::lifecycle::caught;
use super::{AuthMethod, Extension, PolicyView, Principal, Section, SectionSpec};
use crate::extensions::is_identifier;
use crate::identities::{IdentitiesError, Identity, parse_extracting, parse_identities};
use crate::policy::Lists;

/// The most an extension's global section may take, as JSON (0016 §6): the policy file is read
/// whole at every reload, so one entry cannot grow without bound.
const MAX_GLOBAL_SECTION_BYTES: usize = 64 * 1024;

/// The most characters of an `ext` key an error shows.
const MAX_NAME_SHOWN: usize = 64;

/// `name` cut to `max` characters, the last of them `…` when it was longer.
fn cut(name: &str, max: usize) -> String {
    if name.chars().count() <= max {
        return name.to_owned();
    }
    let mut shown: String = name.chars().take(max - 1).collect();
    shown.push('…');
    shown
}

/// One identity's section of one extension.
#[derive(Debug)]
struct Placed {
    identity: String,
    extension: String,
    section: Section,
}

/// Every section of one load, in identity-name order.
#[derive(Debug, Default)]
pub(super) struct Sections(Vec<Placed>);

impl Sections {
    pub(super) fn of<T: Send + Sync + 'static>(
        &self,
        extension: &str,
        identity: &str,
    ) -> Option<Arc<T>> {
        self.0
            .iter()
            .filter(|p| p.extension == extension && p.identity == identity)
            .find_map(|p| p.section.downcast())
    }

    pub(super) fn all<T: Send + Sync + 'static>(&self, extension: &str) -> Vec<(String, Arc<T>)> {
        self.0
            .iter()
            .filter(|p| p.extension == extension)
            .filter_map(|p| Some((p.identity.clone(), p.section.downcast()?)))
            .collect()
    }
}

/// Each extension's global section, from the policy file's `"ext"` object, by capability name.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct Globals(BTreeMap<String, Section>);

impl Globals {
    pub(super) fn of<T: Send + Sync + 'static>(&self, extension: &str) -> Option<Arc<T>> {
        self.0.get(extension)?.downcast()
    }
}

/// The sections of one load and the global lists and sections that go with them: one
/// snapshot, so that no reader sees a new section next to old lists.
#[derive(Debug, Default)]
struct Current {
    sections: Arc<Sections>,
    global: Arc<Lists>,
    globals: Arc<Globals>,
    generation: u64,
}

/// The live sections and their generation, shared by the loader that publishes and the
/// sessions that read.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct PolicyStore {
    current: RwLock<Current>,
    /// The same generation, for a read per frame without the lock.
    generation: AtomicU64,
    /// Whether each enabled extension has been disabled since, as the host sees it.
    off: Mutex<BTreeMap<String, watch::Receiver<bool>>>,
}

impl PolicyStore {
    /// Follow the host's `off` switch of the extension `name`: once it is on, the loader no
    /// longer calls that extension.
    pub(super) fn track_off(&self, name: &str, off: watch::Receiver<bool>) {
        self.off
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned(), off);
    }

    /// Whether the host has disabled the extension `name` (`disable_extension` or the breaker).
    fn is_off(&self, name: &str) -> bool {
        self.off
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(name)
            .is_some_and(|off| *off.borrow())
    }

    /// How many loads have been published; 0 before the first.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// The global lists and sections live now.
    fn global(&self) -> (Arc<Lists>, Arc<Globals>) {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        (current.global.clone(), current.globals.clone())
    }

    /// A handle for `extension`'s contexts.
    pub fn handle(self: &Arc<Self>, extension: &str) -> PolicyHandle {
        PolicyHandle {
            store: self.clone(),
            extension: extension.into(),
        }
    }

    fn view(&self, extension: &Arc<str>) -> PolicyView {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        PolicyView {
            sections: current.sections.clone(),
            global: current.global.clone(),
            globals: current.globals.clone(),
            extension: extension.clone(),
            generation: current.generation,
        }
    }

    /// Swap in `staged`; the generation moves.
    fn publish(&self, staged: Staged) {
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        let generation = current.generation + 1;
        *current = Current {
            sections: staged.sections,
            global: staged.global,
            globals: staged.globals,
            generation,
        };
        self.generation.store(generation, Ordering::Release);
    }
}

/// What a [`SessionCtx`](super::SessionCtx) reads its extension's sections through.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct PolicyHandle {
    store: Arc<PolicyStore>,
    extension: Arc<str>,
}

impl PolicyHandle {
    pub(super) fn generation(&self) -> u64 {
        self.store.generation()
    }

    pub(super) fn view(&self) -> PolicyView {
        self.store.view(&self.extension)
    }

    /// `identity`'s section for a session authenticated as `principal`: password sessions and
    /// sessions without a principal have none (0006 §8: extension features are for
    /// identities, signed in by key or by certificate, §11.2).
    pub(super) fn section_of<T: Send + Sync + 'static>(
        &self,
        principal: Option<&Principal>,
        identity: &str,
    ) -> Option<Arc<T>> {
        principal
            .filter(|p| matches!(p.auth_method(), AuthMethod::Key | AuthMethod::Certificate))?;
        self.store.view(&self.extension).section_of(identity)
    }
}

/// A registered extension, for the policy file's `"ext"` object.
struct Known {
    name: String,
    extension: Arc<dyn Extension>,
    enabled: bool,
}

/// One registered extension's place in the loader.
struct Rule {
    spec: SectionSpec,
    extension: Arc<dyn Extension>,
    name: String,
    enabled: bool,
}

/// What the loader needs of the extensions, and where it publishes: the sections the
/// registered extensions declared, which of those are enabled, and the store.
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct ExtPolicy {
    rules: Arc<Vec<Rule>>,
    known: Arc<Vec<Known>>,
    store: Arc<PolicyStore>,
}

impl fmt::Debug for ExtPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExtPolicy")
            .field("sections", &self.rules.len())
            .field("generation", &self.store.generation())
            .finish()
    }
}

/// A load that parsed and validated, not yet published.
#[doc(hidden)]
pub struct Staged {
    sections: Arc<Sections>,
    global: Arc<Lists>,
    globals: Arc<Globals>,
}

impl Staged {
    /// With the global policy file's lists and extension sections, loaded with the identities.
    #[must_use]
    pub fn with_global(mut self, global: Arc<Lists>, globals: Globals) -> Staged {
        self.global = global;
        self.globals = Arc::new(globals);
        self
    }
}

impl ExtPolicy {
    /// The loader for `registered` extensions, of which `enabled` run. A section of one that
    /// does not run fails the load (0016 §6.2).
    pub fn new(registered: &[Arc<dyn Extension>], enabled: &[Arc<dyn Extension>]) -> ExtPolicy {
        let running: BTreeSet<String> = enabled
            .iter()
            .map(|e| e.capability().name().to_owned())
            .collect();
        let mut rules = Vec::new();
        let mut known = Vec::new();
        for extension in registered {
            let name = extension.capability().name().to_owned();
            let enabled = running.contains(&name);
            known.push(Known {
                name: name.clone(),
                extension: extension.clone(),
                enabled,
            });
            for spec in extension.sections() {
                rules.push(Rule {
                    spec,
                    extension: extension.clone(),
                    name: name.clone(),
                    enabled,
                });
            }
        }
        ExtPolicy {
            rules: Arc::new(rules),
            known: Arc::new(known),
            store: Arc::default(),
        }
    }

    /// Where the sections are published, for the contexts of sessions.
    pub fn store(&self) -> Arc<PolicyStore> {
        self.store.clone()
    }

    /// Parse the content of an identities file with the extensions' sections: the identities as
    /// ever, each section by its extension, then each extension's cross-section check.
    /// Nothing is published; any failure fails the whole load (0016 §6.1 to §6.5).
    pub fn parse(&self, content: &str) -> Result<(Vec<Identity>, Staged), IdentitiesError> {
        let mut taken = Vec::new();
        let identities = if self.rules.is_empty() {
            parse_identities(content)?
        } else {
            parse_extracting(content, |identity, entry| {
                for (at, rule) in self.rules.iter().enumerate() {
                    let Some(raw) = rule.spec.take(entry) else {
                        continue;
                    };
                    if !rule.enabled {
                        return Err(format!(
                            "section \"{}\" belongs to extension \"{}\", which is not enabled",
                            rule.spec, rule.name
                        ));
                    }
                    if !self.store.is_off(&rule.name) {
                        taken.push((identity.to_owned(), at, raw));
                    }
                }
                Ok(())
            })?
        };
        let sections = self.parse_sections(taken)?;
        self.validate(&sections)?;
        let staged = Staged {
            sections,
            global: Arc::default(),
            globals: Arc::default(),
        };
        Ok((identities, staged))
    }

    /// Parse the global policy file's `"ext"` object, if it has one: each entry by the enabled
    /// extension it is named after (0016 §6). An entry nobody registered, of one that is not
    /// enabled, over [`MAX_GLOBAL_SECTION_BYTES`] or that its extension refuses fails the load,
    /// as a section in an identity does. Names are shown escaped.
    pub fn parse_global(&self, ext: Option<Value>) -> Result<Globals, String> {
        let entries = match ext {
            None => return Ok(Globals::default()),
            Some(Value::Object(entries)) => entries,
            Some(_) => return Err("ext must be an object keyed by extension name".into()),
        };
        let mut globals = BTreeMap::new();
        for (name, raw) in entries {
            let shown = format!("{:?}", cut(&name, MAX_NAME_SHOWN));
            if !is_identifier(&name) {
                return Err(format!("ext {shown} is not an extension name"));
            }
            let Some(known) = self.known.iter().find(|k| k.name == name) else {
                return Err(format!("ext {shown} belongs to no registered extension"));
            };
            if !known.enabled {
                return Err(format!(
                    "ext {shown} belongs to extension {shown}, which is not enabled"
                ));
            }
            if self.store.is_off(&name) {
                // Disabled since the start: its entry is left unread, as its sections are.
                continue;
            }
            if raw.to_string().len() > MAX_GLOBAL_SECTION_BYTES {
                return Err(format!(
                    "ext {shown} is larger than {MAX_GLOBAL_SECTION_BYTES} bytes"
                ));
            }
            let section = caught("parse_global", || known.extension.parse_global(&raw))
                .and_then(|parsed| parsed)
                .map_err(|e| format!("ext {shown}: {}", crate::control::safe_text(&e, 500)))?;
            globals.insert(name, section);
        }
        Ok(Globals(globals))
    }

    /// Each section by its extension, in identity-name order: the first refusal fails the load.
    fn parse_sections(
        &self,
        taken: Vec<(String, usize, Value)>,
    ) -> Result<Arc<Sections>, IdentitiesError> {
        let mut placed = Vec::with_capacity(taken.len());
        for (identity, at, raw) in taken {
            let rule = &self.rules[at];
            let section = caught("parse_section", || {
                rule.extension.parse_section(&identity, &rule.spec, &raw)
            })
            .and_then(|parsed| parsed)
            .map_err(|e| {
                IdentitiesError::new(format!(
                    "identity {identity:?}: extension \"{}\": section \"{}\": {e}",
                    rule.name, rule.spec
                ))
            })?;
            placed.push(Placed {
                identity,
                extension: rule.name.clone(),
                section,
            });
        }
        Ok(Arc::new(Sections(placed)))
    }

    /// Whether the extension `name` runs: enabled at the start and not disabled since.
    fn runs(&self, name: &str, enabled: bool) -> bool {
        enabled && !self.store.is_off(name)
    }

    /// The extensions that run and have sections, once each.
    fn running(&self) -> Vec<(&str, &Arc<dyn Extension>)> {
        let mut running: Vec<(&str, &Arc<dyn Extension>)> = Vec::new();
        for rule in self.rules.iter().filter(|r| self.runs(&r.name, r.enabled)) {
            if !running.iter().any(|(name, _)| *name == rule.name) {
                running.push((&rule.name, &rule.extension));
            }
        }
        running
    }

    /// Each running extension's `validate_all`, shown the generation the load will have.
    fn validate(&self, sections: &Arc<Sections>) -> Result<(), IdentitiesError> {
        let next = self.store.generation() + 1;
        // The lists and global sections live now: those of this load are published with it.
        let (global, globals) = self.store.global();
        for (name, extension) in self.running() {
            let view = PolicyView {
                sections: sections.clone(),
                global: global.clone(),
                globals: globals.clone(),
                extension: name.into(),
                generation: next,
            };
            caught("validate_all", || extension.validate_all(&view))
                .and_then(|checked| checked)
                .map_err(|e| IdentitiesError::new(format!("extension \"{name}\": {e}")))?;
        }
        Ok(())
    }

    /// Make a parsed load the live one: the generation moves, then each running extension
    /// that declares sections, or had a global section before or now, is told with
    /// `policy_changed`. The load is live by then, so a panic there cannot undo it: it is
    /// returned, one line per extension, for the caller to log, and the next load calls that
    /// extension again.
    pub fn publish(&self, staged: Staged) -> Vec<String> {
        let (_, before) = self.store.global();
        let globals = staged.globals.clone();
        self.store.publish(staged);
        let mut told: Vec<(&str, &Arc<dyn Extension>)> = self.running();
        for known in self.known.iter().filter(|k| self.runs(&k.name, k.enabled)) {
            let global = before.0.contains_key(&known.name) || globals.0.contains_key(&known.name);
            if global && !told.iter().any(|(name, _)| *name == known.name) {
                told.push((&known.name, &known.extension));
            }
        }
        told.into_iter()
            .filter_map(|(name, extension)| {
                let view = self.store.view(&name.into());
                caught("policy_changed", || extension.policy_changed(&view))
                    .err()
                    .map(|panic| format!("extension \"{name}\": {panic}"))
            })
            .collect()
    }
}
