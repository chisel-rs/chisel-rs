//! Policy sections of the extension API (decision 0016 §6): an extension's permissions live in
//! the identities file as opaque sections the core stores and the extension validates, and a
//! reload publishes them all or not at all.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use serde_json::Value;

use super::{AuthMethod, Extension, PolicyView, Principal, Section, SectionSpec};
use crate::identities::{IdentitiesError, Identity, parse_extracting, parse_identities};
use crate::policy::Lists;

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

/// The sections of one load and the global lists that go with them: one snapshot, so that no
/// reader sees a new section next to old lists.
#[derive(Debug, Default)]
struct Current {
    sections: Arc<Sections>,
    global: Arc<Lists>,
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
}

impl PolicyStore {
    /// How many loads have been published; 0 before the first.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// The global lists live now.
    fn global(&self) -> Arc<Lists> {
        let current = self.current.read().unwrap_or_else(PoisonError::into_inner);
        current.global.clone()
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
}

impl Staged {
    /// With the global policy file's lists that were loaded with the identities.
    #[must_use]
    pub fn with_global(mut self, global: Arc<Lists>) -> Staged {
        self.global = global;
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
        for extension in registered {
            let name = extension.capability().name().to_owned();
            let enabled = running.contains(&name);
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
                    taken.push((identity.to_owned(), at, raw));
                }
                Ok(())
            })?
        };
        let sections = self.parse_sections(taken)?;
        self.validate(&sections)?;
        let global = Arc::default();
        Ok((identities, Staged { sections, global }))
    }

    /// Each section by its extension, in identity-name order: the first refusal fails the load.
    fn parse_sections(
        &self,
        taken: Vec<(String, usize, Value)>,
    ) -> Result<Arc<Sections>, IdentitiesError> {
        let mut placed = Vec::with_capacity(taken.len());
        for (identity, at, raw) in taken {
            let rule = &self.rules[at];
            let section = rule
                .extension
                .parse_section(&identity, &rule.spec, &raw)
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

    /// The extensions that run and have sections, once each.
    fn running(&self) -> Vec<(&str, &Arc<dyn Extension>)> {
        let mut running: Vec<(&str, &Arc<dyn Extension>)> = Vec::new();
        for rule in self.rules.iter().filter(|r| r.enabled) {
            if !running.iter().any(|(name, _)| *name == rule.name) {
                running.push((&rule.name, &rule.extension));
            }
        }
        running
    }

    /// Each running extension's `validate_all`, shown the generation the load will have.
    fn validate(&self, sections: &Arc<Sections>) -> Result<(), IdentitiesError> {
        let next = self.store.generation() + 1;
        // The lists live now: those of this load are published with it.
        let global = self.store.global();
        for (name, extension) in self.running() {
            let view = PolicyView {
                sections: sections.clone(),
                global: global.clone(),
                extension: name.into(),
                generation: next,
            };
            extension
                .validate_all(&view)
                .map_err(|e| IdentitiesError::new(format!("extension \"{name}\": {e}")))?;
        }
        Ok(())
    }

    /// Make a parsed load the live one: the generation moves, then each running extension is
    /// told with `policy_changed`.
    pub fn publish(&self, staged: Staged) {
        self.store.publish(staged);
        for (name, extension) in self.running() {
            extension.policy_changed(&self.store.view(&name.into()));
        }
    }
}
