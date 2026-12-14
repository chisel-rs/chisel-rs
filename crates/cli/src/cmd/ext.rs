//! The extension API's flags (decision 0016 §8): `--extension NAME` and
//! `--extension-settings FILE`, the same on `server` and `client` (0017). Every build has
//! them, so the help is one text; a build without the `ext` feature refuses them at start, as
//! `--vpn-tun-fd` is refused without `vpn`. The extensions themselves come from the binary,
//! through `cli::run_with`: the stock `chisel` registers none.

#[cfg(feature = "ext")]
use std::collections::BTreeMap;
#[cfg(feature = "ext")]
use std::sync::Arc;

#[cfg(feature = "ext")]
use chisel_rs::ext::Extension;
use clap::Args;

/// The most bytes `--extension-settings` reads; a larger file is refused, not cut.
#[cfg(feature = "ext")]
pub const MAX_SETTINGS_BYTES: usize = 1 << 20;

/// The extensions a binary registered through `cli::run_with` (decision 0016 §8): what
/// `--extension NAME` may enable. Nothing in the binary is discovered: an extension is here
/// only because the binary's author put it here (0016 §9).
#[derive(Clone, Default)]
pub struct Registry {
    #[cfg(feature = "ext")]
    extensions: Vec<Arc<dyn Extension>>,
}

#[cfg(feature = "ext")]
impl Registry {
    /// No extension registered: the stock `chisel`.
    pub fn new() -> Registry {
        Registry::default()
    }

    /// Adds `extension`. Registering does not enable it: `--extension NAME` does, and the
    /// library checks every registered one at start, enabled or not.
    #[must_use]
    pub fn register(mut self, extension: Arc<dyn Extension>) -> Registry {
        self.extensions.push(extension);
        self
    }

    /// The registered extensions' capability names, in the order registered.
    pub fn names(&self) -> Vec<String> {
        self.extensions
            .iter()
            .map(|e| e.capability().name().to_owned())
            .collect()
    }
}

impl std::fmt::Debug for Registry {
    /// The names only: an extension is opaque.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut list = f.debug_list();
        #[cfg(feature = "ext")]
        list.entries(self.names());
        list.finish()
    }
}

/// `--extension` and `--extension-settings`, flattened into both commands' flags.
#[derive(Args, Debug, Clone, Default)]
pub struct ExtArgs {
    /// Run the registered extension NAME (repeatable; decision 0016 §8); requires --extended.
    #[arg(long = "extension", value_name = "NAME")]
    pub extension: Vec<String>,
    /// The extensions' settings: a JSON object keyed by extension name, read once at start;
    /// requires --extended.
    #[arg(long, value_name = "FILE")]
    pub extension_settings: Option<String>,
}

impl ExtArgs {
    /// The flags given, with their names, for the `--extended` check (decision 0005 §1).
    pub fn flags(&self) -> [(bool, &'static str); 2] {
        [
            (!self.extension.is_empty(), "--extension"),
            (self.extension_settings.is_some(), "--extension-settings"),
        ]
    }

    /// The flags' own usage errors, checked before anything is read: a name that is not a
    /// short lowercase identifier (0005 §4), a settings path that is empty or holds a control
    /// character. Each names its flag and shows the value escaped.
    pub fn usage_errors(&self) -> Result<(), String> {
        if let Some(name) = self
            .extension
            .iter()
            .find(|n| !chisel_core::extensions::is_identifier(n))
        {
            return Err(format!(
                "flag --extension: invalid name {name:?}: a short lowercase identifier (a-z, \
                 0-9 and -, starting with a letter, at most 32)"
            ));
        }
        match self.extension_settings.as_deref() {
            Some(path) if path.is_empty() || path.chars().any(char::is_control) => Err(format!(
                "flag --extension-settings: invalid path {path:?}: empty, or holds a control \
                 character"
            )),
            _ => Ok(()),
        }
    }

    /// At start: the registered extensions, the enabled names and the settings file, into
    /// `config`. The library then checks them (0016 §8: an unregistered name, settings for
    /// one, a failed `init`). Without the `ext` feature, a flag given is refused.
    #[cfg(feature = "ext")]
    pub fn apply(&self, registry: &Registry, config: &mut impl ExtConfig) -> Result<(), String> {
        let settings = match self.extension_settings.as_deref() {
            Some(path) => read_settings(path)?,
            None => BTreeMap::new(),
        };
        config.set_extensions(
            registry.extensions.clone(),
            self.extension.clone(),
            settings,
        );
        Ok(())
    }

    #[cfg(not(feature = "ext"))]
    pub fn apply(&self, _: &Registry, _: &mut impl ExtConfig) -> Result<(), String> {
        match self.flags().into_iter().find(|(given, _)| *given) {
            Some((_, flag)) => Err(format!(
                "flag {flag} needs a chisel built with the ext feature"
            )),
            None => Ok(()),
        }
    }
}

/// A config that takes extensions: the server's and the client's, the same fields.
pub trait ExtConfig {
    #[cfg(feature = "ext")]
    fn set_extensions(
        &mut self,
        extensions: Vec<Arc<dyn Extension>>,
        enabled: Vec<String>,
        settings: BTreeMap<String, serde_json::Value>,
    );
}

/// Implements [`ExtConfig`] for a config with the library's extension fields.
macro_rules! ext_config {
    ($($config:ty),*) => {$(
        impl ExtConfig for $config {
            #[cfg(feature = "ext")]
            fn set_extensions(
                &mut self,
                extensions: Vec<Arc<dyn Extension>>,
                enabled: Vec<String>,
                settings: BTreeMap<String, serde_json::Value>,
            ) {
                self.extensions = extensions;
                self.enabled_extensions = enabled;
                self.extension_settings = settings;
            }
        }
    )*};
}
ext_config!(chisel_rs::server::Config, chisel_rs::client::Config);

/// `--extension-settings FILE`: a regular file (a FIFO would block the start) holding a JSON
/// object keyed by extension names, at most [`MAX_SETTINGS_BYTES`]. It may hold an
/// extension's secrets, so it is warned about as the identities file is when others can read
/// or write it, and no error quotes it: they name the flag, the path (escaped) and a line and
/// column.
#[cfg(feature = "ext")]
fn read_settings(path: &str) -> Result<BTreeMap<String, serde_json::Value>, String> {
    let what = "extension settings file";
    let warnings = [
        chisel_core::fsperm::secret_file_warning(path, what, "it can hold the extensions' secrets"),
        chisel_core::fsperm::world_writable_warning(
            path,
            what,
            "anyone could change what the extensions do",
        ),
    ];
    for warning in warnings.into_iter().flatten() {
        chisel_core::log::print_stamped(&warning);
    }
    let flag = format!("flag --extension-settings {path:?}");
    let text =
        chisel_core::fsperm::read_regular_file(path, MAX_SETTINGS_BYTES).map_err(|e| {
            match e.kind() {
                std::io::ErrorKind::InvalidInput => format!("{flag} is not a regular file"),
                std::io::ErrorKind::FileTooLarge => {
                    format!("{flag} is larger than {MAX_SETTINGS_BYTES} bytes")
                }
                _ => format!("{flag}: {e}"),
            }
        })?;
    let map = match serde_json::from_str(&text) {
        Ok(serde_json::Value::Object(map)) => map,
        Ok(_) => {
            return Err(format!(
                "{flag} must be a JSON object keyed by extension name"
            ));
        }
        Err(e) => {
            return Err(format!(
                "{flag} is not valid JSON (line {}, column {})",
                e.line(),
                e.column()
            ));
        }
    };
    // A key is not quoted back: the file is the operator's, but its keys may be anything.
    if !map
        .keys()
        .all(|k| chisel_core::extensions::is_identifier(k))
    {
        return Err(format!(
            "{flag} holds a key that is not an extension name (a short lowercase identifier)"
        ));
    }
    Ok(map.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(names: &[&str], settings: Option<&str>) -> ExtArgs {
        ExtArgs {
            extension: names.iter().map(|n| n.to_string()).collect(),
            extension_settings: settings.map(str::to_owned),
        }
    }

    #[test]
    fn names_are_short_lowercase_identifiers() {
        assert_eq!(
            args(&["example", "vpn-l2"], Some("ext.json")).usage_errors(),
            Ok(())
        );
        for bad in ["", "Example", "2fa", "a_b", "x".repeat(33).as_str()] {
            let e = args(&[bad], None).usage_errors().unwrap_err();
            assert!(
                e.starts_with(&format!("flag --extension: invalid name {bad:?}")),
                "{e}"
            );
        }
    }

    #[test]
    fn a_settings_path_is_not_empty_and_holds_no_control_character() {
        for bad in ["", "a\u{7}b", "a\tb"] {
            let e = args(&[], Some(bad)).usage_errors().unwrap_err();
            assert!(
                e.starts_with(&format!("flag --extension-settings: invalid path {bad:?}")),
                "{e}"
            );
        }
    }

    #[cfg(not(feature = "ext"))]
    #[test]
    fn without_the_feature_a_given_flag_is_refused_and_none_is_fine() {
        let mut config = chisel_rs::server::Config::default();
        let registry = Registry::default();
        assert_eq!(args(&[], None).apply(&registry, &mut config), Ok(()));
        assert_eq!(
            args(&[], Some("ext.json")).apply(&registry, &mut config),
            Err("flag --extension-settings needs a chisel built with the ext feature".into())
        );
    }

    #[cfg(feature = "ext")]
    #[test]
    fn the_registry_names_and_settings_reach_both_configs() {
        use chisel_rs::ext::{Capability, Error};
        struct Demo;
        impl Extension for Demo {
            fn capability(&self) -> Capability {
                Capability::new("demo", &[1])
            }
            fn init(&self, _: &serde_json::Value) -> Result<(), Error> {
                Ok(())
            }
        }
        let path =
            std::env::temp_dir().join(format!("chisel-ext-args-{}.json", std::process::id()));
        std::fs::write(&path, r#"{"demo": {"level": 3}}"#).unwrap();
        let path = path.to_string_lossy().into_owned();
        let registry = Registry::new().register(Arc::new(Demo));
        let args = args(&["demo"], Some(&path));
        let mut server = chisel_rs::server::Config::default();
        args.apply(&registry, &mut server).unwrap();
        let mut client = chisel_rs::client::Config::default();
        args.apply(&registry, &mut client).unwrap();
        let _ = std::fs::remove_file(&path);
        let want = BTreeMap::from([("demo".to_string(), serde_json::json!({"level": 3}))]);
        assert_eq!(server.enabled_extensions, ["demo"]);
        assert_eq!(server.extension_settings, want);
        assert_eq!(server.extensions.len(), 1);
        assert_eq!(client.enabled_extensions, ["demo"]);
        assert_eq!(client.extension_settings, want);
        assert_eq!(client.extensions.len(), 1);
    }
}
