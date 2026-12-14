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

    /// An extension's own flags (decision 0016 §8, amendment A11, crs-ljgs): declared with
    /// `Extension::flags`, offered as `--<extension>-<flag>` on `server` and `client`.
    #[cfg(feature = "ext")]
    mod own_flags {
        use super::*;
        use crate::cmd::follow::{Refused, checked};
        use chisel_rs::ext::{Capability, Error, Flag};

        struct Flagged {
            name: &'static str,
            flags: Vec<Flag>,
        }

        impl Extension for Flagged {
            fn capability(&self) -> Capability {
                Capability::new(self.name, &[1])
            }
            fn init(&self, _: &serde_json::Value) -> Result<(), Error> {
                Ok(())
            }
            fn flags(&self) -> Vec<Flag> {
                self.flags.clone()
            }
        }

        fn flagged(name: &'static str, flags: Vec<Flag>) -> Arc<dyn Extension> {
            Arc::new(Flagged { name, flags })
        }

        fn demo() -> Registry {
            Registry::new().register(flagged(
                "demo",
                vec![
                    Flag::text("greeting", "What to say"),
                    Flag::switch("loud", "Say it loudly"),
                    Flag::list("tap", "A TAP to use (repeatable)"),
                    Flag::text("token", "The token").secret(),
                ],
            ))
        }

        fn words(line: &str) -> Vec<String> {
            line.split_whitespace().map(str::to_owned).collect()
        }

        /// `chisel <line>` checked as the CLI checks it: the command, or the refusal's text.
        fn check(line: &str, registry: &Registry) -> Result<crate::cli::Command, String> {
            match checked(&words(line), registry) {
                Ok(cli) => Ok(cli.command.expect("a command")),
                Err(Refused::Parse(e)) => Err(e.to_string()),
                Err(Refused::Flags(m)) => Err(m),
            }
        }

        /// The settings object `demo` is started with, after `line` on either command.
        fn settings_of(line: &str, registry: &Registry) -> serde_json::Value {
            match check(line, registry).unwrap_or_else(|e| panic!("{line}: {e}")) {
                crate::cli::Command::Server(a) => {
                    let mut config = chisel_rs::server::Config::default();
                    a.ext.apply(registry, &mut config).unwrap();
                    config.extension_settings["demo"].clone()
                }
                crate::cli::Command::Client(a) => {
                    let mut config = chisel_rs::client::Config::default();
                    a.ext.apply(registry, &mut config).unwrap();
                    config.extension_settings["demo"].clone()
                }
                _ => unreachable!(),
            }
        }

        const SERVER: &str = "server --extended --extension demo";
        const CLIENT: &str = "client --extended --extension demo http://127.0.0.1:1 3000";

        #[test]
        fn a_flag_sets_its_key_in_the_settings_on_both_commands() {
            let flags = "--demo-greeting hi --demo-loud --demo-tap a --demo-tap b";
            for command in [SERVER, CLIENT] {
                let (head, tail) = command.split_at(command.find(" http").unwrap_or(command.len()));
                let line = format!("{head} {flags}{tail}");
                assert_eq!(
                    settings_of(&line, &demo()),
                    serde_json::json!({"greeting": "hi", "loud": true, "tap": ["a", "b"]}),
                    "{line}"
                );
            }
        }

        #[test]
        fn single_dash_works_as_for_every_flag() {
            assert_eq!(
                settings_of(&format!("{SERVER} -demo-greeting hi"), &demo()),
                serde_json::json!({"greeting": "hi"})
            );
        }

        #[test]
        fn a_flag_wins_over_the_settings_file() {
            let path = std::env::temp_dir()
                .join(format!("chisel-ext-flags-{}.json", std::process::id()));
            std::fs::write(&path, r#"{"demo": {"greeting": "file", "level": 3}}"#).unwrap();
            let line = format!(
                "{SERVER} --extension-settings {} --demo-greeting hi",
                path.display()
            );
            let got = settings_of(&line, &demo());
            let _ = std::fs::remove_file(&path);
            assert_eq!(got, serde_json::json!({"greeting": "hi", "level": 3}));
        }

        #[test]
        fn a_flag_needs_its_extension_enabled_and_extended() {
            assert_eq!(
                check("server --extended --demo-greeting hi", &demo()).err(),
                Some("flag --demo-greeting needs --extension demo".into())
            );
            assert_eq!(
                check("server --extension demo --demo-greeting hi", &demo()).err(),
                Some("flag --extension requires --extended".into())
            );
            assert_eq!(
                check("server --demo-greeting hi", &demo()).err(),
                Some("flag --demo-greeting requires --extended".into())
            );
        }

        #[test]
        fn an_undeclared_flag_stays_an_error() {
            let e = check(&format!("{SERVER} --demo-nope x"), &demo()).unwrap_err();
            assert!(e.contains("--demo-nope"), "{e}");
            // The stock chisel registers nothing, so it has no extension flag at all.
            assert!(check(&format!("{SERVER} --demo-greeting hi"), &Registry::new()).is_err());
        }

        /// The usage error `--demo-<flag> <value>` gets on `server`.
        fn refusal(flag: &str, value: &str) -> String {
            let line = [words(SERVER), vec![format!("--demo-{flag}"), value.to_owned()]].concat();
            match checked(&line, &demo()) {
                Err(Refused::Flags(m)) => m,
                Err(Refused::Parse(e)) => panic!("not a flag check: {e}"),
                Ok(_) => panic!("--demo-{flag} {value:?} was accepted"),
            }
        }

        #[test]
        fn a_value_is_bounded_and_shown_escaped() {
            let e = refusal("greeting", "red\u{1b}[31m");
            assert!(e.starts_with("flag --demo-greeting: invalid value"), "{e}");
            assert!(e.contains(r"\u{1b}"), "escaped: {e}");
            assert!(!e.contains('\u{1b}'), "{e:?}");
            let e = refusal("greeting", &"x".repeat(MAX_FLAG_VALUE + 1));
            assert!(e.contains(&format!("longer than {MAX_FLAG_VALUE} bytes")), "{e}");
            assert!(e.len() < 200, "the value is not quoted whole: {} bytes", e.len());
            let mut line = words(SERVER);
            for _ in 0..=MAX_FLAG_VALUES {
                line.extend(["--demo-tap".to_owned(), "t".to_owned()]);
            }
            match checked(&line, &demo()) {
                Err(Refused::Flags(e)) => assert!(
                    e.contains(&format!("more than {MAX_FLAG_VALUES} values")),
                    "{e}"
                ),
                _ => panic!("{} values were accepted", MAX_FLAG_VALUES + 1),
            }
        }

        #[test]
        fn a_secret_value_is_never_shown() {
            let e = refusal("token", "hunter2\u{7}");
            assert!(e.starts_with("flag --demo-token: invalid value"), "{e}");
            assert!(!e.contains("hunter2"), "{e}");
            assert!(e.contains("not shown"), "{e}");
        }

        #[test]
        fn a_secret_on_the_command_line_is_warned_about_and_has_an_env_form() {
            let typed = words(&format!("{SERVER} --demo-token t0ken"));
            let warnings = secret_warnings(&typed, &demo());
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            for words in ["--demo-token", "CHISEL_EXT_DEMO_TOKEN", "--extension-settings"] {
                assert!(warnings[0].contains(words), "{}", warnings[0]);
            }
            assert!(!warnings[0].contains("t0ken"), "{}", warnings[0]);
            let typed = words(&format!("{SERVER} --demo-greeting hi"));
            assert!(secret_warnings(&typed, &demo()).is_empty());
            let command = command_with(&demo());
            for sub in ["server", "client"] {
                let token = command
                    .find_subcommand(sub)
                    .unwrap()
                    .get_arguments()
                    .find(|a| a.get_long() == Some("demo-token"))
                    .unwrap_or_else(|| panic!("{sub} has no --demo-token"));
                assert_eq!(
                    token.get_env().and_then(|e| e.to_str()),
                    Some("CHISEL_EXT_DEMO_TOKEN"),
                    "{sub}"
                );
            }
        }

        #[test]
        fn a_flag_never_shadows_another() {
            assert_eq!(demo().check_flags(), Ok(()));
            let tls = Registry::new().register(flagged("tls", vec![Flag::text("ca", "CA")]));
            let e = tls.check_flags().unwrap_err();
            assert!(e.contains("--tls-ca") && e.contains("already a flag"), "{e}");
            let both = Registry::new()
                .register(flagged("a-b", vec![Flag::text("c", "C")]))
                .register(flagged("a", vec![Flag::text("b-c", "C")]));
            let e = both.check_flags().unwrap_err();
            assert!(e.contains("--a-b-c") && e.contains("already a flag"), "{e}");
            let twice = Registry::new().register(flagged(
                "demo",
                vec![Flag::text("x", "X"), Flag::switch("x", "X")],
            ));
            assert!(twice.check_flags().unwrap_err().contains("--demo-x"));
            let bad = Registry::new().register(flagged("demo", vec![Flag::text("Bad_name", "X")]));
            let e = bad.check_flags().unwrap_err();
            assert!(e.contains(r#""Bad_name""#), "{e}");
        }

        #[test]
        fn the_help_lists_each_flag_on_both_commands() {
            for command in ["server", "client"] {
                let text = crate::help::for_args(&words(&format!("{command} --help")), "v", &demo())
                    .expect("help");
                for words in ["--demo-greeting", "What to say", "--demo-token", "extension demo"] {
                    assert!(text.contains(words), "{command}: no {words:?} in\n{text}");
                }
            }
        }
    }
}
