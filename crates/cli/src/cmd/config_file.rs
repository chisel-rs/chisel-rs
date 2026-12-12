//! The config file `chisel client` and `chisel server` read (decision 0015 §17): its settings
//! are the command's long flags, and a flag on the command line wins.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

/// The config file when neither `--config` nor `$CHISEL_CONFIG` names one:
/// `$XDG_CONFIG_HOME/chisel/config.json`, else `~/.config/chisel/config.json` (on Windows,
/// under `%APPDATA%`).
pub fn default_path(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    Some(config_dir(env)?.join("chisel").join("config.json"))
}

/// The user's config directory: `$XDG_CONFIG_HOME`, else `%APPDATA%`, else `~/.config`.
pub fn config_dir(env: &dyn Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let set = |name: &str| env(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    set("XDG_CONFIG_HOME")
        .or_else(|| set("APPDATA"))
        .or_else(|| set("HOME").map(|home| home.join(".config")))
}

/// The file `--config` or `$CHISEL_CONFIG` names, else the default one: where a command
/// writes.
pub fn target(flag: Option<&str>) -> Result<PathBuf, String> {
    named(flag, &|k| std::env::var(k).ok())
        .map(PathBuf::from)
        .or_else(|| default_path(&|k| std::env::var(k).ok()))
        .ok_or_else(|| "no home directory: name a config file with --config".into())
}

/// `--config`, else `$CHISEL_CONFIG`.
fn named(flag: Option<&str>, env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    flag.map(str::to_owned)
        .or_else(|| env("CHISEL_CONFIG").filter(|v| !v.is_empty()))
}

/// A config file's content; empty when there is none to read.
#[derive(Debug, Default)]
pub struct File(Map<String, Value>);

impl File {
    fn read(path: &Path) -> Result<File, String> {
        let name = path.display();
        let text = std::fs::read_to_string(path).map_err(|e| format!("config file {name}: {e}"))?;
        serde_json::from_str(&text)
            .map(File)
            .map_err(|e| format!("config file {name}: {e}"))
    }

    pub fn public_url(&self) -> Option<String> {
        Some(self.0.get("public_url")?.as_str()?.to_owned())
    }

    /// A text setting of the `server` section.
    pub fn server_setting(&self, key: &str) -> Option<String> {
        let section = self.0.get("server")?.as_object()?;
        let value = section
            .get(key)
            .or_else(|| section.get(&key.replace('_', "-")))?;
        Some(value.as_str()?.to_owned())
    }
}

/// The named file, which must load, or the default one if it exists.
pub fn load(flag: Option<&str>) -> Result<File, String> {
    let env = |k: &str| std::env::var(k).ok();
    match named(flag, &env) {
        Some(path) => File::read(Path::new(&path)),
        None => match default_path(&env).filter(|p| p.exists()) {
            Some(path) => File::read(&path),
            None => Ok(File::default()),
        },
    }
}

/// Writes `content` to `path`, private to its owner, making its directory.
pub fn write_private_file(path: &Path, content: &str) -> Result<(), String> {
    let error = |e: std::io::Error| format!("{}: {e}", path.display());
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(dir).map_err(error)?;
    }
    let name = path
        .to_str()
        .ok_or_else(|| format!("{}: not a UTF-8 path", path.display()))?;
    chisel_core::join::write_private(name, content).map_err(error)
}

/// Refuses to replace the settings of a client of another server, unless `force`.
pub fn free_for_client(path: &Path, server: &str, force: bool) -> Result<(), String> {
    if force || !path.exists() {
        return Ok(());
    }
    let file = File::read(path)?;
    let current = file.0.get("client").and_then(|c| c.get("server"));
    match current.and_then(Value::as_str) {
        Some(other) if other != server => Err(format!(
            "{} already joins {other}: use another --config, or --force to replace it",
            path.display()
        )),
        _ => Ok(()),
    }
}

/// Whether the file at `path` has a `name` section.
pub fn has_section(path: &Path, name: &str) -> Result<bool, String> {
    Ok(path.exists() && File::read(path)?.0.contains_key(name))
}

/// Sets `key` in the file's `name` section.
pub fn set_in_section(path: &Path, name: &str, key: &str, value: Value) -> Result<(), String> {
    let mut section = File::read(path)?.0.remove(name).unwrap_or(Value::Null);
    section[key] = value;
    save_value(path, name, section)
}

/// Writes `value` as the file's `name` entry, keeping the rest of the file.
pub fn save_value(path: &Path, name: &str, value: Value) -> Result<(), String> {
    let mut file = match path.exists() {
        true => File::read(path)?,
        false => File::default(),
    };
    file.0.insert(name.to_owned(), value);
    let text = serde_json::to_string_pretty(&file.0).expect("plain data");
    write_private_file(path, &(text + "\n"))
}

/// A command line with its config file read in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expanded {
    pub args: Vec<String>,
    /// The file that was read, to watch for changes.
    pub file: Option<String>,
}

/// `args` (without `argv[0]`, already normalized) with the settings of the config file added
/// for a `client` or `server` command.
pub fn expand(
    args: &[String],
    cmd: &clap::Command,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Expanded, String> {
    let unchanged = || Expanded {
        args: args.to_vec(),
        file: None,
    };
    let Some(name @ ("client" | "server")) = args.first().map(String::as_str) else {
        return Ok(unchanged());
    };
    let Some(sub) = cmd.find_subcommand(name) else {
        return Ok(unchanged());
    };
    let line = Line::read(&args[1..], sub);
    let explicit = named(line.config.as_deref(), env);
    let path = match &explicit {
        Some(path) => path.clone(),
        None => match default_path(env).filter(|p| p.exists()) {
            Some(path) => path.display().to_string(),
            None => return Ok(unchanged()),
        },
    };
    let file = File::read(Path::new(&path))?;
    let section = match file.0.get(name) {
        Some(Value::Object(section)) => section,
        Some(_) => return Err(format!("config file {path}: \"{name}\" is not an object")),
        None if explicit.is_none() => return Ok(unchanged()),
        None => return Err(format!("config file {path} has no \"{name}\" section")),
    };
    // The default file is not for a command that says which server it means.
    if explicit.is_none() && name == "client" && line.positional {
        return Ok(unchanged());
    }
    let mut flags = Vec::new();
    let mut server = None;
    let mut remotes = Vec::new();
    for (key, value) in section {
        let bad = |why: &str| format!("config file {path}: \"{name}\": {why}");
        let values = match value {
            Value::Array(list) => list.iter().collect(),
            one => vec![one],
        };
        let long = key.replace('_', "-");
        if name == "client" && (long == "server" || long == "remotes") {
            for value in values {
                let text = value
                    .as_str()
                    .ok_or_else(|| bad(&format!("{key:?} is not text")))?;
                match long.as_str() {
                    "server" => server = Some(text.to_owned()),
                    _ => remotes.push(text.to_owned()),
                }
            }
            continue;
        }
        let arg = sub
            .get_arguments()
            .find(|a| a.get_long() == Some(long.as_str()) && long != "config")
            .ok_or_else(|| bad(&format!("unknown setting {key:?}")))?;
        let from_env = arg
            .get_env()
            .and_then(|v| v.to_str())
            .and_then(env)
            .is_some();
        if line.given.contains(&long) || from_env {
            continue;
        }
        for value in values {
            match value {
                Value::Bool(on) if !arg.get_action().takes_values() => {
                    if *on {
                        flags.push(format!("--{long}"));
                    }
                }
                Value::String(text) => flags.push(format!("--{long}={text}")),
                Value::Number(n) => flags.push(format!("--{long}={n}")),
                _ => return Err(bad(&format!("{key:?} has the wrong type"))),
            }
        }
    }
    let mut out = vec![name.to_owned()];
    out.append(&mut flags);
    out.extend_from_slice(&args[1..]);
    if !line.positional && name == "client" {
        out.extend(server.into_iter().chain(remotes));
    }
    Ok(Expanded {
        args: out,
        file: Some(path),
    })
}

/// What a command line already says.
#[derive(Default)]
struct Line {
    /// The long names of the flags given.
    given: HashSet<String>,
    positional: bool,
    config: Option<String>,
}

impl Line {
    fn read(args: &[String], sub: &clap::Command) -> Line {
        let mut line = Line::default();
        let mut rest = args.iter();
        while let Some(arg) = rest.next() {
            let (flag, inline) = match arg.split_once('=') {
                Some((flag, value)) => (flag, Some(value)),
                None => (arg.as_str(), None),
            };
            let found = if arg == "--" {
                line.positional |= rest.next().is_some();
                break;
            } else if let Some(long) = flag.strip_prefix("--") {
                sub.get_arguments().find(|a| a.get_long() == Some(long))
            } else if let Some(short) = flag.strip_prefix('-').and_then(|f| f.chars().next()) {
                sub.get_arguments().find(|a| a.get_short() == Some(short))
            } else {
                line.positional = true;
                continue;
            };
            let Some(found) = found else { continue };
            let Some(long) = found.get_long() else {
                continue;
            };
            line.given.insert(long.to_owned());
            // `-p9000` and `--port=9000` carry their value; `--port 9000` is the next one.
            let joined = !flag.starts_with("--") && flag.len() > 2;
            if !found.get_action().takes_values() || joined {
                continue;
            }
            let value = inline.or_else(|| rest.next().map(String::as_str));
            if long == "config" {
                line.config = value.map(str::to_owned);
            }
        }
        line
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn file(name: &str, content: &str) -> String {
        let dir = std::env::temp_dir().join(format!("chisel-config-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn expanded(list: &[&str], env: &[(&str, &str)]) -> Result<Vec<String>, String> {
        let env = |name: &str| {
            env.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
        };
        expand(&args(list), &crate::Cli::command(), &env).map(|e| e.args)
    }

    const CLIENT: &str = r#"{"client": {"server": "http://example.com", "remotes": ["3000"],
        "extended": true, "vpn-offer": ["10.0.0.0/24", "10.1.0.0/24"], "keepalive": "9s",
        "max_retry_count": 3, "verbose": false}}"#;

    #[test]
    fn the_file_gives_the_flags_and_positionals() {
        let path = file("full", CLIENT);
        let got = expanded(&["client", "--config", &path], &[]).unwrap();
        for want in [
            "--extended",
            "--vpn-offer=10.0.0.0/24",
            "--vpn-offer=10.1.0.0/24",
            "--keepalive=9s",
            "--max-retry-count=3",
        ] {
            assert!(got.contains(&want.to_string()), "{want}: {got:?}");
        }
        assert!(!got.contains(&"--verbose".to_string()), "{got:?}");
        assert!(
            got.ends_with(&args(&["http://example.com", "3000"])),
            "{got:?}"
        );
    }

    #[test]
    fn a_flag_and_a_set_variable_win_over_the_file() {
        let path = file(
            "win",
            r#"{"client": {"keepalive": "9s", "auth": "a:b", "server": "x"}}"#,
        );
        let got = expanded(&["client", "--config", &path, "--keepalive", "1s"], &[]).unwrap();
        assert!(!got.contains(&"--keepalive=9s".to_string()), "{got:?}");
        assert!(got.contains(&"--auth=a:b".to_string()), "{got:?}");
        let got = expanded(&["client", "--config", &path], &[("AUTH", "c:d")]).unwrap();
        assert!(!got.contains(&"--auth=a:b".to_string()), "{got:?}");
    }

    #[test]
    fn a_named_server_replaces_the_files_server_and_remotes() {
        let path = file("named", CLIENT);
        let got = expanded(&["client", "--config", &path, "http://other", "9"], &[]).unwrap();
        assert!(!got.contains(&"http://example.com".to_string()), "{got:?}");
        assert!(got.ends_with(&args(&["http://other", "9"])), "{got:?}");
    }

    #[test]
    fn the_default_file_is_not_read_for_a_command_that_names_its_server() {
        let path = file("default", CLIENT);
        // The config directory is injected, and built with `Path`: Windows separators.
        let home = std::path::Path::new(&path).parent().unwrap();
        std::fs::create_dir_all(home.join("chisel")).unwrap();
        std::fs::copy(&path, home.join("chisel").join("config.json")).unwrap();
        let env = [("XDG_CONFIG_HOME", home.to_str().unwrap())];
        let named = ["client", "http://other", "9"];
        assert_eq!(expanded(&named, &env).unwrap(), args(&named));
        let bare = expanded(&["client", "-v"], &env).unwrap();
        assert!(
            bare.ends_with(&args(&["http://example.com", "3000"])),
            "{bare:?}"
        );
        // No `server` section: `chisel server` is as it was.
        assert_eq!(expanded(&["server"], &env).unwrap(), args(&["server"]));
        // `$CHISEL_CONFIG` names a file as `--config` does.
        let env = [("CHISEL_CONFIG", path.as_str())];
        assert!(expanded(&["client"], &env).unwrap().len() > 1);
    }

    #[test]
    fn a_servers_flags_beat_its_section() {
        let path = file("server", r#"{"server": {"port": "9000", "socks5": true}}"#);
        let got = expanded(&["server", "--config", &path, "-p", "1"], &[]).unwrap();
        assert!(got.contains(&"--socks5".to_string()), "{got:?}");
        assert!(!got.iter().any(|a| a.starts_with("--port")), "{got:?}");
    }

    #[test]
    fn a_bad_file_says_what_is_wrong() {
        let unknown = file("unknown", r#"{"client": {"colour": "red"}}"#);
        let err = expanded(&["client", "--config", &unknown], &[]).unwrap_err();
        assert!(err.contains("colour"), "{err}");
        let json = file("json", "{");
        assert!(expanded(&["client", "--config", &json], &[]).is_err());
        let empty = file("empty", "{}");
        let err = expanded(&["server", "--config", &empty], &[]).unwrap_err();
        assert!(err.contains("server"), "{err}");
        assert!(expanded(&["client", "--config", "/nonexistent/c.json"], &[]).is_err());
        // Other commands are left alone.
        let list = ["mapping", "list"];
        assert_eq!(expanded(&list, &[]).unwrap(), args(&list));
    }
}
