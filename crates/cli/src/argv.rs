//! Go-compatible argv: rewrite the command line the way jpillora/opts reads it
//! (single-dash long flags, values that start with a dash) into what clap expects.

/// Go's flag package (B-011) accepts `-name` as well as `--name`: rewrite every
/// single-dash long flag (`-port`, `-keepalive=5s`) to the double-dash form clap
/// expects. One-letter flags (`-p`, `-v`, `-h`) and everything after `--` stay.
///
/// A flag that takes a value takes the next argument as that value whatever it
/// looks like (B-012, jpillora/opts `parseFlags`), so that argument is never
/// rewritten, and one starting with a dash (`-10`) is joined as `--name=-10` so
/// clap cannot read it as a flag. `cmd` is the clap command being parsed; the
/// first non-flag argument selects its subcommand.
pub fn normalize_args(args: &[String], cmd: &clap::Command) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut current = cmd;
    let mut rest = args.iter();
    while let Some(a) = rest.next() {
        if a == "--" {
            out.push(a.clone());
            out.extend(rest.by_ref().cloned());
            break;
        }
        let long = a.starts_with('-') && !a.starts_with("--") && a.len() > 2;
        let arg = if long { format!("-{a}") } else { a.clone() };
        if !arg.starts_with('-') {
            if let Some(sub) = current.find_subcommand(&arg) {
                current = sub;
            }
            out.push(arg);
            continue;
        }
        if arg.contains('=') || !takes_value(current, &arg) {
            out.push(arg);
            continue;
        }
        match rest.next() {
            Some(value) if value.starts_with('-') => out.push(format!("{arg}={value}")),
            Some(value) => out.extend([arg, value.clone()]),
            None => out.push(arg),
        }
    }
    out
}

/// Whether `flag` (`--name` or `-n`) names an argument of `cmd` that takes a value.
fn takes_value(cmd: &clap::Command, flag: &str) -> bool {
    let found = match flag.strip_prefix("--") {
        Some(long) => cmd.get_arguments().find(|a| a.get_long() == Some(long)),
        None => {
            let mut chars = flag[1..].chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) => cmd.get_arguments().find(|a| a.get_short() == Some(c)),
                _ => None,
            }
        }
    };
    found.is_some_and(|a| a.get_action().takes_values())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn normalizes_single_dash_long_flags_only() {
        let n = normalize_args(
            &args(&[
                "server",
                "-port",
                "1",
                "-keepalive=5s",
                "-p",
                "2",
                "-",
                "--x",
                "--",
                "-y",
            ]),
            &<crate::cli::Cli as clap::CommandFactory>::command(),
        );
        assert_eq!(
            n,
            args(&[
                "server",
                "--port",
                "1",
                "--keepalive=5s",
                "-p",
                "2",
                "-",
                "--x",
                "--",
                "-y"
            ])
        );
    }
}
