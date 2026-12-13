//! Go (RE2) to Rust `regex` pattern translation.
//!
//! The pattern is re-read the way Go's regexp/syntax parser reads it and
//! written back in Rust syntax, so that Rust accepts exactly the patterns Go
//! accepts and they match the same text. Differences handled: `\d \w \s \b`
//! (and negations) are ASCII-only in Go but Unicode in Rust; `\Q..\E` is
//! unsupported in Rust; Go rejects repeat counts above 1000 and stacked
//! repeats (`a**`). Bracket expressions are re-read item by item and written
//! out as the explicit code points Go gives them: Rust's class set operators
//! (`&&`, `--`, `~~`) are plain characters in Go, and Go has its own escapes
//! (octal, `\p{^Name}`) and rejections (unknown POSIX names, `\Q`, reversed
//! ranges). Groups take only Go's flags (`i`, `m`, `s`, `U`) and Go's group
//! names; `\p` names resolve as Go resolves them and match Go's code points
//! (see `unicode`). Case folding is Go's too (see `fold`): `(?i)` is never
//! passed to Rust, and under it every character and class is written out with
//! the characters Go folds it to. Surrogate code points, which Go accepts and
//! never matches, become classes matching nothing. The authfile cases in
//! `fixtures/users.json` hold Go's verdicts.

mod fold;
mod unicode;
pub(crate) use unicode::in_category;
#[rustfmt::skip]
mod unicode_tables;

use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, HirKind};

const DIGIT: &str = "0-9";
const WORD: &str = "0-9A-Za-z_";
const SPACE: &str = r"\t\n\f\r ";
const MAX_REPEAT: u64 = 1000;
const MAX_CODE_POINT: u32 = 0x10FFFF;
/// A Rust class matching no character.
const NOTHING: &str = r"[^\x{0}-\x{10FFFF}]";

/// Ranges of an ASCII Perl class, by its lowercase letter.
fn perl_class(letter: char) -> Option<&'static str> {
    match letter.to_ascii_lowercase() {
        'd' => Some(DIGIT),
        'w' => Some(WORD),
        's' => Some(SPACE),
        _ => None,
    }
}

/// Rewrite a Go pattern into an equivalent Rust pattern, or `None` if Go
/// would reject it.
pub fn translate(pattern: &str) -> Option<String> {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    // Go refuses a repeat operator straight after another one (`a**`).
    let mut after_repeat = false;
    // A flag-only group (`(?i)`) pushes nothing in Go, so a repeat straight
    // after it applies to the atom before it: its flags are held back until
    // something else is written, and go after such a repeat.
    let mut pending_flags = String::new();
    // Whether `(?i)` is on, and its state outside each open group.
    let mut fold = false;
    let mut outer_folds = Vec::new();
    while let Some(&c) = chars.peek() {
        let mark = out.len();
        let mut repeated = false;
        match c {
            '(' => {
                chars.next();
                let (group, folds) = group(&mut chars)?;
                match group {
                    Group::Open(open) => {
                        outer_folds.push(fold);
                        out.push_str(&open);
                    }
                    Group::Flags(flags) => pending_flags.push_str(&flags),
                }
                fold = folds.unwrap_or(fold);
            }
            ')' => {
                chars.next();
                fold = outer_folds.pop().unwrap_or(fold);
                out.push(c);
            }
            '\\' => translate_escape(&mut chars, fold, &mut out)?,
            '[' => {
                chars.next();
                translate_class(&mut chars, fold, &mut out)?;
            }
            '{' => {
                chars.next();
                match repeat(&mut chars)? {
                    Some(counts) => {
                        out.push_str(&counts);
                        repeated = true;
                    }
                    None => out.push_str(r"\{"),
                }
            }
            '*' | '+' | '?' => {
                chars.next();
                out.push(c);
                repeated = true;
            }
            _ => {
                chars.next();
                match fold.then(|| fold::orbit(c.into())).flatten() {
                    Some(orbit) => push_code_points(&orbit, &mut out),
                    None => out.push(c),
                }
            }
        }
        if repeated {
            if after_repeat {
                return None;
            }
            // A `?` after a repeat makes it lazy; it is not a second repeat.
            if chars.next_if_eq(&'?').is_some() {
                out.push('?');
            }
            out.push_str(&pending_flags);
            pending_flags.clear();
        } else if out.len() > mark {
            out.insert_str(mark, &pending_flags);
            pending_flags.clear();
        }
        after_repeat = repeated;
    }
    out.push_str(&pending_flags);
    Some(out)
}

/// What a `(` starts, as Go's `parsePerlFlags` reads it.
enum Group {
    /// A group to write as is: a capture or a `(?flags:` group.
    Open(String),
    /// A flag-only group such as `(?i)` (empty if it changes nothing).
    Flags(String),
}

/// Read a group opening; `chars` follows the `(`. Go has only the flags
/// `i`, `m`, `s` and `U`, and names groups with ASCII letters, digits and
/// `_`. A named group becomes a plain capture: names never affect a match,
/// and Go allows a leading digit and a repeated name, which Rust does not.
/// The `i` flag is not written: it is returned instead, `Some(on)` if the
/// group turns `(?i)` on or off, for the translation to fold as Go does.
fn group(chars: &mut Chars<'_>) -> Option<(Group, Option<bool>)> {
    if chars.next_if_eq(&'?').is_none() {
        return Some((Group::Open("(".to_owned()), None));
    }
    if chars.next_if_eq(&'<').is_some() || starts_with(chars, "P<") && chars.nth(1).is_some() {
        let name = closed_by(chars, '>')?;
        let valid = !name.is_empty() && name.chars().all(|c| c == '_' || c.is_ascii_alphanumeric());
        return valid.then(|| (Group::Open("(".to_owned()), None));
    }
    let (mut on, mut off) = (String::new(), String::new());
    let (mut negated, mut saw_flag) = (false, false);
    loop {
        match chars.next()? {
            flag @ ('i' | 'm' | 's' | 'U') => {
                let set = if negated { &mut off } else { &mut on };
                if !set.contains(flag) {
                    set.push(flag);
                }
                saw_flag = true;
            }
            '-' if !negated => (negated, saw_flag) = (true, false),
            end @ (':' | ')') => {
                if negated && !saw_flag {
                    return None;
                }
                // Turning a flag off wins: `(?i-i)` leaves it off.
                on.retain(|flag| !off.contains(flag));
                let folds = if off.contains('i') {
                    Some(false)
                } else {
                    on.contains('i').then_some(true)
                };
                on.retain(|flag| flag != 'i');
                off.retain(|flag| flag != 'i');
                let flags = if off.is_empty() {
                    on
                } else {
                    format!("{on}-{off}")
                };
                let group = match (end, flags.is_empty()) {
                    (':', _) => Group::Open(format!("(?{flags}:")),
                    (_, true) => Group::Flags(String::new()),
                    (_, false) => Group::Flags(format!("(?{flags})")),
                };
                return Some((group, folds));
            }
            _ => return None,
        }
    }
}

/// Whether `chars` starts with `prefix` (nothing consumed).
fn starts_with(chars: &Chars<'_>, prefix: &str) -> bool {
    let mut ahead = chars.clone();
    prefix.chars().all(|c| ahead.next() == Some(c))
}

pub(super) type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

/// What a reader found at the current position, for constructs that may or
/// may not start there: `Some(Some(t))` it read one (and consumed it),
/// `Some(None)` there is none here (nothing consumed), `None` Go rejects the
/// pattern.
type Read<T> = Option<Option<T>>;

/// Go's POSIX class names (`[:name:]`, optionally `[:^name:]`); Rust's ASCII
/// classes have the same names and members.
const POSIX_CLASSES: [&str; 14] = [
    "alnum", "alpha", "ascii", "blank", "cntrl", "digit", "graph", "lower", "print", "punct",
    "space", "upper", "word", "xdigit",
];

/// Translate a bracket expression the way Go's `parseClass` reads it; `chars`
/// follows the opening `[` and `fold` says whether `(?i)` is on. Every
/// literal is escaped, so Rust's class set operators (`&&`, `--`, `~~`) and
/// nested classes never come into play.
fn translate_class(chars: &mut Chars<'_>, fold: bool, out: &mut String) -> Option<()> {
    let negated = chars.next_if_eq(&'^').is_some();
    let mut items = Vec::new();
    let mut first = true; // `]` is a literal as the first item
    loop {
        if *chars.peek()? == ']' && !first {
            chars.next();
            break;
        }
        first = false;
        if let Some(class) = posix_class(chars)? {
            items.push(class);
            continue;
        }
        if let Some(class) = class_escape(chars, fold)? {
            items.push(class);
            continue;
        }
        let lo = class_code_point(chars)?;
        let mut hi = lo;
        let mut ahead = chars.clone();
        if ahead.next() == Some('-') && ahead.next().is_some_and(|c| c != ']') {
            chars.next();
            hi = class_code_point(chars)?;
            if hi < lo {
                return None;
            }
        }
        items.push(Item::Range(lo, hi));
    }
    push_class(&items, negated, fold, out)
}

/// An item of a bracket expression, or a class escape outside one.
enum Item {
    /// The code points `lo..=hi`.
    Range(u32, u32),
    /// An ASCII class (Perl or POSIX): its members as written inside a Rust
    /// bracket expression (`0-9`, `[:alpha:]`), and whether it is negated.
    Ascii(String, bool),
    /// A Unicode class (`\pN`, `\p{Greek}`): its code points in Go, already
    /// folded as Go folds it under `(?i)`.
    Unicode(ClassUnicode),
}

/// Write the class `[items]` (`[^items]` if `negated`) as the code points
/// Go gives it, folded if `fold`: Rust reads neither Go's `\p` classes nor
/// its case folding.
fn push_class(items: &[Item], negated: bool, fold: bool, out: &mut String) -> Option<()> {
    let mut class = ClassUnicode::empty();
    for item in items {
        // Go folds each item, then negates a negated one (`appendGroup`).
        let (mut members, negated) = match item {
            Item::Range(lo, hi) => (code_point_range(*lo, *hi), false),
            Item::Ascii(members, negated) => (rust_class(members)?, *negated),
            Item::Unicode(members) => {
                class.union(members);
                continue;
            }
        };
        if fold {
            fold::close(&mut members);
        }
        if negated {
            members.negate();
        }
        class.union(&members);
    }
    if negated {
        class.negate();
    }
    push_code_points(&class, out);
    Some(())
}

/// The code points Rust gives the bracket expression `[items]`.
fn rust_class(items: &str) -> Option<ClassUnicode> {
    let hir = regex_syntax::Parser::new()
        .parse(&format!("[{items}]"))
        .ok()?;
    match hir.kind() {
        HirKind::Class(Class::Unicode(class)) => Some(class.clone()),
        // A one-character class is a literal.
        HirKind::Literal(literal) => {
            let c = std::str::from_utf8(&literal.0).ok()?.chars().next()?;
            Some(code_point_range(c.into(), c.into()))
        }
        _ => None,
    }
}

/// Write `class` as an explicit Rust class, or as a lone character if it
/// is one.
fn push_code_points(class: &ClassUnicode, out: &mut String) {
    match class.ranges() {
        [] => out.push_str(NOTHING),
        [range] if range.start() == range.end() => push_literal(range.start(), out),
        ranges => {
            out.push('[');
            for range in ranges {
                push_literal(range.start(), out);
                if range.end() != range.start() {
                    out.push('-');
                    push_literal(range.end(), out);
                }
            }
            out.push(']');
        }
    }
}

/// The code points `lo..=hi` as a class. Go accepts surrogate code points,
/// which no valid text contains, so it never matches them; Rust has no
/// `char` for them. They are left out, so a range of nothing but
/// surrogates is a class that matches nothing.
fn code_point_range(lo: u32, hi: u32) -> ClassUnicode {
    ClassUnicode::new(char_range(lo, hi))
}

/// The `char`s in the code points `lo..=hi`, if any. A `char` range never
/// holds surrogates, so one spanning them stays in one piece (split in two,
/// its halves would not merge back) and an end in them moves out.
pub(super) fn char_range(lo: u32, hi: u32) -> Option<ClassUnicodeRange> {
    let surrogates = 0xD800..=0xDFFF;
    let lo = if surrogates.contains(&lo) { 0xE000 } else { lo };
    let hi = if surrogates.contains(&hi) { 0xD7FF } else { hi };
    let (lo, hi) = (char::from_u32(lo)?, char::from_u32(hi)?);
    (lo <= hi).then(|| ClassUnicodeRange::new(lo, hi))
}

/// A POSIX class such as `[:alpha:]` at the start of `chars`, found as Go's
/// `parseNamedClass` does: the name runs to the next `:]`, even past a `]`.
/// Go rejects an unknown name.
fn posix_class(chars: &mut Chars<'_>) -> Read<Item> {
    let mut ahead = chars.clone();
    if ahead.next() != Some('[') || ahead.next() != Some(':') {
        return Some(None);
    }
    let rest: String = ahead.collect();
    let Some(end) = rest.find(":]") else {
        return Some(None);
    };
    let name = &rest[..end];
    let (positive, negated) = match name.strip_prefix('^') {
        Some(positive) => (positive, true),
        None => (name, false),
    };
    if !POSIX_CLASSES.contains(&positive) {
        return None;
    }
    chars.nth(format!("[:{name}:]").chars().count() - 1);
    Some(Some(Item::Ascii(format!("[:{positive}:]"), negated)))
}

/// A Perl or Unicode class escape at the start of `chars`; `fold` says
/// whether `(?i)` is on.
fn class_escape(chars: &mut Chars<'_>, fold: bool) -> Read<Item> {
    let mut ahead = chars.clone();
    if ahead.next() != Some('\\') {
        return Some(None);
    }
    let letter = ahead.next()?;
    if let Some(set) = perl_class(letter) {
        chars.nth(1);
        return Some(Some(Item::Ascii(
            set.to_owned(),
            letter.is_ascii_uppercase(),
        )));
    }
    if matches!(letter, 'p' | 'P') {
        chars.nth(1);
        return unicode::class(letter == 'P', fold, chars).map(|class| Some(Item::Unicode(class)));
    }
    Some(None)
}

/// One character in a bracket expression: a literal or an escape (Go's
/// `parseClassChar`). `None` at the end of the pattern or on an escape Go
/// rejects.
fn class_code_point(chars: &mut Chars<'_>) -> Option<u32> {
    match chars.next()? {
        '\\' => escaped_code_point(chars),
        c => Some(c.into()),
    }
}

/// The character a `\` escape stands for, as Go's `parseEscape` reads it;
/// `chars` follows the backslash.
fn escaped_code_point(chars: &mut Chars<'_>) -> Option<u32> {
    let c = chars.next()?;
    match c {
        // A lone \1-\7 would be a backreference, which Go rejects.
        '1'..='7' if !chars.peek().is_some_and(|d| d.is_digit(8)) => None,
        '0'..='7' => {
            let mut code = c.to_digit(8)?;
            for _ in 1..3 {
                let Some(d) = chars.next_if(|d| d.is_digit(8)) else {
                    break;
                };
                code = code * 8 + d.to_digit(8)?;
            }
            Some(code)
        }
        'x' => hex_code_point(chars),
        'a' => Some(0x07),
        'f' => Some(0x0c),
        'n' => Some(0x0a),
        'r' => Some(0x0d),
        't' => Some(0x09),
        'v' => Some(0x0b),
        c if c.is_ascii() && !c.is_ascii_alphanumeric() => Some(c.into()),
        _ => None,
    }
}

/// The text up to `close`, consumed with it; `None` if there is no `close`.
pub(super) fn closed_by(chars: &mut Chars<'_>, close: char) -> Option<String> {
    let mut text = String::new();
    loop {
        match chars.next()? {
            c if c == close => return Some(text),
            c => text.push(c),
        }
    }
}

/// `\xHH` or `\x{H...}` after the `x`.
fn hex_code_point(chars: &mut Chars<'_>) -> Option<u32> {
    if chars.next_if_eq(&'{').is_some() {
        let digits = closed_by(chars, '}')?;
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let code = u32::from_str_radix(&digits, 16).ok()?;
        return (code <= MAX_CODE_POINT).then_some(code);
    }
    let hi = chars.next()?.to_digit(16)?;
    let lo = chars.next()?.to_digit(16)?;
    Some(hi * 16 + lo)
}

/// Append `c` so that it stands only for itself, in a class or out of one.
fn push_literal(c: char, out: &mut String) {
    out.push_str(&regex::escape(c.encode_utf8(&mut [0; 4])));
}

/// Translate an escape outside brackets, as Go's parser reads it; `chars`
/// starts at the backslash and `fold` says whether `(?i)` is on. `None` if Go
/// rejects it.
fn translate_escape(chars: &mut Chars<'_>, fold: bool, out: &mut String) -> Option<()> {
    if let Some(class) = class_escape(chars, fold)? {
        return push_class(&[class], false, fold, out);
    }
    chars.next(); // the backslash
    match *chars.peek()? {
        letter @ ('A' | 'z') => {
            chars.next();
            out.push_str(&format!("\\{letter}"));
        }
        letter @ ('b' | 'B') => {
            chars.next();
            out.push_str(&format!("(?-u:\\{letter})"));
        }
        'Q' => {
            chars.next();
            for c in quoted_literal(chars).chars() {
                push_code_point(c.into(), fold, out);
            }
        }
        _ => {
            let code = escaped_code_point(chars)?;
            push_code_point(code, fold, out);
        }
    }
    Some(())
}

/// Append the code point `code` as an atom, with the characters it folds to
/// if `fold`.
fn push_code_point(code: u32, fold: bool, out: &mut String) {
    let class = fold.then(|| fold::orbit(code)).flatten();
    push_code_points(&class.unwrap_or_else(|| code_point_range(code, code)), out);
}

/// Consume text up to `\E` (or the end) after a `\Q`.
fn quoted_literal(chars: &mut Chars<'_>) -> String {
    let mut literal = String::new();
    while let Some(l) = chars.next() {
        if l == '\\' && chars.next_if_eq(&'E').is_some() {
            break;
        }
        literal.push(l);
    }
    literal
}

/// `chars` follows a `{` outside brackets. Go's `parseRepeat` reads `{n}`,
/// `{n,}` or `{n,m}` (digits only, no leading zero) as a repeat, consumed and
/// returned in canonical form; anything else is none, leaving `{` a literal.
/// Go rejects counts out of range.
fn repeat(chars: &mut Chars<'_>) -> Read<String> {
    let mut ahead = chars.clone();
    let Some(min) = repeat_count(&mut ahead) else {
        return Some(None);
    };
    let max = match ahead.next() {
        Some('}') => Some(min),
        Some(',') if ahead.next_if_eq(&'}').is_some() => None,
        Some(',') => match (repeat_count(&mut ahead), ahead.next()) {
            (Some(max), Some('}')) => Some(max),
            _ => return Some(None),
        },
        _ => return Some(None),
    };
    if min > MAX_REPEAT || max.is_some_and(|max| max > MAX_REPEAT || max < min) {
        return None;
    }
    *chars = ahead;
    Some(Some(match max {
        Some(max) if max == min => format!("{{{min}}}"),
        Some(max) => format!("{{{min},{max}}}"),
        None => format!("{{{min},}}"),
    }))
}

/// A repeat count as Go's `parseInt` reads it: decimal digits without a
/// leading zero (a count too large to hold is `u64::MAX`, out of range).
fn repeat_count(chars: &mut Chars<'_>) -> Option<u64> {
    let mut digits = String::new();
    while let Some(d) = chars.next_if(char::is_ascii_digit) {
        digits.push(d);
    }
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    Some(digits.parse().unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    // Go RE2 semantics that differ from the Rust regex crate's defaults
    // (expected values verified with Go's regexp package).
    use super::translate;

    fn matches(pattern: &str, addr: &str) -> bool {
        let translated = translate(pattern).expect("Go accepts the pattern");
        regex::Regex::new(&translated).unwrap().is_match(addr)
    }

    #[test]
    fn perl_classes_are_ascii_only() {
        assert!(!matches(r"\d", "\u{663}"));
        assert!(matches(r"\D", "\u{663}"));
        assert!(!matches(r"\w", "é"));
        assert!(matches(r"\W", "é"));
        assert!(!matches(r"[\d]", "\u{663}"));
        assert!(!matches(r"\s", "\u{b}")); // \v is not whitespace in RE2
        assert!(matches(r"\s", "\t"));
        assert!(matches(r"^\w+:\d+$", "host_1:80"));
    }

    #[test]
    fn word_boundary_is_ascii() {
        assert!(matches(r"\bfoo", "éfoo"));
    }

    #[test]
    fn quote_meta_sequences() {
        assert!(matches(r"\Qa.b\E", "a.b"));
        assert!(!matches(r"\Qa.b\E", "axb"));
    }

    #[test]
    fn repeat_count_over_1000_is_rejected() {
        assert_eq!(translate("a{1001}"), None);
        assert!(matches("^a{1000}$", &"a".repeat(1000)));
    }
}
