//! Go's `\p{Name}` classes: how Go's regexp resolves a property name
//! (`unicodeTable` in regexp/syntax) and the code points it gives the class,
//! from Go's own tables and names in `unicode_tables.rs` rather than the
//! regex crate's. Everything here follows the Go toolchain upstream/chisel
//! pins.

use super::unicode_tables::{CATEGORIES, CATEGORY_ALIASES, SCRIPTS, Table};
use super::{Chars, char_range, closed_by};
use regex_syntax::hir::ClassUnicode;

/// Every code point (Go's `anyTable`).
const ANY: Table = &[(0, 0x10FFFF, 1)];
/// Go's `asciiTable` and `asciiFoldTable` (regexp/syntax): `\p{ASCII}` and
/// what `(?i)` adds to it.
const ASCII: Table = &[(0, 0x7F, 1)];
const ASCII_FOLD: Table = &[(0x17F, 0x17F, 1), (0x212A, 0x212A, 1)];

/// The code points of a `\p`/`\P` class, given the rest after its letter: a
/// one-letter name or one in braces, where Go allows a leading `^` to negate
/// (`\p{^Greek}`). Under `(?i)` (`fold`) Go adds the table's own fold table
/// (`unicode.FoldCategory`, `unicode.FoldScript`), not the case closure the
/// regex crate would take.
pub(super) fn class(negated: bool, fold: bool, chars: &mut Chars<'_>) -> Option<ClassUnicode> {
    let mut name = match chars.next()? {
        '{' => closed_by(chars, '}')?,
        c => c.to_string(),
    };
    let mut negated = negated;
    if let Some(rest) = name.strip_prefix('^') {
        negated = !negated;
        name = rest.to_owned();
    }
    let (table, fold_table, inverted) = tables(&name)?;
    let mut class = code_points(table);
    if fold {
        class.union(&code_points(fold_table));
    }
    if negated != inverted {
        class.negate();
    }
    Some(class)
}

/// Go's `unicodeTable`: the table for a `\p` name, its fold table, and
/// whether the class is the table's complement (only `Assigned`, Go's
/// inverted `Cn`). The name is resolved by its canonical form, against the
/// special names, the general categories and the scripts, then the canonical
/// forms of the category long names and of the script names. `None` if Go
/// does not know the name.
fn tables(name: &str) -> Option<(Table, Table, bool)> {
    let name = canonical_name(name);
    let (table, fold) = match name.as_str() {
        "Any" => (ANY, ANY),
        "Assigned" => {
            let (cn, _) = named(&CATEGORIES, |n| n == "Cn")?;
            return Some((cn, cn, true));
        }
        "Ascii" => (ASCII, ASCII_FOLD),
        "Lc" => named(&CATEGORIES, |n| n == "LC")?,
        c => named(&CATEGORIES, |n| n == c)
            .or_else(|| named(&SCRIPTS, |n| n == c))
            .or_else(|| {
                let (_, category) = CATEGORY_ALIASES
                    .iter()
                    .find(|(alias, _)| canonical_name(alias) == c)?;
                named(&CATEGORIES, |n| n == *category)
            })
            .or_else(|| named(&SCRIPTS, |n| canonical_name(n) == c))?,
    };
    Some((table, fold, false))
}

/// Whether `c` is in the general category `category` (`Cf`, `Zl`, ...) of the generated
/// tables; `false` for a name they do not have.
pub(crate) fn in_category(category: &str, c: char) -> bool {
    let c = u32::from(c);
    named(&CATEGORIES, |n| n == category).is_some_and(|(table, _)| {
        table
            .iter()
            .any(|&(lo, hi, stride)| (lo..=hi).contains(&c) && (c - lo) % stride == 0)
    })
}

/// The table and fold table of the first entry of `tables` whose name
/// satisfies `is`.
fn named(tables: &[(&str, Table, Table)], is: impl Fn(&str) -> bool) -> Option<(Table, Table)> {
    tables
        .iter()
        .find(|(name, ..)| is(name))
        .map(|&(_, table, fold)| (table, fold))
}

/// The code points of a Go range table. Surrogates, which no valid text
/// contains, are left out (a `char` cannot hold one).
fn code_points(table: Table) -> ClassUnicode {
    let mut ranges = Vec::new();
    for &(lo, hi, stride) in table {
        if stride == 1 {
            ranges.extend(char_range(lo, hi));
        } else {
            ranges.extend(
                (lo..=hi)
                    .step_by(stride as usize)
                    .filter_map(|c| char_range(c, c)),
            );
        }
    }
    ClassUnicode::new(ranges)
}

/// Go's `canonicalName`: `_`, `-` and spaces dropped, the first letter
/// upper-cased and the rest lower-cased (ASCII only).
fn canonical_name(name: &str) -> String {
    let mut canonical = String::with_capacity(name.len());
    for c in name.chars().filter(|c| !matches!(c, '_' | '-' | ' ')) {
        if canonical.is_empty() {
            canonical.push(c.to_ascii_uppercase());
        } else {
            canonical.push(c.to_ascii_lowercase());
        }
    }
    canonical
}
