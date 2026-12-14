//! A 256-bit secret from the OS RNG: the launch token and the session cookie's value.

use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

const BYTES: usize = 32;
const HEX: &[u8; 16] = b"0123456789abcdef";

/// A secret as 64 lowercase hex digits, wiped when dropped; `Debug` never prints it.
#[derive(Clone)]
pub(crate) struct Token(Zeroizing<String>);

impl Token {
    /// A new secret from the OS RNG.
    pub(crate) fn generate() -> std::io::Result<Token> {
        let mut bytes = Zeroizing::new([0u8; BYTES]);
        getrandom::fill(&mut bytes[..])
            .map_err(|e| std::io::Error::other(format!("system randomness: {e}")))?;
        // Sized once, so no copy of the digits is left behind by a reallocation.
        let mut text = Zeroizing::new(String::with_capacity(2 * BYTES));
        for b in bytes.iter() {
            text.push(char::from(HEX[usize::from(b >> 4)]));
            text.push(char::from(HEX[usize::from(b & 0xf)]));
        }
        Ok(Token(text))
    }

    /// Whether `presented` is this secret, in time that depends on its length only: a
    /// [`Choice`], so the comparison cannot branch on the bytes.
    pub(crate) fn compare(&self, presented: &[u8]) -> Choice {
        self.0.as_bytes().ct_eq(presented)
    }

    pub(crate) fn matches(&self, presented: &str) -> bool {
        self.compare(presented.as_bytes()).into()
    }

    /// The secret itself, for the one place that hands it out.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token([redacted])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_256_bits_in_hex_and_new_each_time() {
        let a = Token::generate().unwrap();
        let b = Token::generate().unwrap();
        assert_eq!(a.expose().len(), 64);
        assert!(a.expose().bytes().all(|c| HEX.contains(&c)));
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn the_comparison_is_constant_time_and_exact() {
        let token = Token::generate().unwrap();
        // Structural: the answer is a `subtle::Choice`, from `ConstantTimeEq`.
        let choice: Choice = token.compare(token.expose().as_bytes());
        assert!(bool::from(choice));
        let text = token.expose().to_string();
        assert!(token.matches(&text));
        assert!(!token.matches(&text[..63]), "a prefix");
        assert!(!token.matches(&format!("{text}0")), "longer");
        assert!(!token.matches(""));
        assert!(!token.matches(&text.to_uppercase()), "exactly as issued");
        let mut flipped = text.into_bytes();
        flipped[63] = if flipped[63] == b'0' { b'1' } else { b'0' };
        assert!(!token.matches(std::str::from_utf8(&flipped).unwrap()));
    }

    #[test]
    fn debug_never_shows_the_token() {
        let token = Token::generate().unwrap();
        let shown = format!("{token:?}");
        assert!(!shown.contains(token.expose()), "{shown}");
        assert!(shown.contains("[redacted]"));
    }
}
