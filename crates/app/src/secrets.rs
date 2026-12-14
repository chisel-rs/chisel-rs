//! Secrets (decision 0010 §12): the `--auth` password, the identity private key, proxy
//! credentials and header values marked secret. They live in the OS keychain or in memory,
//! never in the profile file, a log or a `Debug` line.

use zeroize::Zeroizing;

/// A secret value, wiped from memory when dropped, and shown by `Debug` as every other secret
/// in chisel-rs is (`chisel_core::redact::Secret`): only whether it is set.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: impl Into<String>) -> Secret {
        Secret(Zeroizing::new(value.into()))
    }

    /// The value, to hand to the engine at connect time.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Secret")
            .field(&chisel_core::redact::Secret(self.expose()))
            .finish()
    }
}
