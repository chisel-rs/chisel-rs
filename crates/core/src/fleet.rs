//! Fleet admin (decision 0015): one identity administering many nodes.

pub mod bundle;
pub mod canonical;
pub mod drift;
pub mod limits;
pub mod plan;
pub mod push;
pub mod release;
pub mod store;
pub mod topology;

/// The most node-written text the admin keeps in one place (a report's string, a refusal's
/// reason, an error), and so shows: what the map and the push report both cut to.
const MAX_TEXT: usize = 256;
