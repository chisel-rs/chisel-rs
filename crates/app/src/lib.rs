//! The GUI's app core (decision 0010 §4, slice G2): no UI code. Phase 1 (crs-jnep.4) holds the
//! control API; profiles, secrets and the engine manager follow (crs-jnep.30).

#![forbid(unsafe_code)]

pub mod api;
pub mod engine;
pub mod profile;
pub mod secrets;
pub mod typescript;
