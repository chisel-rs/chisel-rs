//! The GUI's app core (decision 0010 §4, slice G2): no UI code. The control API (crs-jnep.4,
//! [`api`]); the profiles, secrets, engine manager and the app endpoint that serves the API over
//! them (crs-jnep.30), behind the default `engine` feature; the guarded loopback transport the
//! node-served UI serves that endpoint over (crs-9ukk, `ui`), behind the opt-in `ui` feature.

#![forbid(unsafe_code)]

pub mod api;
#[cfg(feature = "engine")]
pub mod app;
#[cfg(feature = "engine")]
pub mod engine;
pub mod profile;
pub mod secrets;
pub mod typescript;
#[cfg(feature = "ui")]
pub mod ui;
#[cfg(feature = "engine")]
pub mod vpn;
