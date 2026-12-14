//! The chisel-rs control plane (decision 0023): a self-hostable, multi-tenant service that
//! operators sign in to by SSH key or OpenSSH certificate through the CLI, that serves the GUI's
//! frontend and a control API, and that **never holds a signing key**.
//!
//! Slice C1 is the skeleton: the scoped data layer ([`data`]) on SQLite, tenants, operators and
//! the six roles ([`roles`]), bootstrap by a one-time set-up token, sign-in ([`login`]) with
//! browser sign-in approved from the CLI, the browser guards ([`guards`]), step-up, the
//! per-tenant audit chain ([`audit`]), the frontend ([`frontend`]) and the control API
//! ([`Service::router`]).
#![forbid(unsafe_code)]

mod api;
pub mod audit;
pub mod clock;
mod control;
pub mod data;
pub mod export;
pub mod frontend;
pub mod guards;
pub mod ids;
pub mod limits;
pub mod login;
mod pending;
pub mod roles;
mod service;

pub use service::{Config, Error, Service};
