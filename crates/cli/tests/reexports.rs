//! Pins the names `chisel_rs` re-exports, one `use` per item, so dropping one from a
//! `pub use` list in `crates/cli/src/lib.rs` is a compile error naming the item.
//! cargo-semver-checks cannot catch that: rustdoc JSON does not describe re-exports.
//!
//! Within 0.2.x names may only be added (decision 0004). Removing one means a 0.3 bump,
//! never an edit to this test. A name added to a `pub use` list is added here too.

/// A test that `use`s each named type from a module, and names each so none is unused.
/// Each list mirrors a `pub use` list in `crates/cli/src/lib.rs`.
macro_rules! pins {
    ($(#[$attr:meta])* $test:ident: $($module:ident)::+ => $($name:ident),+) => {
        $(#[$attr])*
        #[test]
        fn $test() {
            use $($module)::+::{$($name),+};
            $(assert!(!std::any::type_name::<$name>().is_empty());)+
        }
    };
}

/// Like `pins!`, for functions, which have no type name to assert on.
macro_rules! pin_fns {
    ($(#[$attr:meta])* $test:ident: $($module:ident)::+ => $($name:ident),+) => {
        $(#[$attr])*
        #[test]
        fn $test() {
            use $($module)::+::{$($name),+};
            $(let _ = $name;)+
        }
    };
}

/// Like `pins!`, for traits, which are named as `dyn` types.
macro_rules! pin_traits {
    ($(#[$attr:meta])* $test:ident: $($module:ident)::+ => $($name:ident),+) => {
        $(#[$attr])*
        #[test]
        fn $test() {
            use $($module)::+::{$($name),+};
            $(let _: Option<&dyn $name> = None;)+
        }
    };
}

/// Like `pins!`, for the boxed-future alias, which takes parameters and so cannot be named bare.
macro_rules! pin_future_aliases {
    ($(#[$attr:meta])* $test:ident: $($module:ident)::+ => $($name:ident),+) => {
        $(#[$attr])*
        #[test]
        fn $test() {
            use $($module)::+::{$($name),+};
            $(let _: Option<$name<'static, ()>> = None;)+
        }
    };
}

#[test]
fn the_crate_root_keeps_its_names() {
    use chisel_rs::VERSION;

    let _: &str = VERSION;
}

pins!(chisel_rs_log_keeps_its_names: chisel_rs::log => Level, LogSink, Record);

pins!(
    #[cfg(feature = "server")]
    chisel_rs_server_keeps_its_names: chisel_rs::server => Config, DeviceEnd, Dial, Error, NodeJoin, PacketDevice, Server, SessionChanges, SessionStats, Status, StatusChanges, TlsConfig, User
);

pin_fns!(
    #[cfg(feature = "server")]
    chisel_rs_server_keeps_its_functions: chisel_rs::server => packet_device
);

pins!(
    #[cfg(feature = "client")]
    chisel_rs_client_keeps_its_names: chisel_rs::client => Client, Config, Error, Extensions, Hop, HostKey, IdentityData, Mapping, MappingError, MappingLimits, MappingState, MappingStats, Negotiated, Status, StatusChanges, TlsConfig
);

pins!(
    #[cfg(feature = "client")]
    chisel_rs_client_vpn_keeps_its_names: chisel_rs::client::vpn => DeviceEnd, L3Mode, L3Preference, Offer, OfferError, OfferStatus, PacketDevice, RefusedOffer, Route, RouteError, TunPlan, TunPlanError, VpnConfig, VpnError, VpnSetup, VpnStream, VpnUpdates
);

pins!(
    #[cfg(all(feature = "client", feature = "vpn", target_os = "linux"))]
    chisel_rs_client_vpn_tun_keeps_its_names: chisel_rs::client::vpn => Tun, TunError, TunHelper, TunTasks
);

pins!(
    #[cfg(feature = "client")]
    chisel_rs_client_fleet_keeps_its_names: chisel_rs::client::fleet => FleetAdmin
);

pin_fns!(
    #[cfg(feature = "client")]
    chisel_rs_client_fleet_keeps_its_functions: chisel_rs::client::fleet => load_key, read_answer
);

pin_fns!(
    #[cfg(feature = "client")]
    chisel_rs_client_vpn_keeps_its_functions: chisel_rs::client::vpn => packet_device, tun_plan
);

pins!(
    #[cfg(feature = "ext")]
    chisel_rs_ext_policy_keeps_its_names: chisel_rs::ext::policy => Consumer, Denial, Flow, Lists, Proto, Rule
);

pin_fns!(
    #[cfg(feature = "ext")]
    chisel_rs_ext_policy_keeps_its_functions: chisel_rs::ext::policy => evaluate, parse_lists
);

pins!(
    #[cfg(feature = "ext")]
    chisel_rs_ext_keeps_its_names: chisel_rs::ext => AuditEvent, AuditOutcome, AuthMethod, Capability, Counter, Decision, Error, ExtChannel, Principal, Refusal, RefusalCode, Reply, SessionCtx, SessionFacts, PolicyView, Section, SectionSpec, ExtensionInfo, OnDisable, Role
);

pin_future_aliases!(
    #[cfg(feature = "ext")]
    chisel_rs_ext_keeps_its_future_alias: chisel_rs::ext => BoxFuture
);

pin_fns!(
    #[cfg(feature = "ext")]
    chisel_rs_ext_keeps_its_constants: chisel_rs::ext => API_LEVEL, MAX_CHANNELS, MAX_PAYLOAD
);

pin_traits!(
    #[cfg(feature = "ext")]
    chisel_rs_ext_keeps_its_traits: chisel_rs::ext => Extension
);
