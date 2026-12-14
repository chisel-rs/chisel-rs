//! The profile store (decision 0010 §12, crs-jnep.30): `profiles.json`, versioned by its
//! `schema` field and migrated forward, read strictly within bounds, written private, and never
//! holding a secret; a profile turns into `client::Config`, and is exported to and imported from
//! the node config file of decision 0015 §17.

use std::sync::LazyLock;

use chisel_app::profile::{
    EngineHost, Header, ImportError, MAX_FILE_BYTES, MAX_ROUTES, Mapping, Profile, ProfileError,
    Profiles, SCHEMA, SecretId, Vpn, VpnMode, export_node_config, import_node_config,
};
use chisel_app::secrets::Secret;
use serde_json::{Value, json};

/// The golden profile files (fixtures/profiles.json).
#[allow(dead_code)]
mod common;
use common::TempDir;

static GOLDEN: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../fixtures/profiles.json"))
        .expect("fixtures/profiles.json parses")
});

/// The remote parser's golden cases, from Go (fixtures/remotes.json).
static REMOTES: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../fixtures/remotes.json"))
        .expect("fixtures/remotes.json parses")
});

/// The current version's golden file, as text.
fn current() -> String {
    GOLDEN["current"].to_string()
}

/// A profile with every field set, secrets referred to and none held.
fn full() -> Profile {
    Profiles::parse(current().as_bytes()).unwrap().profiles()[0].clone()
}

#[test]
fn the_golden_file_is_this_schema() {
    assert_eq!(GOLDEN["current"]["schema"], SCHEMA);
    assert!(GOLDEN["v1"]["schema"].as_u64().unwrap() < u64::from(SCHEMA));
}

#[test]
fn a_profile_file_round_trips() {
    let profiles = Profiles::parse(current().as_bytes()).unwrap();
    let written: Value = serde_json::from_slice(&profiles.to_json()).unwrap();
    assert_eq!(written, GOLDEN["current"]);
}

#[test]
fn a_profile_file_is_saved_and_loaded() {
    let dir = TempDir::new("save");
    let profiles = Profiles::parse(current().as_bytes()).unwrap();
    profiles.save(&dir.file()).unwrap();
    assert_eq!(Profiles::load(&dir.file()).unwrap(), profiles);
}

#[test]
fn a_missing_profile_file_is_an_empty_store() {
    let dir = TempDir::new("missing");
    assert!(Profiles::load(&dir.file()).unwrap().profiles().is_empty());
}

#[cfg(unix)]
#[test]
fn the_profile_file_is_private_to_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("mode");
    Profiles::parse(current().as_bytes())
        .unwrap()
        .save(&dir.file())
        .unwrap();
    let mode = std::fs::metadata(dir.file()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "{mode:o}");
}

#[cfg(unix)]
#[test]
fn saving_replaces_a_planted_link_and_never_follows_it() {
    let dir = TempDir::new("link");
    let target = dir.path().join("elsewhere");
    std::fs::write(&target, "keep").unwrap();
    std::os::unix::fs::symlink(&target, dir.file()).unwrap();
    Profiles::default().save(&dir.file()).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    assert!(!std::fs::symlink_metadata(dir.file()).unwrap().is_symlink());
}

#[test]
fn an_older_schema_is_migrated_to_this_one() {
    let migrated = Profiles::parse(GOLDEN["v1"].to_string().as_bytes()).unwrap();
    let written: Value = serde_json::from_slice(&migrated.to_json()).unwrap();
    assert_eq!(written, GOLDEN["v1_migrated"]);
}

#[test]
fn a_migration_keeps_every_security_relevant_field() {
    let old = &GOLDEN["v1"]["profiles"][0];
    let migrated = Profiles::parse(GOLDEN["v1"].to_string().as_bytes()).unwrap();
    let new = &migrated.profiles()[0];
    assert_eq!(new.fingerprint, old["fingerprint"].as_str().unwrap());
    assert_eq!(new.user.as_deref(), old["user"].as_str());
    assert_eq!(
        new.tls.skip_verify,
        old["tls"]["skip_verify"].as_bool().unwrap()
    );
    assert_eq!(new.tls.ca, old["tls"]["ca"].as_str().unwrap());
    assert_eq!(new.require_pq, old["require_pq"].as_bool().unwrap());
    assert!(new.identity);
    assert_eq!(new.headers.len(), old["headers"].as_array().unwrap().len());
    assert!(new.headers.iter().any(|h| h.secret));
}

#[test]
fn a_migration_that_cannot_keep_a_remote_refuses_rather_than_drops_it() {
    let mut v1 = GOLDEN["v1"].clone();
    v1["profiles"][0]["remotes"] = json!(["3000", "not a remote"]);
    let err = Profiles::parse(v1.to_string().as_bytes()).unwrap_err();
    assert!(matches!(err, ProfileError::Invalid(_)), "{err:?}");
    assert!(err.to_string().contains("not a remote"), "{err}");
}

#[test]
fn a_future_schema_is_refused_not_downgraded() {
    let mut future = GOLDEN["current"].clone();
    future["schema"] = json!(SCHEMA + 1);
    let err = Profiles::parse(future.to_string().as_bytes()).unwrap_err();
    assert!(
        matches!(err, ProfileError::FutureSchema(n) if n == SCHEMA + 1),
        "{err:?}"
    );
}

#[test]
fn a_file_without_a_schema_is_refused() {
    let err = Profiles::parse(br#"{"profiles":[]}"#).unwrap_err();
    assert!(matches!(err, ProfileError::Invalid(_)), "{err:?}");
}

#[test]
fn unknown_fields_are_refused() {
    let mut file = GOLDEN["current"].clone();
    file["profiles"][0]["password"] = json!("hunter2");
    assert!(Profiles::parse(file.to_string().as_bytes()).is_err());
    let mut file = GOLDEN["current"].clone();
    file["extra"] = json!(1);
    assert!(Profiles::parse(file.to_string().as_bytes()).is_err());
}

#[test]
fn a_file_over_the_size_cap_is_refused_before_it_is_parsed() {
    let big = vec![b' '; MAX_FILE_BYTES + 1];
    let err = Profiles::parse(&big).unwrap_err();
    assert!(matches!(err, ProfileError::TooLarge), "{err:?}");
}

#[test]
fn an_over_long_field_or_too_many_items_is_refused() {
    let mut file = GOLDEN["current"].clone();
    file["profiles"][0]["server"] = json!(format!("https://{}", "a".repeat(5000)));
    assert!(Profiles::parse(file.to_string().as_bytes()).is_err());
    let mut file = GOLDEN["current"].clone();
    file["profiles"][0]["remotes"] = json!(vec![file["profiles"][0]["remotes"][0].clone(); 1000]);
    assert!(Profiles::parse(file.to_string().as_bytes()).is_err());
}

#[test]
fn two_profiles_with_one_id_are_refused() {
    let mut file = GOLDEN["current"].clone();
    let first = file["profiles"][0].clone();
    file["profiles"] = json!([first.clone(), first]);
    assert!(Profiles::parse(file.to_string().as_bytes()).is_err());
}

#[test]
fn a_profile_id_is_a_plain_name() {
    for bad in ["", "../x", "a b", "A", &"a".repeat(65), "a\u{202e}b"] {
        let mut file = GOLDEN["current"].clone();
        file["profiles"][0]["id"] = json!(bad);
        assert!(
            Profiles::parse(file.to_string().as_bytes()).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn proxy_credentials_in_the_url_are_refused() {
    let mut file = GOLDEN["current"].clone();
    file["profiles"][0]["proxy"] = json!("http://me:secret@proxy.example.com:3128");
    let err = Profiles::parse(file.to_string().as_bytes()).unwrap_err();
    assert!(
        !err.to_string().contains("secret"),
        "the refusal shows the proxy URL's password"
    );
}

#[test]
fn a_secret_header_holds_no_value() {
    let mut file = GOLDEN["current"].clone();
    file["profiles"][0]["headers"] = json!([{"name": "X-Token", "secret": true, "value": "v"}]);
    assert!(Profiles::parse(file.to_string().as_bytes()).is_err());
}

#[test]
fn a_profile_names_the_secrets_it_refers_to() {
    let ids: Vec<String> = full()
        .secret_ids()
        .iter()
        .map(SecretId::to_string)
        .collect();
    assert_eq!(
        ids,
        [
            "chisel-rs/profile/office/auth",
            "chisel-rs/profile/office/proxy",
            "chisel-rs/profile/office/identity",
            "chisel-rs/profile/office/header/X-Token",
        ]
    );
}

/// The secrets of [`full`], as a keychain would give them back.
fn office_secrets() -> Vec<(SecretId, Secret)> {
    let profile = full();
    let value = |id: &SecretId| match id.to_string().rsplit('/').next().unwrap() {
        "auth" => "pa55word",
        "proxy" => "proxy-pa55",
        "identity" => {
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"
        }
        _ => "t0ken",
    };
    profile
        .secret_ids()
        .into_iter()
        .map(|id| {
            let secret = Secret::new(value(&id));
            (id, secret)
        })
        .collect()
}

#[test]
fn a_profile_becomes_a_client_config() {
    let config = full().to_client_config(&office_secrets()).unwrap();
    assert_eq!(config.server, "https://chisel.example.com");
    assert_eq!(
        config.fingerprint,
        "6Cs6lU7uGNeSAnIcBMsVJrL5IkoL3FzE5fWFUSqT6vE="
    );
    assert_eq!(config.auth, "alice:pa55word");
    assert_eq!(config.proxy, "http://bob:proxy-pa55@proxy.example.com:3128");
    assert_eq!(
        config.headers,
        [
            ("X-Team".to_string(), "blue".to_string()),
            ("X-Token".to_string(), "t0ken".to_string()),
        ]
    );
    assert!(
        config
            .identity
            .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----")
    );
    assert!(config.extended);
    assert!(config.require_pq);
    assert!(!config.tls.skip_verify);
    assert_eq!(config.tls.ca, "/etc/chisel/ca.pem");
    assert_eq!(config.tls.server_name, "chisel.internal");
    assert_eq!(config.keepalive, std::time::Duration::from_secs(10));
    assert_eq!(
        config.remotes,
        ["0.0.0.0:3000:127.0.0.1:3000", "R:0.0.0.0:2222:localhost:22"]
    );
    assert!(config.vpn.is_none(), "the golden profile's VPN is off");
}

#[test]
fn a_profile_without_its_secrets_does_not_become_a_config() {
    let err = full().to_client_config(&[]).unwrap_err();
    assert!(
        matches!(err, ProfileError::MissingSecret(ref id) if id.to_string().ends_with("/auth")),
        "the refusal is not the missing auth secret"
    );
}

#[test]
fn every_remote_becomes_its_golden_string() {
    for case in REMOTES["remotes"].as_array().unwrap() {
        let Some(parsed) = case.get("parsed") else {
            continue;
        };
        let name = case["name"].as_str().unwrap();
        let mapping = Mapping::deserialize_json(parsed).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            Mapping::parse(case["input"].as_str().unwrap()).unwrap(),
            mapping,
            "{name}"
        );
        let mut profile = Profile::new("p", "P", "http://localhost:8080");
        profile.remotes = vec![mapping];
        let config = profile.to_client_config(&[]).unwrap();
        assert_eq!(
            config.remotes,
            [case["derived"]["encode"].as_str().unwrap()],
            "{name}"
        );
    }
}

#[test]
fn a_remote_go_refuses_is_refused() {
    for case in REMOTES["remotes"].as_array().unwrap() {
        if case.get("error").is_some() {
            assert!(
                Mapping::parse(case["input"].as_str().unwrap()).is_err(),
                "{case}"
            );
        }
    }
}

#[test]
fn the_profile_file_never_holds_a_secret() {
    let dir = TempDir::new("scan");
    let mut profiles = Profiles::default();
    profiles.upsert(full()).unwrap();
    profiles.save(&dir.file()).unwrap();
    let written = std::fs::read_to_string(dir.file()).unwrap();
    for (_, secret) in office_secrets() {
        assert!(!written.contains(secret.expose()), "{written}");
    }
    for word in ["pa55word", "proxy-pa55", "t0ken", "PRIVATE KEY"] {
        assert!(!written.contains(word), "{word} in {written}");
    }
}

#[test]
fn a_profile_shows_no_secret_in_debug() {
    let text = format!("{:?}", full().to_client_config(&office_secrets()).unwrap());
    assert!(
        !text.contains("pa55word") && !text.contains("t0ken"),
        "the client config's Debug output holds the auth or header secret"
    );
    let text = format!("{:?}", office_secrets());
    assert!(
        !text.contains("pa55word") && !text.contains("t0ken"),
        "the secrets' Debug output holds the auth or header secret"
    );
}

#[test]
fn a_profile_is_exported_to_a_node_config_without_its_secrets() {
    let exported = export_node_config(&full());
    assert_eq!(exported, GOLDEN["node_config"]);
    let text = exported.to_string();
    assert!(
        !text.contains("pa55word") && !text.contains("auth"),
        "the exported node config holds the auth secret"
    );
}

#[test]
fn a_node_config_is_imported_as_a_profile_and_its_secrets_are_left_out() {
    let mut config = GOLDEN["node_config"].clone();
    config["client"]["auth"] = json!("alice:pa55word");
    config["client"]["identity"] = json!("/home/alice/.ssh/chisel");
    let imported = import_node_config(config.to_string().as_bytes(), "office", "Office").unwrap();
    assert_eq!(imported.skipped_secrets, ["auth", "identity"]);
    // A local file an import names is the user's to choose: left out, and named.
    assert_eq!(imported.skipped_settings, ["tls-ca"]);
    let profile = imported.profile;
    assert_eq!(profile.server, "https://chisel.example.com");
    assert_eq!(profile.user, None);
    let mut expected = GOLDEN["node_config"].clone();
    expected["client"].as_object_mut().unwrap().remove("tls-ca");
    assert_eq!(
        export_node_config(&profile),
        expected,
        "export and import are inverse, but for what the import left out"
    );
}

#[test]
fn an_import_accepts_dashes_or_underscores() {
    let config = json!({"client": {"server": "http://h:1", "remotes": ["3000"],
        "tls_skip_verify": true, "require_pq": true, "extended": true}});
    let imported = import_node_config(config.to_string().as_bytes(), "a", "A").unwrap();
    assert!(imported.profile.require_pq && imported.profile.extended);
    assert_eq!(
        imported.skipped_settings,
        ["tls-skip-verify"],
        "named in its dashed form"
    );
}

#[test]
fn an_import_never_lowers_tls_or_names_a_local_file() {
    let config = json!({"client": {"server": "https://chisel.example.com",
        "tls-skip-verify": true, "tls-ca": "/etc/shadow", "tls_cert": "/home/u/.ssh/id",
        "tls-key": "/home/u/.ssh/id", "sni": "chisel.internal"}});
    let imported = import_node_config(config.to_string().as_bytes(), "office", "Office").unwrap();
    let tls = &imported.profile.tls;
    assert!(!tls.skip_verify, "verification stays on");
    assert_eq!(
        (tls.ca.as_str(), tls.cert.as_str(), tls.key.as_str()),
        ("", "", "")
    );
    assert_eq!(
        tls.server_name, "chisel.internal",
        "a name is no file and no weakening"
    );
    assert_eq!(
        imported.skipped_settings,
        ["tls-ca", "tls-cert", "tls-key", "tls-skip-verify"],
        "each named, for the user to set deliberately"
    );
    let off = json!({"client": {"server": "https://chisel.example.com", "tls-skip-verify": false}});
    let imported = import_node_config(off.to_string().as_bytes(), "office", "Office").unwrap();
    assert!(
        imported.skipped_settings.is_empty(),
        "nothing lowered, nothing named"
    );
}

#[test]
fn a_refusal_never_shows_the_credentials_in_a_url() {
    let mut profile = Profile::new("office", "Office", "https://chisel.example.com");
    profile.proxy = "http://bob:s3cret@proxy.example.com\u{7}:3128".into();
    let err = profile.to_client_config(&[]).unwrap_err().to_string();
    assert!(err.contains("proxy"), "the refusal does not name the proxy");
    assert!(
        !err.contains("s3cret") && !err.contains("bob"),
        "the refusal shows the proxy URL's credentials"
    );
}

#[test]
fn an_import_is_bounded_and_strict() {
    let big = vec![b' '; MAX_FILE_BYTES + 1];
    assert!(matches!(
        import_node_config(&big, "a", "A"),
        Err(ImportError::TooLarge)
    ));
    let cases = [
        json!({"server": {"extended": true}}),
        json!({"client": {"server": "http://h:1", "frobnicate": true}}),
        json!({"client": {"server": "http://h:1", "chain": "a,b"}}),
        json!({"client": {"server": "http://h:1", "remotes": ["nope"]}}),
        json!({"client": {"server": "http://h:1", "proxy": "http://u:p@h:1"}}),
        json!({"client": {"server": "http://h:1\u{202e}"}}),
        json!({"client": {"server": 7}}),
        json!([1, 2]),
    ];
    for case in cases {
        assert!(
            import_node_config(case.to_string().as_bytes(), "a", "A").is_err(),
            "{case}"
        );
    }
}

#[test]
fn an_imported_name_goes_through_the_safe_text_path() {
    let config = json!({"client": {"server": "http://h:1"}});
    let profile = import_node_config(config.to_string().as_bytes(), "a", "Off\u{202e}ice\n")
        .unwrap()
        .profile;
    assert_eq!(profile.name, "Off?ice?");
}

#[test]
fn an_import_refuses_a_bad_id() {
    let config = json!({"client": {"server": "http://h:1"}});
    assert!(import_node_config(config.to_string().as_bytes(), "../etc", "A").is_err());
}

#[test]
fn a_profile_upsert_replaces_by_id_and_remove_returns_its_secrets() {
    let mut profiles = Profiles::default();
    profiles.upsert(full()).unwrap();
    let mut renamed = full();
    renamed.name = "Office 2".into();
    profiles.upsert(renamed).unwrap();
    assert_eq!(profiles.profiles().len(), 1);
    assert_eq!(profiles.get("office").unwrap().name, "Office 2");
    let removed = profiles.remove("office").unwrap();
    assert_eq!(removed.secret_ids(), full().secret_ids());
    assert!(profiles.get("office").is_none());
}

#[test]
fn engine_host_and_headers_have_their_defaults() {
    let profile = Profile::new("p", "P", "http://h:1");
    assert_eq!(profile.engine_host, EngineHost::InProcess);
    assert!(!profile.auto_connect);
    let header = Header::plain("X-A", "b");
    assert!(!header.secret);
}

// The VPN settings (decision 0010 §6.3, §7, crs-jnep.7): saved with the profile, off by
// default, checked as strictly as the rest of it.

/// The golden profile with its VPN settings changed by `edit`.
fn with_vpn(edit: impl FnOnce(&mut Profile, &mut Vpn)) -> Profile {
    let mut profile = full();
    let mut vpn = profile
        .vpn
        .clone()
        .expect("the golden profile has VPN settings");
    edit(&mut profile, &mut vpn);
    profile.vpn = Some(vpn);
    profile
}

/// Asserts that saving `profile` is refused with a reason holding `why`.
fn refused(profile: Profile, why: &str) {
    let err = Profiles::default().upsert(profile).unwrap_err();
    assert!(err.to_string().contains(why), "{err}");
}

#[test]
fn a_new_profile_has_no_vpn() {
    assert_eq!(Profile::new("p", "P", "http://h:1").vpn, None);
}

#[test]
fn a_schema_2_file_loads_with_no_vpn_and_keeps_every_field() {
    let old = Profiles::parse(GOLDEN["v2"].to_string().as_bytes()).unwrap();
    assert!(old.profiles().iter().all(|p| p.vpn.is_none()));
    let written: Value = serde_json::from_slice(&old.to_json()).unwrap();
    let mut want = GOLDEN["v2"].clone();
    want["schema"] = json!(SCHEMA);
    assert_eq!(written, want);
}

#[test]
fn the_golden_vpn_settings_are_read() {
    let vpn = full().vpn.unwrap();
    assert!(!vpn.on);
    assert_eq!(vpn.mode, VpnMode::Packets);
    assert_eq!(vpn.include, ["10.20.0.0/16", "172.31.0.0/16"]);
    assert_eq!(vpn.exclude, ["10.20.9.0/24"]);
    assert_eq!(vpn.offers, ["192.168.1.0/24=10.201.1.0/24"]);
    assert_eq!(vpn.socks.as_deref(), Some("127.0.0.1:1080"));
    assert_eq!(Vpn::default().mode, VpnMode::Streams);
    assert!(!Vpn::default().on);
}

#[test]
fn the_vpn_needs_extended_mode() {
    refused(
        with_vpn(|p, v| {
            p.extended = false;
            v.on = true;
        }),
        "extended",
    );
}

#[test]
fn a_vpn_route_must_be_a_network() {
    refused(
        with_vpn(|_, v| v.include = vec!["10.0.0.1/8".into()]),
        "10.0.0.1/8",
    );
    refused(
        with_vpn(|_, v| v.exclude = vec!["not a network".into()]),
        "not a network",
    );
}

#[test]
fn the_vpn_lists_are_bounded() {
    let many: Vec<String> = (0..=MAX_ROUTES)
        .map(|i| format!("10.{}.{}.0/24", i / 256, i % 256))
        .collect();
    refused(with_vpn(|_, v| v.include = many.clone()), "more than");
    refused(with_vpn(|_, v| v.exclude = many.clone()), "more than");
    refused(with_vpn(|_, v| v.offers = many.clone()), "more than");
}

#[test]
fn a_vpn_offer_must_parse() {
    // A translated offer's two ranges are the same size.
    refused(
        with_vpn(|_, v| v.offers = vec!["192.168.1.0/24=10.201.0.0/16".into()]),
        "192.168.1.0/24=10.201.0.0/16",
    );
}

#[test]
fn the_vpn_proxy_listens_on_loopback_only() {
    refused(
        with_vpn(|_, v| v.socks = Some("0.0.0.0:1080".into())),
        "loopback",
    );
    refused(
        with_vpn(|_, v| v.socks = Some("192.168.1.5:1080".into())),
        "loopback",
    );
    refused(
        with_vpn(|_, v| v.socks = Some("localhost:1080".into())),
        "loopback",
    );
    let mut profiles = Profiles::default();
    profiles
        .upsert(with_vpn(|_, v| v.socks = Some("[::1]:1080".into())))
        .unwrap();
}

#[test]
fn a_vpn_that_is_on_asks_as_its_profile_says() {
    use chisel_rs::client::vpn::L3Preference;
    let packets = with_vpn(|_, v| {
        v.on = true;
        v.exclude.clear();
        v.offers.clear();
    });
    let config = packets.to_client_config(&office_secrets()).unwrap();
    let vpn = config.vpn.expect("a VPN that is on is configured");
    assert_eq!(
        vpn.l3,
        L3Preference::Auto,
        "packets fall back to streams, never fail"
    );
    assert!(vpn.device.is_none(), "the in-process engine is userspace");
    let routes: Vec<String> = vpn.routes.iter().map(ToString::to_string).collect();
    assert_eq!(routes, ["10.20.0.0/16", "172.31.0.0/16"]);
    assert_eq!(vpn.socks, Some("127.0.0.1:1080".parse().unwrap()));

    let streams = with_vpn(|_, v| {
        v.on = true;
        v.mode = VpnMode::Streams;
    });
    let vpn = streams
        .to_client_config(&office_secrets())
        .unwrap()
        .vpn
        .unwrap();
    assert_eq!(vpn.l3, L3Preference::Off);
    assert_eq!(vpn.offers.len(), 1);
}

#[test]
fn a_probe_asks_for_no_vpn() {
    let probe = with_vpn(|p, v| {
        p.fingerprint.clear();
        v.on = true;
    });
    assert!(probe.to_probe_config().unwrap().vpn.is_none());
}
