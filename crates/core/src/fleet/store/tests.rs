//! Decision 0015 §8, §13: the generation store, and a node killed at each step of an apply.

use super::*;
use serde_json::json;

/// An empty directory for one test.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("chisel-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Dir(dir)
    }

    fn open(&self) -> (Store, Option<RolledBack>) {
        Store::open(&self.0).unwrap()
    }

    /// What is in the directory, sorted.
    fn listing(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn at(second: i64) -> Timestamp {
    Timestamp::from_second(1_800_000_000 + second).unwrap()
}

fn generation(seq: u64) -> Generation {
    let config = json!({"identities": {"bob": {"mappings": {"max": seq}}}});
    Generation {
        seq,
        hash: format!("sha256:{seq:064x}"),
        kind: Kind::Apply,
        by: "alice".into(),
        signers: vec!["SHA256:alice".into()],
        applied: at(seq as i64),
        config: config.as_object().unwrap().clone(),
        bundle: Some(format!("{{\"seq\":{seq}}}")),
    }
}

/// Build, swap and confirm generation `seq`.
fn apply(store: &mut Store, seq: u64) {
    store.build(&generation(seq)).unwrap();
    store.swap(seq, at(60), "alice").unwrap();
    store.confirm().unwrap();
}

#[test]
fn a_new_store_is_generation_zero() {
    let dir = Dir::new("new");
    let (store, rolled_back) = dir.open();
    assert_eq!(rolled_back, None);
    assert_eq!(store.state(), &State::default());
    assert_eq!(store.current().unwrap(), None);
    assert_eq!(store.generations().unwrap(), Vec::<u64>::new());
    assert_eq!(store.previous().unwrap(), None);
}

/// Step 3 builds, step 4 swaps (unconfirmed), and a confirm keeps it, across a restart.
#[test]
fn an_apply_builds_swaps_and_confirms() {
    let dir = Dir::new("apply");
    let (mut store, _) = dir.open();
    store.build(&generation(1)).unwrap();
    assert_eq!(store.state().current, 0, "a build alone changes nothing");
    store.swap(1, at(60), "alice").unwrap();
    assert_eq!(
        store.state(),
        &State {
            current: 1,
            high: 1,
            unconfirmed: Some(Unconfirmed {
                prev: 0,
                until: at(60),
                by: "alice".into()
            }),
        }
    );
    assert_eq!(store.confirm().unwrap(), 1);
    assert_eq!(store.state().unconfirmed, None);
    assert_eq!(store.previous().unwrap(), Some(0));
    drop(store);

    let (store, rolled_back) = dir.open();
    assert_eq!(rolled_back, None);
    assert_eq!(store.state().current, 1);
    assert_eq!(store.current().unwrap(), Some(generation(1)));
}

#[test]
fn a_swap_names_only_a_built_generation_newer_than_any_before() {
    let dir = Dir::new("swap-checks");
    let (mut store, _) = dir.open();
    assert!(store.swap(1, at(60), "alice").is_err(), "not built");
    apply(&mut store, 2);
    store.build(&generation(1)).unwrap_err();
    assert!(store.swap(2, at(60), "alice").is_err(), "not newer");
}

/// 0015 §8: the node keeps the last `K` generations.
#[test]
fn a_confirm_keeps_the_last_five_generations() {
    let dir = Dir::new("keep");
    let (mut store, _) = dir.open();
    for seq in 1..=7 {
        apply(&mut store, seq);
    }
    assert_eq!(store.generations().unwrap(), vec![3, 4, 5, 6, 7]);
    assert_eq!(store.previous().unwrap(), Some(6));
    assert_eq!(store.get(2).unwrap(), None);
    assert_eq!(store.get(6).unwrap(), Some(generation(6)));
}

/// A rollback puts the previous generation back and forgets the undone one, but not that its
/// `seq` was used: the next bundle must be newer still.
#[test]
fn a_rollback_returns_to_the_previous_generation() {
    let dir = Dir::new("rollback");
    let (mut store, _) = dir.open();
    apply(&mut store, 1);
    store.build(&generation(2)).unwrap();
    store.swap(2, at(60), "alice").unwrap();
    assert_eq!(store.roll_back().unwrap(), RolledBack { from: 2, to: 1 });
    assert_eq!(
        store.state(),
        &State {
            current: 1,
            high: 2,
            unconfirmed: None
        }
    );
    assert_eq!(store.generations().unwrap(), vec![1]);
    assert!(store.roll_back().is_err(), "nothing waits for a confirm");
    assert!(store.confirm().is_err(), "nothing waits for a confirm");
    drop(store);
    assert_eq!(dir.open().0.state().high, 2);
}

/// 0015 §8, §13: a node killed at any step restarts on a valid generation; one that was swapped
/// in but not confirmed is rolled back, and nothing a cut-short step wrote is left behind.
#[test]
fn a_kill_at_each_step_restarts_on_a_consistent_generation() {
    type Step = fn(&Dir, &mut Store);
    let steps: [(&str, Step, u64, Option<RolledBack>); 7] = [
        // Killed while writing generation 2's directory, before its rename.
        (
            "mid-build",
            |dir, _| {
                let tmp = dir.0.join(".gen-2.tmp");
                std::fs::create_dir_all(&tmp).unwrap();
                std::fs::write(tmp.join("generation.json"), b"{\"seq\":").unwrap();
            },
            1,
            None,
        ),
        // Killed between steps 3 and 4: built, never named.
        (
            "built",
            |_, store| store.build(&generation(2)).unwrap(),
            1,
            None,
        ),
        // Killed while writing the new `current`, before its rename.
        (
            "mid-swap",
            |dir, store| {
                store.build(&generation(2)).unwrap();
                std::fs::write(dir.0.join(".current.tmp"), b"{\"current\":2").unwrap();
            },
            1,
            None,
        ),
        // Killed between steps 4 and 5: in force, unconfirmed.
        (
            "swapped",
            |_, store| {
                store.build(&generation(2)).unwrap();
                store.swap(2, at(60), "alice").unwrap();
            },
            1,
            Some(RolledBack { from: 2, to: 1 }),
        ),
        // Killed while writing the confirmed `current`.
        (
            "mid-confirm",
            |dir, store| {
                store.build(&generation(2)).unwrap();
                store.swap(2, at(60), "alice").unwrap();
                std::fs::write(dir.0.join(".current.tmp"), b"{\"current\":2,\"high\":2}").unwrap();
            },
            1,
            Some(RolledBack { from: 2, to: 1 }),
        ),
        // Killed after a rollback renamed `current`, before it removed the undone directory.
        (
            "mid-rollback",
            |dir, store| {
                store.build(&generation(2)).unwrap();
                let state = std::fs::read(dir.0.join("current")).unwrap();
                store.swap(2, at(60), "alice").unwrap();
                std::fs::write(dir.0.join("current"), state).unwrap();
            },
            1,
            None,
        ),
        // Killed after the confirm.
        (
            "confirmed",
            |_, store| {
                store.build(&generation(2)).unwrap();
                store.swap(2, at(60), "alice").unwrap();
                store.confirm().unwrap();
            },
            2,
            None,
        ),
    ];
    for (step, kill, current, rolled_back) in steps {
        let dir = Dir::new(&format!("kill-{step}"));
        let (mut store, _) = dir.open();
        apply(&mut store, 1);
        kill(&dir, &mut store);
        drop(store);

        let (store, recovered) = dir.open();
        assert_eq!(recovered, rolled_back, "{step}");
        assert_eq!(store.state().current, current, "{step}");
        assert_eq!(store.state().unconfirmed, None, "{step}");
        assert_eq!(
            store.current().unwrap(),
            Some(generation(current)),
            "{step}"
        );
        let generations: Vec<u64> = (1..=current).collect();
        assert_eq!(store.generations().unwrap(), generations, "{step}");
        let names: Vec<String> = generations.iter().map(|g| format!("gen-{g}")).collect();
        let mut expected = vec!["current".to_owned()];
        expected.extend(names);
        assert_eq!(
            dir.listing(),
            expected,
            "{step}: nothing half-written is left"
        );
        // And the store goes on from there.
        drop(store);
        let (mut store, _) = dir.open();
        apply(&mut store, 3);
        assert_eq!(store.state().current, 3, "{step}");
    }
}

/// `apply: "local-approval"`: a held bundle survives a restart until it is released.
#[test]
fn a_held_bundle_survives_a_restart_until_released() {
    let dir = Dir::new("pending");
    let (store, _) = dir.open();
    let pending = Pending {
        seq: 4,
        hash: "sha256:4".into(),
        by: "alice".into(),
        bundle: "{}".into(),
        confirm_secs: 60,
        pull_fleet: None,
    };
    store.hold(&pending).unwrap();
    drop(store);
    let (store, _) = dir.open();
    assert_eq!(store.pending().unwrap(), Some(pending));
    store.forget_pending().unwrap();
    assert_eq!(store.pending().unwrap(), None);
}

/// A bundle held from a pull keeps where it came from, so its accept applies the pull's rules;
/// one held before the field existed reads as pushed.
#[test]
fn a_held_pulled_bundle_keeps_its_fleet() {
    let dir = Dir::new("pending-pulled");
    let (store, _) = dir.open();
    let pending = Pending {
        seq: 4,
        hash: "sha256:4".into(),
        by: "alice".into(),
        bundle: "{}".into(),
        confirm_secs: 0,
        pull_fleet: Some("home".into()),
    };
    store.hold(&pending).unwrap();
    assert_eq!(store.pending().unwrap(), Some(pending));
    let old = r#"{"seq":4,"hash":"sha256:4","by":"alice","bundle":"{}","confirm_secs":0}"#;
    std::fs::write(dir.0.join("pending.json"), old).unwrap();
    assert_eq!(store.pending().unwrap().unwrap().pull_fleet, None);
}

/// A `current` that does not parse is not guessed at: the open fails, naming it.
#[test]
fn a_damaged_current_fails_the_open() {
    let dir = Dir::new("damaged");
    fsperm::create_private_dir(&dir.0).unwrap();
    std::fs::write(dir.0.join("current"), b"nonsense").unwrap();
    let error = Store::open(&dir.0).unwrap_err();
    assert!(error.contains("current"), "{error}");
}

/// The store holds signed bundles and the node's pushed policy: private to its owner.
#[cfg(unix)]
#[test]
fn the_store_is_private_to_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("private");
    let (mut store, _) = dir.open();
    apply(&mut store, 1);
    let mode = |path: PathBuf| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(dir.0.clone()), 0o700);
    assert_eq!(mode(dir.0.join("gen-1")), 0o700);
    assert_eq!(mode(dir.0.join("gen-1/generation.json")), 0o600);
    assert_eq!(mode(dir.0.join("current")), 0o600);
}

/// A generation `current` names must be there: one gone, or without its file, is an error,
/// never "no generation", which would put the node on its own files alone.
#[test]
fn a_missing_generation_in_force_is_an_error() {
    let dir = Dir::new("missing");
    let (mut store, _) = dir.open();
    apply(&mut store, 1);
    std::fs::remove_file(dir.0.join("gen-1/generation.json")).unwrap();
    assert!(store.get(1).is_err(), "a directory without its file");
    assert!(store.current().is_err());
    std::fs::remove_dir_all(dir.0.join("gen-1")).unwrap();
    let error = store.current().unwrap_err();
    assert!(error.contains("generation 1"), "{error}");
    assert_eq!(
        store.get(2).unwrap(),
        None,
        "one never kept is simply not there"
    );
}

/// 0015 §13: a confirm after its window closed is refused, and the generation still waits.
#[test]
fn a_confirm_after_its_window_is_refused() {
    let dir = Dir::new("late");
    let (mut store, _) = dir.open();
    store.build(&generation(1)).unwrap();
    store.swap(1, at(60), "alice").unwrap();
    assert!(store.confirm_within(at(61)).is_err());
    assert!(store.state().unconfirmed.is_some());
    assert_eq!(store.confirm_within(at(60)).unwrap(), 1);
}

/// Whoever can write the store can put config in force: a store directory that others can
/// write is refused, whatever made it.
#[cfg(unix)]
#[test]
fn a_store_others_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    for mode in [0o770, 0o707, 0o777] {
        let dir = Dir::new(&format!("writable-{mode:o}"));
        std::fs::create_dir_all(&dir.0).unwrap();
        std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(mode)).unwrap();
        let error = Store::open(&dir.0).unwrap_err();
        assert!(error.contains("writable"), "{mode:o}: {error}");
    }
    let dir = Dir::new("readable");
    std::fs::create_dir_all(&dir.0).unwrap();
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    Store::open(&dir.0).unwrap();
}

/// 0021 §4: the release a node last accepted is kept beside the generations, survives a
/// restart and a rollback, and a damaged record fails closed.
#[test]
fn the_accepted_release_survives_a_restart_and_a_rollback() {
    let dir = Dir::new("release");
    let (mut store, _) = dir.open();
    assert_eq!(store.release().unwrap(), None);
    let record = Release {
        fleet: "home".into(),
        release: 128,
        root: format!("sha256:{:064x}", 1),
        leaf: format!("sha256:{:064x}", 2),
        view: format!("sha256:{:064x}", 3),
        generation: 1,
    };
    store.build(&generation(1)).unwrap();
    store.swap(1, at(60), "alice").unwrap();
    store.set_release(&record).unwrap();
    store.roll_back().unwrap();
    assert_eq!(store.release().unwrap(), Some(record.clone()));
    drop(store);
    let (store, _) = dir.open();
    assert_eq!(store.release().unwrap(), Some(record));
    std::fs::write(dir.0.join("release.json"), b"{\"release\": 1}").unwrap();
    assert!(store.release().is_err(), "a damaged record is an error");
}
