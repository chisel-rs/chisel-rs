//! Embeds the node UI's frontend (crs-jnep.5): with the `ui` feature, the node build named by
//! `CHISEL_UI_DIST` (a `dist-node` directory from `npm run build:node`) becomes
//! `chisel_app::ui::frontend`'s files. Without it, the crate holds none.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

include!("src/ui/media.rs");

fn main() {
    println!("cargo:rerun-if-env-changed=CHISEL_UI_DIST");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR")).join("frontend.rs");
    let mut files = Vec::new();
    if let (Some(_), Some(dist)) = (
        env::var_os("CARGO_FEATURE_UI"),
        env::var_os("CHISEL_UI_DIST"),
    ) {
        let dist = fs::canonicalize(&dist)
            .unwrap_or_else(|e| panic!("CHISEL_UI_DIST {:?}: {e}", PathBuf::from(&dist)));
        println!("cargo:rerun-if-changed={}", dist.display());
        collect(&dist, &dist, &mut files);
        assert!(
            files.iter().any(|(route, _)| route == "/index.html"),
            "CHISEL_UI_DIST {dist:?} holds no index.html: run npm run build:node in apps/gui"
        );
    }
    files.sort();
    let mut code = String::from("&[\n");
    for (route, path) in &files {
        code.push_str(&format!("    ({route:?}, include_bytes!({path:?})),\n"));
    }
    code.push_str("]\n");
    fs::write(&out, code).expect("write the frontend table");
}

/// Every file under `dir` with a known media type, as (its path from `root`, its full path).
fn collect(root: &Path, dir: &Path, files: &mut Vec<(String, PathBuf)>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("{dir:?}: {e}"));
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            collect(root, &path, files);
            continue;
        }
        let relative = path.strip_prefix(root).expect("under the build");
        let route = format!("/{}", relative.to_string_lossy().replace('\\', "/"));
        if media_type(&route).is_some() {
            files.push((route, path));
        }
    }
}
