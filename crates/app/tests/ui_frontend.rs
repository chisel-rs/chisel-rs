//! The node UI's frontend files (crs-jnep.5, decision 0010 §5): the node build
//! (`apps/gui/dist-node`, B-559) embedded at build time and served through `Options::assets`.
//! Only a known media type is served, by an exact path: the shell page at `/`, never the living
//! catalogue (which keeps a launch URL's fragment), and no spelling of a path reaches another file.

use chisel_app::ui::frontend::{self, lookup, media_type};

const INDEX: &[u8] = b"<!doctype html><title>chisel</title>";
const SCRIPT: &[u8] = b"export {};";

static FILES: &[(&str, &[u8])] = &[
    ("/index.html", INDEX),
    ("/assets/index-a1.js", SCRIPT),
    ("/assets/index-a1.css", b"body{}"),
    ("/catalogue.html", b"<!doctype html>"),
    ("/notes.exe", b"MZ"),
];

#[test]
fn the_shell_page_is_served_at_the_root_and_by_its_name() {
    for path in ["/", "/index.html"] {
        let asset = lookup(FILES, path).unwrap_or_else(|| panic!("{path} not served"));
        assert_eq!(asset.body, INDEX);
        assert_eq!(asset.content_type, "text/html; charset=utf-8");
    }
}

#[test]
fn each_file_is_served_with_its_media_type() {
    let script = lookup(FILES, "/assets/index-a1.js").unwrap();
    assert_eq!(script.body, SCRIPT);
    assert_eq!(script.content_type, "text/javascript; charset=utf-8");
    let style = lookup(FILES, "/assets/index-a1.css").unwrap();
    assert_eq!(style.content_type, "text/css; charset=utf-8");
}

#[test]
fn the_catalogue_is_never_served_by_a_node() {
    assert!(lookup(FILES, "/catalogue.html").is_none());
}

#[test]
fn a_file_of_an_unknown_media_type_is_not_served() {
    assert!(lookup(FILES, "/notes.exe").is_none());
}

#[test]
fn no_other_spelling_of_a_path_reaches_a_file() {
    for path in [
        "",
        "index.html",
        "//index.html",
        "/./index.html",
        "/assets/../index.html",
        "/%69ndex.html",
        "/INDEX.HTML",
        "/index.html/",
        "/assets/",
        "/assets",
        "/missing.js",
    ] {
        assert!(lookup(FILES, path).is_none(), "{path:?} was served");
    }
}

#[test]
fn media_types_are_known_by_extension_only() {
    for (path, kind) in [
        ("/a.html", Some("text/html; charset=utf-8")),
        ("/a.js", Some("text/javascript; charset=utf-8")),
        ("/a.mjs", Some("text/javascript; charset=utf-8")),
        ("/a.css", Some("text/css; charset=utf-8")),
        ("/a.svg", Some("image/svg+xml")),
        ("/a.png", Some("image/png")),
        ("/a.ico", Some("image/x-icon")),
        ("/a.woff2", Some("font/woff2")),
        ("/a.json", Some("application/json")),
        ("/a.txt", Some("text/plain; charset=utf-8")),
        ("/a.map", None),
        ("/a.exe", None),
        ("/a", None),
        ("/html", None),
    ] {
        assert_eq!(media_type(path), kind, "{path}");
    }
}

#[test]
fn the_embedded_build_is_the_one_named_at_build_time() {
    // `CHISEL_UI_DIST` names the node build to embed; without it the crate holds no frontend
    // and a shell must say so rather than serve an empty page.
    match std::env::var_os("CHISEL_UI_DIST") {
        None => {
            assert!(!frontend::is_built());
            assert!(frontend::asset("/").is_none());
        }
        Some(_) => {
            assert!(frontend::is_built());
            let page = frontend::asset("/").expect("the shell page");
            assert_eq!(page.content_type, "text/html; charset=utf-8");
            assert!(frontend::asset("/catalogue.html").is_none());
        }
    }
}
