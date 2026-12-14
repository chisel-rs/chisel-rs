//! The node UI's frontend files (crs-jnep.5, decision 0010 §5): the node build of `apps/gui`
//! (`npm run build:node`, B-559), embedded when the crate is built, for [`super::Options::assets`].
//!
//! The build to embed is named at build time by `CHISEL_UI_DIST`, the path of a `dist-node`
//! directory; without it the crate holds no frontend ([`is_built`] is false) and a shell must say
//! so rather than serve an empty page. Only files of a known media type are embedded, and each is
//! served at its exact path, the shell page at `/` too. Nothing else is reachable: no other
//! spelling of a path, no directory listing, and never the living catalogue, which does not take
//! the launch credential and would keep a launch URL's token in the address bar.

use super::Asset;
pub use super::media::media_type;

/// The embedded build, by path: written by the build script.
static FILES: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/frontend.rs"));

/// The page no node serves.
const CATALOGUE: &str = "/catalogue.html";

/// The embedded file at `path`, for [`super::Options::assets`].
pub fn asset(path: &str) -> Option<Asset> {
    lookup(FILES, path)
}

/// Whether the crate was built with a frontend.
pub fn is_built() -> bool {
    !FILES.is_empty()
}

/// The file of `files` at exactly `path` (`/` is `/index.html`), if it has a known media type.
pub fn lookup(files: &'static [(&'static str, &'static [u8])], path: &str) -> Option<Asset> {
    let path = if path == "/" { "/index.html" } else { path };
    if path == CATALOGUE {
        return None;
    }
    let content_type = media_type(path)?;
    let (_, body) = files.iter().find(|(name, _)| *name == path)?;
    Some(Asset { content_type, body })
}
