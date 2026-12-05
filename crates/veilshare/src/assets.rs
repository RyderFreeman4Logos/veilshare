use anyhow::{Result, ensure};

use crate::github::{Files, digest};

pub static WEB: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/web-assets.rs"));
pub const MARKER: &str = ".veilshare-viewer";

pub fn index() -> Result<&'static [u8]> {
    WEB.iter()
        .find_map(|(path, bytes)| (*path == "index.html").then_some(*bytes))
        .ok_or_else(|| anyhow::anyhow!("viewer build lacks index.html"))
}

pub fn new_files() -> Result<Files> {
    ensure!(
        !WEB.is_empty(),
        "build the static viewer before compiling a deployment binary"
    );
    let mut files: Files = WEB
        .iter()
        .map(|(path, bytes)| (path.to_string(), Some(bytes.to_vec())))
        .collect();
    files.insert(".nojekyll".into(), Some(Vec::new()));
    let marker = format!(
        "VeilShare viewer {}\n{}\n",
        env!("CARGO_PKG_VERSION"),
        digest(index()?)
    );
    files.insert(MARKER.into(), Some(marker.into_bytes()));
    Ok(files)
}
