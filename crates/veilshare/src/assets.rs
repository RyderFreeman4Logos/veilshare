use anyhow::{Result, ensure};

use crate::github::Files;

pub static WEB: &[(&str, &[u8])] = include!(concat!(env!("OUT_DIR"), "/web-assets.rs"));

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
    files.insert(
        ".veilshare-viewer".into(),
        Some(
            concat!("VeilShare viewer ", env!("CARGO_PKG_VERSION"), "\n")
                .as_bytes()
                .to_vec(),
        ),
    );
    Ok(files)
}
