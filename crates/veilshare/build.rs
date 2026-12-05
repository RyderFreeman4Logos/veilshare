use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn main() {
    let assets = Path::new("../../web/dist");
    println!("cargo:rerun-if-changed=../../web/dist");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("web-assets.rs");
    let mut rust = String::from("&[");
    if assets.join("index.html").is_file() {
        add(assets, assets, &mut rust);
    }
    rust.push(']');
    fs::write(output, rust).unwrap();
}

fn add(root: &Path, dir: &Path, rust: &mut String) {
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    paths.sort_unstable();
    for path in paths {
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(
            !metadata.file_type().is_symlink(),
            "viewer assets cannot be symlinks"
        );
        if metadata.is_dir() {
            add(root, &path, rust);
        } else {
            let name = path.strip_prefix(root).unwrap().to_str().unwrap();
            assert!(
                name == "index.html" || name.starts_with("assets/"),
                "unexpected build asset {name}"
            );
            let source = path.canonicalize().unwrap();
            rust.push_str(&format!("({name:?}, include_bytes!({source:?})),"));
        }
    }
}
