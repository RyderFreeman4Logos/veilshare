use std::{
    env,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub repository: String,
    pub branch: String,
    pub pages_url: String,
    pub port: u16,
    pub socket: Option<PathBuf>,
}

pub struct Paths {
    pub config: PathBuf,
    pub state: PathBuf,
}

impl Paths {
    pub fn discover() -> Result<Self> {
        let home = env::var_os("HOME").context("HOME is missing")?;
        let home = PathBuf::from(home);
        let base = |key: &str, fallback: &str| -> PathBuf {
            env::var_os(key)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .unwrap_or_else(|| home.join(fallback))
                .join("veilshare")
        };
        Ok(Self {
            config: base("XDG_CONFIG_HOME", ".config"),
            state: base("XDG_DATA_HOME", ".local/share"),
        })
    }

    pub fn ensure(&self) -> Result<()> {
        private_dir(&self.config)?;
        private_dir(&self.state)
    }

    pub fn prepare_open(&self) -> Result<()> {
        check_dir(&self.config)?;
        check_dir(&self.state)
    }

    pub fn load(&self) -> Result<Config> {
        self.prepare_open()?;
        let bytes = read_private(&self.config.join("config.toml"), 32_768)?;
        let text = std::str::from_utf8(&bytes)?;
        let config: Config =
            toml::from_str(text).map_err(|_| anyhow::anyhow!("invalid vault configuration"))?;
        config.validate()?;
        Ok(config)
    }

    pub fn secret(&self, file: &str) -> Result<Zeroizing<String>> {
        let mut bytes = read_private(&self.config.join(file), 16_384)?;
        let mut string = String::from_utf8(std::mem::take(&mut *bytes))
            .map_err(|_| anyhow::anyhow!("invalid credential encoding"))?;
        string.truncate(string.trim_end().len());
        ensure!(!string.is_empty(), "empty credential");
        Ok(Zeroizing::new(string))
    }
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        let valid_component = |part: &str| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part.len() <= 100
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        };
        let (owner, repo) = self
            .repository
            .split_once('/')
            .context("repository must be owner/name")?;
        ensure!(
            valid_component(owner) && valid_component(repo),
            "invalid repository name"
        );
        ensure!(
            self.branch.split('/').all(valid_component)
                && !self.branch.contains("..")
                && !self.branch.ends_with('.')
                && !self
                    .branch
                    .split('/')
                    .any(|part| part.starts_with('.') || part.ends_with(".lock")),
            "invalid branch name"
        );
        let site = base_url(&self.pages_url, false)?;
        ensure!(
            site.port().is_none(),
            "GitHub Pages uses the HTTPS default port"
        );
        let host = site.host_str().context("missing GitHub Pages host")?;
        if host.ends_with(".github.io") {
            ensure!(
                self.canonical_site(&site),
                "Pages URL belongs to a different GitHub repository"
            );
        } else {
            ensure!(
                site.path() == "/"
                    && host.contains('.')
                    && host.parse::<std::net::IpAddr>().is_err()
                    && host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')),
                "a custom Pages domain must be an HTTPS domain root"
            );
        }
        ensure!(self.port != 0, "port must be nonzero");
        if let Some(socket) = &self.socket {
            ensure!(
                socket.is_absolute() && socket.file_name().is_some(),
                "socket must be an absolute file path"
            );
        }
        Ok(())
    }

    pub fn canonical_site(&self, url: &Url) -> bool {
        let Some((owner, repo)) = self.repository.split_once('/') else {
            return false;
        };
        let host = format!("{}.github.io", owner.to_ascii_lowercase());
        let path = if repo.eq_ignore_ascii_case(&host) {
            "/".to_owned()
        } else {
            format!("/{repo}/")
        };
        url.host_str() == Some(&host) && url.path() == path
    }
}

pub fn base_url(raw: &str, allow_loopback: bool) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| anyhow::anyhow!("invalid archive URL"))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "[::1]" | "localhost"));
    ensure!(
        url.scheme() == "https" || (allow_loopback && url.scheme() == "http" && loopback),
        "archive URL must use HTTPS"
    );
    ensure!(
        url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && url.path().ends_with('/'),
        "archive URL must be a base URL ending with /"
    );
    Ok(url)
}

pub fn now() -> Result<String> {
    Ok(OffsetDateTime::now_utc()
        .replace_nanosecond(0)?
        .format(&Rfc3339)?)
}

pub fn random_hex<const N: usize>() -> Result<String> {
    let mut random = [0u8; N];
    getrandom::fill(&mut random)
        .map_err(|_| anyhow::anyhow!("operating system entropy unavailable"))?;
    Ok(hex::encode(random))
}

pub fn private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        let parent = path.parent().context("missing directory parent")?;
        fs::create_dir_all(parent)?;
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => File::open(parent)?.sync_all()?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
    }
    check_dir(path)
}

pub fn check_dir(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && m.mode() & 0o077 == 0 && m.uid() == unsafe { libc::geteuid() },
        "directory must be owner-only and must not be a symlink: {}",
        path.display()
    );
    Ok(())
}

pub fn read_private(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.mode() & 0o077 == 0 && m.uid() == unsafe { libc::geteuid() },
        "file must be owner-only and must not be a symlink: {}",
        path.display()
    );
    ensure!(m.len() <= max as u64, "local file exceeds its size limit");
    let mut bytes = Zeroizing::new(Vec::new());
    file.take((max + 1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "local file exceeds its size limit");
    Ok(bytes)
}

pub fn private_write(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let parent = path.parent().context("missing file parent")?;
    check_dir(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    if replace {
        if let Ok(m) = fs::symlink_metadata(path)
            && (!m.is_file() || m.mode() & 0o077 != 0 || m.uid() != unsafe { libc::geteuid() })
        {
            bail!("refusing to replace untrusted local file");
        }
        file.persist(path)?;
    } else {
        file.persist_noclobber(path)?;
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn exclusive_lock(directory: &Path) -> Result<File> {
    check_dir(directory)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(directory.join(".veilshare.lock"))?;
    fs2::FileExt::try_lock_exclusive(&file).context("another VeilShare writer is active")?;
    Ok(file)
}

pub fn shared_lock(directory: &Path) -> Result<File> {
    check_dir(directory)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(directory.join(".veilshare.lock"))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.mode() & 0o077 == 0
            && metadata.uid() == unsafe { libc::geteuid() },
        "invalid archive lock"
    );
    fs2::FileExt::try_lock_shared(&file).context("archive sync is in progress")?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn refuses_insecure_state_and_existing_keys() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("vault");
        private_dir(&root)?;
        let secret = root.join("key");
        private_write(&secret, b"synthetic", false)?;
        assert!(private_write(&secret, b"other", false).is_err());
        assert_eq!(*read_private(&secret, 9)?, b"synthetic");
        let link = root.join("link");
        symlink(&secret, &link)?;
        assert!(read_private(&link, 9).is_err());
        assert!(private_write(&link, b"other", true).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
        assert!(check_dir(&root).is_err());
        Ok(())
    }

    #[test]
    fn rejects_a_different_github_pages_project() {
        let mut config = Config {
            repository: "Owner/archive".into(),
            branch: "main".into(),
            pages_url: "https://owner.github.io/archive/".into(),
            port: 18421,
            socket: None,
        };
        assert!(config.validate().is_ok());
        config.pages_url = "https://other.github.io/archive/".into();
        assert!(config.validate().is_err());
        config.pages_url = "https://owner.github.io/wrong/".into();
        assert!(config.validate().is_err());
        config.pages_url = "https://192.0.2.1/".into();
        assert!(config.validate().is_err());
    }
}
