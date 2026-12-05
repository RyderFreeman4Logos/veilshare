mod assets;
mod config;
mod daemon;
mod db;
mod github;
mod local_viewer;
mod sync;

use anyhow::{Context, Result, ensure};
use clap::{Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
};
use veilshare_core::{
    crypto::{create_vault, unwrap_vault_key},
    schema::FeedManifest,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    config::{
        Config, Paths, exclusive_lock, now, private_dir, private_write, random_hex, read_private,
    },
    daemon::Publisher,
    db::{Db, STOP_NONCES, State, WARN_NONCES},
    github::{ENVELOPE, ExpectedFiles, Github, digest},
};

#[derive(Parser)]
#[command(version, about = "Explicit encrypted snapshots for Open WebUI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Init(Init),
    Serve,
    Inspect,
    #[command(alias = "revoke")]
    Unpublish {
        share_id: String,
    },
    UpgradeWeb,
    InstallService,
    Sync(sync::SyncArgs),
    LocalViewer {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 0)]
        port: u16,
    },
}

#[derive(Args)]
struct Init {
    #[arg(long)]
    repo: String,
    #[arg(long, default_value = "main")]
    branch: String,
    #[arg(long)]
    url: String,
    #[arg(long)]
    token_file: Option<PathBuf>,
    #[arg(long, default_value_t = 18421)]
    port: u16,
    #[arg(long)]
    socket: Option<PathBuf>,
    #[arg(long)]
    show_capability: bool,
}

#[derive(Serialize, Deserialize)]
struct LocalVault {
    identity: String,
    envelope: Vec<u8>,
}

impl Drop for LocalVault {
    fn drop(&mut self) {
        self.identity.zeroize();
    }
}

fn load_vault(paths: &Paths) -> Result<LocalVault> {
    let bytes = read_private(&paths.config.join("vault.json"), 256_000)?;
    serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("local vault record is malformed"))
}

fn publisher(paths: &Paths, config: Config, db: Db) -> Result<Publisher> {
    let vault = load_vault(paths)?;
    if let Some(state) = db.state()? {
        ensure!(
            digest(&vault.envelope) == state.envelope_digest,
            "local envelope differs from durable vault state"
        );
    }
    let key = unwrap_vault_key(&vault.identity, &vault.envelope)?;
    let remote = Github::new(&config, paths.secret("github-pat")?)?;
    Ok(Publisher {
        config,
        db,
        remote,
        key,
        identity: Zeroizing::new(vault.identity.clone()),
    })
}

fn regular(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(metadata.is_file(), "unexpected local vault file");
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

async fn init(paths: &Paths, args: Init) -> Result<()> {
    let mut files = assets::new_files()?;
    let config = Config {
        repository: args.repo,
        branch: args.branch,
        pages_url: args.url,
        port: args.port,
        socket: args.socket,
    };
    config.validate()?;
    paths.ensure()?;
    let _lock = exclusive_lock(&paths.state)?;
    if let Some(socket) = &config.socket {
        private_dir(socket.parent().context("invalid socket path")?)?;
    }

    let config_path = paths.config.join("config.toml");
    let pat_path = paths.config.join("github-pat");
    let vault_path = paths.config.join("vault.json");
    let db_path = paths.state.join("state.db");
    let have_config = regular(&config_path)?;
    let have_vault = regular(&vault_path)?;
    if have_config {
        let saved = paths.load()?;
        ensure!(
            saved.repository == config.repository
                && saved.branch == config.branch
                && saved.pages_url == config.pages_url
                && saved.port == config.port
                && saved.socket == config.socket,
            "existing configuration differs; initialization will not replace it"
        );
    } else {
        ensure!(
            !have_vault && !regular(&db_path)?,
            "incomplete vault requires explicit recovery"
        );
    }
    let have_pat = regular(&pat_path)?;
    let token = if have_pat {
        paths.secret("github-pat")?
    } else if let Some(file) = &args.token_file {
        let mut bytes = read_private(file, 16384)?;
        let mut token = String::from_utf8(std::mem::take(&mut *bytes))
            .map_err(|_| anyhow::anyhow!("invalid credential encoding"))?;
        token.truncate(token.trim_end().len());
        Zeroizing::new(token)
    } else {
        Zeroizing::new(rpassword::prompt_password(
            "Deployment repository fine-grained PAT: ",
        )?)
    };
    let remote = Github::new(&config, token.clone())?;
    remote.validate_repo(&config.repository).await?;
    remote.verify_site(&config).await?;
    if !have_pat {
        private_write(&pat_path, token.as_bytes(), false)?;
    }
    if !have_config {
        private_write(
            &config_path,
            toml::to_string_pretty(&config)?.as_bytes(),
            false,
        )?;
    }
    let db = Db::open(&db_path, !have_vault)?;
    if !have_vault {
        ensure!(
            db.state()?.is_none() && db.nonce_count()? == 0,
            "missing local identity; refusing to replace existing vault"
        );
        let head = remote.initialize_branch().await?;
        let tree = remote.tree(&head).await?;
        remote.check_baseline(&tree, "", &None).await?;
        let generated = create_vault(&now()?)?;
        let vault = LocalVault {
            identity: generated.identity.to_string(),
            envelope: generated.envelope,
        };
        let bytes = Zeroizing::new(serde_json::to_vec(&vault)?);
        private_write(&vault_path, &bytes, false)?;
    }
    let api_token = paths.config.join("api-token");
    if !regular(&api_token)? {
        private_write(&api_token, random_hex::<32>()?.as_bytes(), false)?;
    }
    let state = db.state()?;
    if state.is_none() {
        let vault = load_vault(paths)?;
        db.seed(&State {
            feed: FeedManifest::new(now()?),
            records: Vec::new(),
            envelope_digest: digest(&vault.envelope),
            feed_digest: None,
        })?;
    }
    let mut publisher = publisher(paths, config, db)?;
    publisher.recover().await?;
    let state = publisher.db.state()?.context("missing vault state")?;
    if state.feed_digest.is_none() {
        let head = publisher.remote.initialize_branch().await?;
        let tree = publisher.remote.tree(&head).await?;
        publisher
            .remote
            .check_baseline(&tree, &state.envelope_digest, &None)
            .await?;
        files.insert(ENVELOPE.into(), Some(load_vault(paths)?.envelope.clone()));
        publisher.publish_feed(files, state).await?;
    }
    let (head, _) = publisher.inspect_remote().await?;
    println!("Vault initialized; GitHub ref verified at {head}. Pages availability is separate.");
    if args.show_capability {
        publisher.remote.verify_viewer(&publisher.config).await?;
        let mut url = config::base_url(&publisher.config.pages_url, false)?;
        url.set_fragment(Some(&format!("key={}", publisher.identity.trim())));
        println!("{url}");
    }
    Ok(())
}

async fn upgrade(publisher: &mut Publisher) -> Result<()> {
    let mut assets = assets::new_files()?;
    publisher.recover().await?;
    let state = publisher.db.state()?.context("vault is not initialized")?;
    ensure!(state.feed_digest.is_some(), "vault is not initialized");
    let (_, tree) = publisher.inspect_remote().await?;
    let marker = publisher
        .remote
        .file(&tree, assets::MARKER, 1024)
        .await?
        .context("viewer ownership marker is missing")?;
    let marker_text = std::str::from_utf8(&marker)?;
    let index = publisher
        .remote
        .file(&tree, "index.html", 2 * 1024 * 1024)
        .await?
        .context("viewer index is missing")?;
    ensure!(
        marker_text.starts_with("VeilShare viewer ")
            && marker_text.lines().nth(1) == Some(digest(&index).as_str()),
        "the current viewer index has changed outside VeilShare"
    );
    let mut expected = ExpectedFiles::new();
    // shortcut: keep old hashed assets until an explicit garbage collector owns them.
    let mut unchanged = Vec::new();
    for (path, data) in &assets {
        let previous = publisher
            .remote
            .file(&tree, path, veilshare_core::wire::MAX_BLOB_BYTES)
            .await?;
        if let Some(previous) = previous {
            expected.insert(path.clone(), Some(digest(&previous)));
            if path == ".nojekyll" || Some(&previous) == data.as_ref() {
                unchanged.push(path.clone());
                continue;
            }
            ensure!(
                !path.starts_with("assets/"),
                "a hashed viewer asset would replace unrelated content"
            );
        } else {
            expected.insert(path.clone(), None);
        }
    }
    for path in unchanged {
        assets.remove(&path);
    }
    if !assets.is_empty() {
        publisher.stage_assets(assets, state, expected).await?;
    }
    println!("Viewer assets updated; the vault and feed were preserved.");
    Ok(())
}

fn install_service() -> Result<()> {
    let exe = std::env::current_exe()?.canonicalize()?;
    let exe = exe.to_str().context("executable path is not UTF-8")?;
    ensure!(
        exe.starts_with('/') && !exe.chars().any(char::is_control),
        "invalid executable path"
    );
    let exe = exe
        .replace('%', "%%")
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let paths = Paths::discover()?;
    paths.load()?;
    let directory = paths
        .config
        .parent()
        .context("invalid config path")?
        .join("systemd/user");
    fs::create_dir_all(&directory)?;
    let path = directory.join("veilshare.service");
    let unit = format!(
        "[Unit]\nDescription=VeilShare local archive publisher\nAfter=network-online.target\n\n[Service]\nExecStart=\"{exe}\" serve\nRestart=on-failure\nRestartSec=15\nNoNewPrivileges=yes\nPrivateTmp=yes\nUMask=0077\n\n[Install]\nWantedBy=default.target\n"
    );
    match fs::symlink_metadata(&path) {
        Ok(metadata) => ensure!(
            metadata.is_file() && fs::read(&path)? == unit.as_bytes(),
            "existing user unit differs; install will not replace it"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            use std::io::Write;
            let mut temp = tempfile::NamedTempFile::new_in(&directory)?;
            temp.write_all(unit.as_bytes())?;
            temp.as_file().sync_all()?;
            temp.persist_noclobber(&path)?;
        }
        Err(e) => return Err(e.into()),
    }
    for args in [
        &["daemon-reload"][..],
        &["enable", "--now", "veilshare.service"],
    ] {
        ensure!(
            std::process::Command::new("systemctl")
                .arg("--user")
                .args(args)
                .status()?
                .success(),
            "systemd user unit could not be enabled"
        );
    }
    Ok(())
}

async fn run(arguments: Cli) -> Result<()> {
    let command = match arguments.command {
        Command::Sync(args) => return sync::run(args).await,
        Command::LocalViewer { out, port } => return local_viewer::run(out, port).await,
        command => command,
    };
    let paths = Paths::discover()?;
    match command {
        Command::Init(args) => return init(&paths, args).await,
        Command::InstallService => return install_service(),
        _ => (),
    }
    let config = paths.load()?;
    let _lock = exclusive_lock(&paths.state)?;
    let db = Db::open(&paths.state.join("state.db"), false)?;
    if matches!(command, Command::Inspect) {
        let state = db.state()?.context("missing vault state")?;
        let count = db.nonce_count()?;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "version": env!("CARGO_PKG_VERSION"), "wire": "VSH1",
                "initialized": state.feed_digest.is_some(), "repository": config.repository,
                "branch": config.branch, "active_shares": state.feed.sessions.len(),
                "pending": db.pending()?.is_some(), "nonces":count, "nonce_limit":STOP_NONCES,
                "nonce_budget_warning":count >= WARN_NONCES,
            }))?
        );
        return Ok(());
    }
    let mut publisher = publisher(&paths, config, db)?;
    match command {
        Command::Serve => daemon::serve(publisher, paths.secret("api-token")?).await?,
        Command::Unpublish { share_id } => println!(
            "Removed from current archive: {}",
            publisher.unpublish(&share_id).await?
        ),
        Command::UpgradeWeb => upgrade(&mut publisher).await?,
        _ => unreachable!(),
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    // SQLite journals and Unix socket files inherit this.
    unsafe { libc::umask(0o077) };
    if let Err(error) = run(Cli::parse()).await {
        eprintln!("veilshare: {error:#}");
        std::process::exit(1);
    }
}
