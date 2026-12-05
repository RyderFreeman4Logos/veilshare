//! Incremental, authenticated snapshots to a private local plaintext directory.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Args, ValueEnum};
use reqwest::{
    Client, StatusCode, Url,
    header::{CACHE_CONTROL, ETAG, HeaderValue, IF_NONE_MATCH, RETRY_AFTER},
};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::task::JoinSet;
use veilshare_core::{
    crypto::{DataKey, MAX_ENVELOPE_BYTES, unwrap_vault_key},
    schema::{FeedEntry, FeedManifest, Role, SessionSnapshot, valid_share_id},
    wire::{FEED_PATH, MAX_BLOB_BYTES, MAX_PLAINTEXT_BYTES, decrypt_blob},
};
use zeroize::Zeroizing;

use crate::{
    config::{
        base_url, check_dir, exclusive_lock, private_dir, private_write, read_private, shared_lock,
    },
    github::{ENVELOPE, archive_client, digest, limited_body},
};

const STATE: &str = ".veilshare-sync.json";
const STAGING: &str = ".veilshare-staging";
const PENDING: &str = ".veilshare-pending";
const MANIFEST: &str = "manifest.json";
const JOURNAL: &str = "journal.json";
const MAX_STATE_BYTES: usize = 32 * 1024 * 1024;
const MAX_MARKDOWN_BYTES: usize = 32 * 1024 * 1024;
const MAX_KEY_FILE_BYTES: usize = 4_096;
const PAGES_ATTEMPTS: usize = 3;

#[derive(Args)]
pub struct SyncArgs {
    /// HTTPS base URL or complete capability URL (prefer a separate key file).
    #[arg(long)]
    url: Option<String>,
    /// Owner-only hybrid age private key file, or "-" for standard input.
    #[arg(long, conflicts_with = "key_stdin")]
    key_file: Option<PathBuf>,
    /// Read the hybrid age private key from standard input.
    #[arg(long)]
    key_stdin: bool,
    /// Private output directory. The archive is stored as plaintext.
    #[arg(long, default_value = "./archive")]
    out: PathBuf,
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u16).range(1..=16))]
    concurrency: u16,
    #[arg(long, value_enum, default_value_t = OutputFormat::Both)]
    format: OutputFormat,
    /// Emit a metadata-only status record as JSON.
    #[arg(long)]
    json: bool,
    /// Remove local copies of sessions no longer in the remote manifest.
    #[arg(long)]
    prune: bool,
    /// Permit HTTP for explicit loopback development.
    #[arg(long)]
    allow_loopback: bool,
    /// Accept an older or conflicting revision for explicit recovery.
    #[arg(long)]
    allow_rollback: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Json,
    Markdown,
    Both,
}

impl OutputFormat {
    fn json(self) -> bool {
        matches!(self, Self::Json | Self::Both)
    }

    fn markdown(self) -> bool {
        matches!(self, Self::Markdown | Self::Both)
    }
}

struct Scope {
    base: Url,
    identity_sha256: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u8,
    archive_url: String,
    identity_sha256: String,
    envelope_sha256: String,
    generated_at: String,
    manifest_sha256: String,
    etag: Option<String>,
    entries: BTreeMap<String, ArchivedEntry>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchivedEntry {
    revision: u32,
    content_sha256: String,
    archived_deleted: bool,
    json_sha256: Option<String>,
    markdown_sha256: Option<String>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ArchiveFile {
    Manifest,
    Json(String),
    Markdown(String),
}

impl ArchiveFile {
    fn path(&self, directory: &Path) -> Result<PathBuf> {
        match self {
            Self::Manifest => Ok(directory.join(MANIFEST)),
            Self::Json(id) | Self::Markdown(id) => {
                ensure!(valid_share_id(id), "invalid local archive share ID");
                if matches!(self, Self::Json(_)) {
                    Ok(directory.join("json").join(format!("{id}.json")))
                } else {
                    Ok(directory.join("markdown").join(format!("{id}.md")))
                }
            }
        }
    }

    fn limit(&self) -> usize {
        match self {
            Self::Markdown(_) => MAX_MARKDOWN_BYTES,
            _ => MAX_PLAINTEXT_BYTES,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    next: State,
    writes: BTreeMap<ArchiveFileKey, String>,
    deletes: BTreeMap<ArchiveFileKey, String>,
}

// JSON object keys must be strings. Convert through these exact names before any filesystem I/O.
type ArchiveFileKey = String;

impl ArchiveFile {
    fn key(&self) -> ArchiveFileKey {
        match self {
            Self::Manifest => MANIFEST.into(),
            Self::Json(id) => format!("json/{id}.json"),
            Self::Markdown(id) => format!("markdown/{id}.md"),
        }
    }

    fn from_key(key: &str) -> Result<Self> {
        let file = if key == MANIFEST {
            Self::Manifest
        } else if let Some(id) = key
            .strip_prefix("json/")
            .and_then(|p| p.strip_suffix(".json"))
        {
            Self::Json(id.to_owned())
        } else if let Some(id) = key
            .strip_prefix("markdown/")
            .and_then(|p| p.strip_suffix(".md"))
        {
            Self::Markdown(id.to_owned())
        } else {
            bail!("invalid local archive path");
        };
        file.path(Path::new(""))?;
        Ok(file)
    }
}

#[derive(Default, Serialize)]
struct Changes {
    added: Vec<String>,
    updated: Vec<String>,
    removed: Vec<String>,
}

impl Changes {
    fn report(&self, json: bool) -> Result<()> {
        let changed = self.added.len() + self.updated.len() + self.removed.len();
        let status = if changed == 0 { "up_to_date" } else { "synced" };
        let mut output = io::stdout().lock();
        if json {
            serde_json::to_writer(
                &mut output,
                &serde_json::json!({
                    "status": status, "changed": changed, "added": self.added,
                    "updated": self.updated, "removed": self.removed,
                }),
            )?;
            writeln!(output)?;
        } else {
            writeln!(output, "{status} ({changed} sessions changed)")?;
        }
        Ok(())
    }
}

struct Retryable(Duration);

impl std::fmt::Display for Retryable {
    fn fmt(&self, writer: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writer.write_str("archive snapshot temporarily unavailable")
    }
}

impl std::fmt::Debug for Retryable {
    fn fmt(&self, writer: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, writer)
    }
}
impl std::error::Error for Retryable {}

fn fresh(error: anyhow::Error) -> anyhow::Error {
    error.context(Retryable(Duration::from_millis(300)))
}

pub async fn run(mut args: SyncArgs) -> Result<()> {
    let source = Zeroizing::new(
        args.url
            .take()
            .or_else(|| std::env::var("VEILSHARE_URL").ok())
            .context("supply --url or VEILSHARE_URL")?,
    );
    let (base, fragment) = source
        .split_once('#')
        .map_or((source.as_str(), None), |(base, rest)| (base, Some(rest)));
    let base = base_url(base, args.allow_loopback)?;
    let fragment_identity = fragment.map(parse_fragment).transpose()?;
    let identity = load_identity(&args, fragment_identity)?;
    drop(source);
    let scope = Scope {
        base,
        identity_sha256: digest(identity.as_bytes()),
    };

    let directory = std::env::current_dir()?.join(&args.out);
    private_dir(&directory)?;
    let _lock = exclusive_lock(&directory)?;
    prepare_tree(&directory)?;
    if present(&directory.join(PENDING))? {
        finish(&directory, &scope)?;
    }
    clear_staging(&directory)?;
    let state = read_state(&directory, &scope, args.allow_rollback)?;
    let client = archive_client()?;
    let mut key = None;
    for attempt in 0..PAGES_ATTEMPTS {
        let result = sync_once(
            &args,
            &directory,
            &scope,
            &identity,
            state.as_ref(),
            &client,
            &mut key,
            attempt == 0,
        )
        .await;
        match result {
            Ok(changes) => return changes.report(args.json),
            Err(error) => {
                clear_staging(&directory)?;
                if let Some(retry) = error.downcast_ref::<Retryable>()
                    && attempt + 1 < PAGES_ATTEMPTS
                {
                    tokio::time::sleep(retry.0 * (attempt as u32 + 1)).await;
                    continue;
                }
                return Err(error);
            }
        }
    }
    unreachable!("a bounded sync returns a result");
}

fn parse_fragment(fragment: &str) -> Result<&str> {
    let (mut key, mut share) = (None, None);
    for pair in fragment.split('&') {
        match pair.split_once('=') {
            Some(("key", value)) if key.is_none() => key = Some(value),
            Some(("s", value)) if share.is_none() && valid_share_id(value) => share = Some(value),
            _ => bail!("invalid or duplicate capability fragment field"),
        }
    }
    key.context("capability fragment has no vault identity")
}

fn load_identity(args: &SyncArgs, fragment: Option<&str>) -> Result<Zeroizing<String>> {
    ensure!(
        fragment.is_none() || (!args.key_stdin && args.key_file.is_none()),
        "capability fragment and explicit key source conflict"
    );
    let mut input = Zeroizing::new(Vec::new());
    if args.key_stdin || args.key_file.as_deref() == Some(Path::new("-")) {
        io::stdin()
            .take((MAX_KEY_FILE_BYTES + 1) as u64)
            .read_to_end(&mut input)?;
    } else if let Some(path) = &args.key_file {
        input = read_private(path, MAX_KEY_FILE_BYTES)
            .map_err(|_| anyhow!("unable to read owner-only vault identity file"))?;
    } else if let Some(key) = fragment {
        input.extend_from_slice(key.as_bytes());
    } else if let Ok(key) = std::env::var("VEILSHARE_KEY") {
        input = Zeroizing::new(key.into_bytes());
    } else {
        bail!("supply a vault identity through a key file, stdin, or a capability");
    }
    ensure!(
        input.len() <= MAX_KEY_FILE_BYTES,
        "vault identity input exceeds size limit"
    );
    let text = std::str::from_utf8(&input).map_err(|_| anyhow!("invalid vault identity input"))?;
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let key = lines.next().context("vault identity input is empty")?;
    ensure!(
        lines.next().is_none()
            && key.len() <= 128
            && key.starts_with("AGE-SECRET-KEY-PQ-")
            && key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'-'),
        "expected one hybrid age private key"
    );
    Ok(Zeroizing::new(key.to_owned()))
}

fn prepare_tree(directory: &Path) -> Result<()> {
    private_dir(directory)?;
    private_dir(&directory.join("json"))?;
    private_dir(&directory.join("markdown"))?;
    Ok(())
}

fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn clear_staging(directory: &Path) -> Result<()> {
    let staging = directory.join(STAGING);
    if present(&staging)? {
        check_dir(&staging)?;
        fs::remove_dir_all(&staging)?;
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

fn safe_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn timestamp(value: &str) -> Result<OffsetDateTime> {
    ensure!(value.ends_with('Z'), "invalid archive generation time");
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_| anyhow!("invalid archive generation time"))
}

fn validate_state(state: &State, scope: &Scope) -> Result<()> {
    ensure!(
        state.archive_url == scope.base.as_str() && state.identity_sha256 == scope.identity_sha256,
        "local archive is bound to a different vault"
    );
    ensure!(
        state.version == 1
            && safe_hash(&state.envelope_sha256)
            && safe_hash(&state.manifest_sha256)
            && state.etag.as_deref().is_none_or(valid_etag)
            && state.entries.iter().all(|(id, record)| {
                valid_share_id(id)
                    && record.revision > 0
                    && safe_hash(&record.content_sha256)
                    && record.json_sha256.as_deref().is_none_or(safe_hash)
                    && record.markdown_sha256.as_deref().is_none_or(safe_hash)
            }),
        "invalid local archive state"
    );
    timestamp(&state.generated_at)?;
    Ok(())
}

fn read_state(directory: &Path, scope: &Scope, recover: bool) -> Result<Option<State>> {
    let path = directory.join(STATE);
    if !present(&path)? {
        return Ok(None);
    }
    let bytes = read_private(&path, MAX_STATE_BYTES)?;
    match serde_json::from_slice::<State>(&bytes) {
        Ok(state) => {
            validate_state(&state, scope)?;
            Ok(Some(state))
        }
        Err(_) if recover => Ok(None),
        Err(_) => {
            bail!("local archive state is damaged; use --allow-rollback for explicit recovery")
        }
    }
}

fn valid_etag(etag: &str) -> bool {
    let quoted = etag.strip_prefix("W/").unwrap_or(etag);
    quoted.len() >= 2
        && etag.len() <= 512
        && quoted.starts_with('"')
        && quoted.ends_with('"')
        && quoted[1..quoted.len() - 1]
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'"')
}

fn matches_local(directory: &Path, file: &ArchiveFile, sha256: &str) -> bool {
    file.path(directory)
        .and_then(|path| read_private(&path, file.limit()))
        .is_ok_and(|bytes| digest(&bytes) == sha256)
}

fn checked_manifest(directory: &Path, state: &State) -> Result<FeedManifest> {
    let bytes = read_private(&directory.join(MANIFEST), MAX_PLAINTEXT_BYTES)?;
    ensure!(
        digest(&bytes) == state.manifest_sha256,
        "local feed checksum mismatch"
    );
    let manifest: FeedManifest = serde_json::from_slice(&bytes)?;
    manifest.validate()?;
    Ok(manifest)
}

pub fn viewer_manifest(directory: &Path) -> Result<(File, FeedManifest)> {
    let lock = shared_lock(directory)?;
    ensure!(
        !present(&directory.join(PENDING))?,
        "archive sync needs recovery"
    );
    let bytes = read_private(&directory.join(STATE), MAX_STATE_BYTES)?;
    let state: State = serde_json::from_slice(&bytes)?;
    ensure!(state.version == 1, "unsupported local archive version");
    Ok((lock, checked_manifest(directory, &state)?))
}

fn local_complete(directory: &Path, state: &State, format: OutputFormat, prune: bool) -> bool {
    let Ok(manifest) = checked_manifest(directory, state) else {
        return false;
    };
    let active_count = state
        .entries
        .values()
        .filter(|entry| !entry.archived_deleted)
        .count();
    manifest.generated_at == state.generated_at
        && manifest.sessions.len() == active_count
        && manifest.sessions.iter().all(|entry| {
            state.entries.get(&entry.share_id).is_some_and(|record| {
                !record.archived_deleted
                    && record.revision == entry.revision
                    && record.content_sha256 == entry.content_sha256
                    && local_entry_complete(directory, &entry.share_id, record, format)
            })
        })
        && (!prune
            || state.entries.values().all(|record| {
                !record.archived_deleted
                    || (record.json_sha256.is_none() && record.markdown_sha256.is_none())
            }))
}

fn local_entry_complete(
    directory: &Path,
    id: &str,
    record: &ArchivedEntry,
    format: OutputFormat,
) -> bool {
    let check = |requested, file, checksum: Option<&str>| {
        !(requested || checksum.is_some())
            || checksum.is_some_and(|sha| matches_local(directory, &file, sha))
    };
    check(
        format.json(),
        ArchiveFile::Json(id.to_owned()),
        record.json_sha256.as_deref(),
    ) && check(
        format.markdown(),
        ArchiveFile::Markdown(id.to_owned()),
        record.markdown_sha256.as_deref(),
    )
}

struct ResponseData {
    body: Vec<u8>,
    etag: Option<String>,
}

async fn download(
    client: &Client,
    base: &Url,
    path: &str,
    etag: Option<&str>,
    cap: usize,
) -> Result<Option<ResponseData>> {
    let url = base
        .join(path)
        .map_err(|_| anyhow!("invalid archive resource path"))?;
    ensure!(
        url.origin() == base.origin()
            && url.path().starts_with(base.path())
            && url.fragment().is_none(),
        "archive resource leaves its base scope"
    );
    let mut request = client.get(url).header(CACHE_CONTROL, "no-cache");
    if let Some(etag) = etag {
        request = request.header(
            IF_NONE_MATCH,
            HeaderValue::from_str(etag).map_err(|_| anyhow!("invalid local archive validator"))?,
        );
    }
    let response = request
        .send()
        .await
        .map_err(|_| fresh(anyhow!("archive request failed")))?;
    match response.status() {
        StatusCode::NOT_MODIFIED if etag.is_some() => return Ok(None),
        StatusCode::OK => {}
        status
            if status == StatusCode::TOO_MANY_REQUESTS
                || status.is_server_error()
                || status == StatusCode::NOT_FOUND =>
        {
            let delay = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                .map_or(Duration::from_millis(300), |seconds| {
                    Duration::from_secs(seconds.min(10))
                });
            return Err(
                anyhow!("archive resource returned HTTP {status}").context(Retryable(delay))
            );
        }
        status => bail!("archive resource returned HTTP {status}"),
    }
    let etag = response
        .headers()
        .get(ETAG)
        .and_then(|tag| tag.to_str().ok())
        .filter(|tag| valid_etag(tag))
        .map(str::to_owned);
    let body = limited_body(response, cap).await?;
    Ok(Some(ResponseData { body, etag }))
}

struct Vault {
    key: Arc<DataKey>,
    envelope_sha256: String,
}

#[allow(clippy::too_many_arguments)]
async fn sync_once(
    args: &SyncArgs,
    directory: &Path,
    scope: &Scope,
    identity: &str,
    saved: Option<&State>,
    client: &Client,
    vault: &mut Option<Vault>,
    conditional: bool,
) -> Result<Changes> {
    let validator = saved
        .filter(|state| conditional && local_complete(directory, state, args.format, args.prune))
        .and_then(|state| state.etag.as_deref());
    let Some(feed) = download(client, &scope.base, FEED_PATH, validator, MAX_BLOB_BYTES).await?
    else {
        return Ok(Changes::default());
    };
    if vault.is_none() {
        let envelope = download(client, &scope.base, ENVELOPE, None, MAX_ENVELOPE_BYTES)
            .await?
            .context("key envelope was not returned")?;
        let checksum = digest(&envelope.body);
        ensure!(
            saved.is_none_or(|state| state.envelope_sha256 == checksum),
            "remote vault key envelope changed"
        );
        *vault = Some(Vault {
            key: Arc::new(unwrap_vault_key(identity, &envelope.body)?),
            envelope_sha256: checksum,
        });
    }
    let vault = vault.as_ref().context("missing verified vault key")?;
    let plaintext = Zeroizing::new(decrypt_blob(&vault.key, FEED_PATH, &feed.body)?);
    let manifest: FeedManifest = serde_json::from_slice(&plaintext)
        .map_err(|_| anyhow!("invalid authenticated feed schema"))?;
    manifest.validate()?;
    if let Some(state) = saved {
        check_rollback(state, &manifest, args.allow_rollback).map_err(fresh)?;
    }

    let staging = directory.join(STAGING);
    prepare_tree(&staging)?;
    let mut journal = Journal {
        next: State {
            version: 1,
            archive_url: scope.base.to_string(),
            identity_sha256: scope.identity_sha256.clone(),
            envelope_sha256: vault.envelope_sha256.clone(),
            generated_at: manifest.generated_at.clone(),
            manifest_sha256: digest(&plaintext),
            etag: feed.etag,
            entries: saved.map_or_else(BTreeMap::new, |state| state.entries.clone()),
        },
        writes: BTreeMap::new(),
        deletes: BTreeMap::new(),
    };
    stage_file(&staging, &ArchiveFile::Manifest, &plaintext, &mut journal)?;
    let (plan, mut changes) =
        plan_downloads(args.format, args.prune, directory, &manifest, &mut journal);
    download_changes(
        args.concurrency,
        &staging,
        scope,
        client,
        &vault.key,
        plan,
        &mut journal,
        &mut changes,
    )
    .await?;
    validate_state(&journal.next, scope)?;
    let journal_bytes = Zeroizing::new(serde_json::to_vec(&journal)?);
    ensure!(
        journal_bytes.len() <= MAX_STATE_BYTES,
        "local sync journal exceeds its size limit"
    );
    private_write(&staging.join(JOURNAL), &journal_bytes, false)?;
    fs::rename(&staging, directory.join(PENDING))?;
    File::open(directory)?.sync_all()?;
    finish(directory, scope)?;
    changes.added.sort_unstable();
    changes.updated.sort_unstable();
    Ok(changes)
}

fn check_rollback(state: &State, manifest: &FeedManifest, allow: bool) -> Result<()> {
    if allow {
        return Ok(());
    }
    ensure!(
        timestamp(&manifest.generated_at)? >= timestamp(&state.generated_at)?,
        "remote feed predates the committed archive"
    );
    for entry in &manifest.sessions {
        if let Some(old) = state.entries.get(&entry.share_id) {
            ensure!(
                !old.archived_deleted
                    && (entry.revision > old.revision
                        || (entry.revision == old.revision
                            && entry.content_sha256 == old.content_sha256)),
                "remote feed contains a rolled-back or conflicting revision"
            );
        }
    }
    Ok(())
}

struct DownloadEntry {
    entry: FeedEntry,
    json: bool,
    markdown: bool,
    added: bool,
}

fn plan_downloads(
    format: OutputFormat,
    prune: bool,
    directory: &Path,
    manifest: &FeedManifest,
    journal: &mut Journal,
) -> (Vec<DownloadEntry>, Changes) {
    let mut changes = Changes::default();
    let live: BTreeSet<_> = manifest
        .sessions
        .iter()
        .map(|entry| entry.share_id.as_str())
        .collect();
    for (id, record) in &mut journal.next.entries {
        if live.contains(id.as_str()) {
            continue;
        }
        if !record.archived_deleted {
            changes.removed.push(id.clone());
            record.archived_deleted = true;
        }
        if prune {
            for (file, checksum) in [
                (ArchiveFile::Json(id.clone()), &mut record.json_sha256),
                (
                    ArchiveFile::Markdown(id.clone()),
                    &mut record.markdown_sha256,
                ),
            ] {
                if let Some(sha) = checksum.take() {
                    journal.deletes.insert(file.key(), sha);
                }
            }
        }
    }

    let downloads = manifest
        .sessions
        .iter()
        .filter_map(|entry| {
            let prior = journal.next.entries.get(&entry.share_id);
            if prior.is_some_and(|record| {
                !record.archived_deleted
                    && record.revision == entry.revision
                    && record.content_sha256 == entry.content_sha256
                    && local_entry_complete(directory, &entry.share_id, record, format)
            }) {
                return None;
            }
            Some(DownloadEntry {
                entry: entry.clone(),
                json: format.json() || prior.is_some_and(|old| old.json_sha256.is_some()),
                markdown: format.markdown()
                    || prior.is_some_and(|old| old.markdown_sha256.is_some()),
                added: prior.is_none_or(|old| old.archived_deleted),
            })
        })
        .collect();
    (downloads, changes)
}

struct VerifiedDownload {
    plan: DownloadEntry,
    json: Zeroizing<Vec<u8>>,
    markdown: Option<Zeroizing<String>>,
}

#[allow(clippy::too_many_arguments)]
async fn download_changes(
    concurrency: u16,
    staging: &Path,
    scope: &Scope,
    client: &Client,
    key: &Arc<DataKey>,
    plan: Vec<DownloadEntry>,
    journal: &mut Journal,
    changes: &mut Changes,
) -> Result<()> {
    let mut pending = plan.into_iter();
    let mut requests = JoinSet::new();
    let queue_next = |requests: &mut JoinSet<Result<VerifiedDownload>>, plan: DownloadEntry| {
        requests.spawn(verified_download(
            client.clone(),
            scope.base.clone(),
            key.clone(),
            plan,
        ));
    };
    for entry in pending.by_ref().take(concurrency.into()) {
        queue_next(&mut requests, entry);
    }
    while let Some(item) = requests.join_next().await {
        let downloaded = item.map_err(|_| anyhow!("session download task failed"))??;
        let entry = downloaded.plan.entry;
        let id = &entry.share_id;
        let json_sha256 = if downloaded.plan.json {
            Some(stage_file(
                staging,
                &ArchiveFile::Json(id.clone()),
                &downloaded.json,
                journal,
            )?)
        } else {
            None
        };
        let markdown_sha256 = if let Some(markdown) = downloaded.markdown {
            Some(stage_file(
                staging,
                &ArchiveFile::Markdown(id.clone()),
                markdown.as_bytes(),
                journal,
            )?)
        } else {
            None
        };
        if downloaded.plan.added {
            changes.added.push(id.clone());
        } else {
            changes.updated.push(id.clone());
        }
        journal.next.entries.insert(
            id.clone(),
            ArchivedEntry {
                revision: entry.revision,
                content_sha256: entry.content_sha256,
                archived_deleted: false,
                json_sha256,
                markdown_sha256,
            },
        );
        if let Some(entry) = pending.next() {
            queue_next(&mut requests, entry);
        }
    }
    Ok(())
}

async fn verified_download(
    client: Client,
    base: Url,
    key: Arc<DataKey>,
    plan: DownloadEntry,
) -> Result<VerifiedDownload> {
    let response = download(&client, &base, &plan.entry.blob_path, None, MAX_BLOB_BYTES)
        .await?
        .context("session response not returned")?;
    let json = Zeroizing::new(
        decrypt_blob(&key, &plan.entry.blob_path, &response.body)
            .map_err(|_| fresh(anyhow!("session authentication failed during delivery")))?,
    );
    let snapshot: SessionSnapshot = serde_json::from_slice(&json)
        .map_err(|_| fresh(anyhow!("delivery returned an invalid session schema")))?;
    plan.entry
        .verify_snapshot(&snapshot, response.body.len() as u64)
        .map_err(|error| fresh(error.into()))?;
    let markdown = plan
        .markdown
        .then(|| markdown(&snapshot))
        .transpose()?
        .map(Zeroizing::new);
    Ok(VerifiedDownload {
        plan,
        json,
        markdown,
    })
}

fn stage_file(
    staging: &Path,
    file: &ArchiveFile,
    bytes: &[u8],
    journal: &mut Journal,
) -> Result<String> {
    let path = file.path(staging)?;
    ensure!(
        bytes.len() <= file.limit(),
        "archive output exceeds size limit"
    );
    private_write(&path, bytes, false)?;
    let checksum = digest(bytes);
    journal.writes.insert(file.key(), checksum.clone());
    Ok(checksum)
}

fn finish(directory: &Path, scope: &Scope) -> Result<()> {
    let pending = directory.join(PENDING);
    for parent in [
        &pending,
        &pending.join("json"),
        &pending.join("markdown"),
        &directory.join("json"),
        &directory.join("markdown"),
    ] {
        check_dir(parent)?;
    }
    let bytes = read_private(&pending.join(JOURNAL), MAX_STATE_BYTES)?;
    let journal: Journal =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("damaged pending sync journal"))?;
    validate_state(&journal.next, scope)?;
    ensure!(
        journal.writes.get(MANIFEST) == Some(&journal.next.manifest_sha256),
        "pending sync manifest is missing"
    );

    for (key, sha) in &journal.writes {
        let file = ArchiveFile::from_key(key)?;
        ensure!(
            safe_hash(sha) && matches_local(&pending, &file, sha),
            "pending archive output does not match its journal"
        );
        let final_path = file.path(directory)?;
        if present(&final_path)? {
            check_plain_file(&final_path)?;
        }
    }
    for (key, sha) in &journal.deletes {
        let file = ArchiveFile::from_key(key)?;
        ensure!(
            file != ArchiveFile::Manifest && !journal.writes.contains_key(key) && safe_hash(sha),
            "invalid pending archive deletion"
        );
        if present(&file.path(directory)?)? {
            ensure!(
                matches_local(directory, &file, sha),
                "refusing to prune a modified or untrusted file"
            );
        }
    }

    for key in journal.writes.keys() {
        let file = ArchiveFile::from_key(key)?;
        let bytes = read_private(&file.path(&pending)?, file.limit())?;
        private_write(&file.path(directory)?, &bytes, true)?;
    }
    for key in journal.deletes.keys() {
        let path = ArchiveFile::from_key(key)?.path(directory)?;
        if present(&path)? {
            fs::remove_file(&path)?;
            File::open(path.parent().context("archive file has no parent")?)?.sync_all()?;
        }
    }
    private_write(
        &directory.join(STATE),
        &serde_json::to_vec(&journal.next)?,
        true,
    )?;
    fs::remove_dir_all(&pending)?;
    File::open(directory)?.sync_all()?;
    Ok(())
}

fn check_plain_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file()
            && metadata.mode() & 0o077 == 0
            && metadata.uid() == unsafe { libc::geteuid() },
        "refusing to replace an untrusted archive file"
    );
    Ok(())
}

fn markdown(snapshot: &SessionSnapshot) -> Result<String> {
    use std::fmt::Write;

    let mut output = String::from("---\n");
    writeln!(output, "schema_version: {}", snapshot.schema_version)?;
    writeln!(output, "share_id: {}", yaml_string(&snapshot.share_id)?)?;
    writeln!(output, "revision: {}", snapshot.revision)?;
    writeln!(output, "title: {}", yaml_string(&snapshot.title)?)?;
    writeln!(
        output,
        "exported_at: {}",
        yaml_string(&snapshot.exported_at)?
    )?;
    if let Some(parent) = &snapshot.forked_from {
        writeln!(output, "forked_from: {}", yaml_string(parent)?)?;
    }
    output.push_str("---\n\n");
    if let Some(system) = &snapshot.system_prompt {
        output.push_str("## System prompt\n\n");
        fenced(&mut output, system);
    }
    for message in &snapshot.messages {
        let role = match message.role {
            Role::System => "System",
            Role::User => "User",
            Role::Assistant => "Assistant",
            Role::Tool => "Tool",
        };
        writeln!(output, "## {role}\n")?;
        if let Some(timestamp) = message.timestamp {
            writeln!(output, "Unix timestamp: {timestamp}\n")?;
        }
        fenced(&mut output, &message.content);
        if !message.reasoning.is_empty() {
            output.push_str("### Source reasoning\n\n");
            for item in &message.reasoning {
                for text in [&item.summary, &item.text].into_iter().flatten() {
                    fenced(&mut output, text);
                }
            }
        }
        if !message.tool_calls.is_empty() {
            output.push_str("### Source tool calls and results\n\n");
            for call in &message.tool_calls {
                fenced(&mut output, &serde_json::to_string(call)?);
            }
        }
        if !message.sources.is_empty() {
            output.push_str("### Source references\n\n");
            for source in &message.sources {
                fenced(&mut output, &serde_json::to_string(source)?);
            }
        }
        if !message.attachments_meta.is_empty() {
            output.push_str("### Attachment metadata\n\n");
            for attachment in &message.attachments_meta {
                fenced(&mut output, &serde_json::to_string(attachment)?);
            }
        }
        ensure!(
            output.len() <= MAX_MARKDOWN_BYTES,
            "Markdown snapshot exceeds size limit"
        );
    }
    Ok(output)
}

fn yaml_string(text: &str) -> Result<String> {
    Ok(serde_json::to_string(text)?
        .replace('\u{0085}', "\\u0085")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

fn fenced(output: &mut String, content: &str) {
    let (mut current, mut longest) = (0, 2);
    for byte in content.bytes() {
        if byte == b'`' {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    let fence = "`".repeat(longest + 1);
    output.push_str(&fence);
    output.push_str("text\n");
    output.push_str(content);
    if !content.ends_with('\n') {
        output.push('\n');
    }
    output.push_str(&fence);
    output.push_str("\n\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use veilshare_core::{
        crypto::{VaultInit, create_vault},
        schema::ShareRequest,
        wire::{Compression, NonceReservation, encrypt_blob},
    };
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path},
    };

    const ID_A: &str = "10000000000000000000000000000000";
    const ID_B: &str = "20000000000000000000000000000000";
    const FIRST: &str = "2026-12-05T05:10:00Z";
    const SECOND: &str = "2026-12-05T05:11:00Z";
    const THIRD: &str = "2026-12-05T05:12:00Z";

    fn snapshot(id: &str, revision: u32, now: &str) -> SessionSnapshot {
        let request: ShareRequest = serde_json::from_value(json!({
            "chat_id": "fixture", "title": "synthetic", "leaf_message_id": "answer",
            "ordered_messages": [
                {"id":"question","parent_id":null,"role":"user","content":"Hello"},
                {"id":"answer","parent_id":"question","role":"assistant","content":format!("Answer revision {revision}"),
                 "reasoning":[{"summary":"Synthetic summary","text":"Synthetic source"}],
                 "tool_calls":[{"name":"mock","result":{"status":"synthetic"}}]}
            ]
        })).unwrap();
        request.into_snapshot(id.to_owned(), revision, None, now.to_owned())
    }

    fn seal<T: Serialize>(key: &DataKey, path: &str, value: &T) -> Vec<u8> {
        let reservation = NonceReservation::reserve(|| Ok::<_, ()>(())).unwrap();
        encrypt_blob(
            key,
            path,
            &serde_json::to_vec(value).unwrap(),
            Compression::Gzip,
            reservation,
        )
        .unwrap()
    }

    fn fixture_entry(key: &DataKey, snapshot: &SessionSnapshot) -> (FeedEntry, Vec<u8>) {
        let path = format!("data/sessions/{}.enc", snapshot.share_id);
        let bytes = seal(key, &path, snapshot);
        (
            FeedEntry::from_snapshot(snapshot, FIRST.into(), bytes.len() as u64).unwrap(),
            bytes,
        )
    }

    fn args(server: &MockServer, out: PathBuf, vault: &VaultInit) -> SyncArgs {
        SyncArgs {
            url: Some(format!(
                "{}/project/#s={ID_A}&key={}",
                server.uri(),
                vault.identity.as_str()
            )),
            key_file: None,
            key_stdin: false,
            out,
            concurrency: 8,
            format: OutputFormat::Both,
            json: true,
            prune: false,
            allow_loopback: true,
            allow_rollback: false,
        }
    }

    async fn route(
        server: &MockServer,
        resource: &str,
        bytes: Vec<u8>,
        etag: Option<&str>,
        expected: u64,
    ) {
        let mut reply = ResponseTemplate::new(200).set_body_bytes(bytes);
        if let Some(etag) = etag {
            reply = reply.insert_header("etag", etag);
        }
        Mock::given(method("GET"))
            .and(path(format!("/project/{resource}")))
            .respond_with(reply)
            .expect(expected)
            .mount(server)
            .await;
    }

    fn feed(key: &DataKey, time: &str, entries: Vec<FeedEntry>) -> Vec<u8> {
        let mut manifest = FeedManifest::new(time.into());
        manifest.sessions = entries;
        seal(key, FEED_PATH, &manifest)
    }

    fn read_marker(out: &Path) -> State {
        serde_json::from_slice(&read_private(&out.join(STATE), MAX_STATE_BYTES).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn http_archive_updates_only_changes_and_retains_deleted_until_pruned() -> Result<()> {
        let server = MockServer::start().await;
        let temp = tempfile::tempdir()?;
        let out = temp.path().join("archive");
        let vault = create_vault(FIRST)?;
        let key = unwrap_vault_key(&vault.identity, &vault.envelope)?;
        let (first, first_blob) = fixture_entry(&key, &snapshot(ID_A, 1, FIRST));
        let (second, second_blob) = fixture_entry(&key, &snapshot(ID_B, 1, FIRST));

        route(
            &server,
            FEED_PATH,
            feed(&key, FIRST, vec![first.clone(), second.clone()]),
            Some("\"first\""),
            1,
        )
        .await;
        route(&server, ENVELOPE, vault.envelope.clone(), None, 1).await;
        route(&server, &first.blob_path, first_blob, None, 1).await;
        route(&server, &second.blob_path, second_blob, None, 1).await;
        run(args(&server, out.clone(), &vault)).await?;
        server.verify().await;
        assert!(server.received_requests().await.unwrap().iter().all(|req| {
            req.url.fragment().is_none()
                && req.url.query().is_none()
                && !req.headers.values().any(|header| {
                    header
                        .as_bytes()
                        .windows(15)
                        .any(|window| window == b"AGE-SECRET-KEY-")
                })
        }));
        assert_eq!(read_marker(&out).etag.as_deref(), Some("\"first\""));
        server.reset().await;

        Mock::given(method("GET"))
            .and(path(format!("/project/{FEED_PATH}")))
            .and(header("if-none-match", "\"first\""))
            .respond_with(ResponseTemplate::new(304))
            .expect(1)
            .mount(&server)
            .await;
        run(args(&server, out.clone(), &vault)).await?;
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        server.verify().await;
        server.reset().await;

        let changed_snapshot = snapshot(ID_A, 2, SECOND);
        let (changed, changed_blob) = fixture_entry(&key, &changed_snapshot);
        route(
            &server,
            FEED_PATH,
            feed(&key, SECOND, vec![changed.clone(), second]),
            Some("\"second\""),
            1,
        )
        .await;
        route(&server, ENVELOPE, vault.envelope.clone(), None, 1).await;
        route(&server, &changed.blob_path, changed_blob, None, 1).await;
        run(args(&server, out.clone(), &vault)).await?;
        assert_eq!(server.received_requests().await.unwrap().len(), 3);
        assert_eq!(read_marker(&out).entries[ID_A].revision, 2);
        server.verify().await;
        server.reset().await;

        let current = feed(&key, THIRD, vec![changed]);
        route(&server, FEED_PATH, current.clone(), Some("\"third\""), 2).await;
        route(&server, ENVELOPE, vault.envelope.clone(), None, 2).await;
        run(args(&server, out.clone(), &vault)).await?;
        let deleted = ArchiveFile::Json(ID_B.into()).path(&out)?;
        assert!(deleted.exists());
        assert!(read_marker(&out).entries[ID_B].archived_deleted);
        let mut prune = args(&server, out.clone(), &vault);
        prune.prune = true;
        run(prune).await?;
        assert!(!deleted.exists());
        assert!(read_marker(&out).entries[ID_B].archived_deleted);
        assert!(read_marker(&out).entries[ID_B].json_sha256.is_none());
        server.verify().await;
        Ok(())
    }

    #[tokio::test]
    async fn mixed_pages_delivery_and_rollback_never_advance_marker() -> Result<()> {
        let server = MockServer::start().await;
        let temp = tempfile::tempdir()?;
        let out = temp.path().join("archive");
        let vault = create_vault(FIRST)?;
        let key = unwrap_vault_key(&vault.identity, &vault.envelope)?;
        let (first, first_blob) = fixture_entry(&key, &snapshot(ID_A, 1, FIRST));
        route(
            &server,
            FEED_PATH,
            feed(&key, FIRST, vec![first.clone()]),
            Some("\"first\""),
            1,
        )
        .await;
        route(&server, ENVELOPE, vault.envelope.clone(), None, 1).await;
        route(&server, &first.blob_path, first_blob.clone(), None, 1).await;
        run(args(&server, out.clone(), &vault)).await?;
        server.verify().await;
        server.reset().await;

        let old_marker = fs::read(out.join(STATE))?;
        let old_session = fs::read(ArchiveFile::Json(ID_A.into()).path(&out)?)?;
        let (changed, _) = fixture_entry(&key, &snapshot(ID_A, 2, SECOND));
        route(
            &server,
            FEED_PATH,
            feed(&key, SECOND, vec![changed.clone()]),
            Some("\"future\""),
            3,
        )
        .await;
        route(&server, ENVELOPE, vault.envelope.clone(), None, 1).await;
        route(&server, &changed.blob_path, first_blob, None, 3).await;
        assert!(run(args(&server, out.clone(), &vault)).await.is_err());
        assert_eq!(fs::read(out.join(STATE))?, old_marker);
        assert_eq!(
            fs::read(ArchiveFile::Json(ID_A.into()).path(&out)?)?,
            old_session
        );
        assert!(!out.join(STAGING).exists());
        assert!(!out.join(PENDING).exists());
        server.verify().await;

        let mut old = FeedManifest::new(FIRST.into());
        old.sessions.push(first);
        let mut prior = read_marker(&out);
        prior.generated_at = SECOND.into();
        assert!(check_rollback(&prior, &old, false).is_err());
        check_rollback(&prior, &old, true)?;
        Ok(())
    }

    #[test]
    fn journal_recovery_verifies_artifacts_before_advancing_etag() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let directory = temp.path().join("archive");
        let pending = directory.join(PENDING);
        prepare_tree(&directory)?;
        prepare_tree(&pending)?;
        let scope = Scope {
            base: Url::parse("https://example.org/project/")?,
            identity_sha256: digest(b"not a key"),
        };
        let plaintext = serde_json::to_vec(&FeedManifest::new(FIRST.into()))?;
        let mut journal = Journal {
            next: State {
                version: 1,
                archive_url: scope.base.to_string(),
                identity_sha256: scope.identity_sha256.clone(),
                envelope_sha256: digest(b"synthetic envelope checksum"),
                generated_at: FIRST.into(),
                manifest_sha256: digest(&plaintext),
                etag: Some("\"ready\"".into()),
                entries: BTreeMap::new(),
            },
            writes: BTreeMap::new(),
            deletes: BTreeMap::new(),
        };
        stage_file(&pending, &ArchiveFile::Manifest, &plaintext, &mut journal)?;
        private_write(
            &pending.join(JOURNAL),
            &serde_json::to_vec(&journal)?,
            false,
        )?;
        private_write(&directory.join(MANIFEST), &plaintext, false)?;
        private_write(&pending.join(MANIFEST), b"torn bytes", true)?;
        assert!(finish(&directory, &scope).is_err());
        assert!(!directory.join(STATE).exists());
        private_write(&pending.join(MANIFEST), &plaintext, true)?;
        finish(&directory, &scope)?;
        assert_eq!(read_marker(&directory).etag.as_deref(), Some("\"ready\""));
        assert!(!pending.exists());
        assert!(ArchiveFile::from_key("json/../other.json").is_err());
        Ok(())
    }

    #[test]
    fn markdown_escapes_frontmatter_and_keeps_fences_around_hostile_text() -> Result<()> {
        let mut session = snapshot(ID_A, 2, SECOND);
        session.title = "first\n---\nnew_frontmatter: true\u{2028}\"".to_owned();
        session.messages[0].content = "text\n````\n# outside?\n</script>".into();
        let text = markdown(&session)?;
        assert!(text.contains(r#"title: "first\n---\nnew_frontmatter: true\u2028\"""#));
        assert!(text.contains("`````text\ntext\n````\n# outside?\n</script>\n`````"));
        assert!(text.contains("### Source reasoning"));
        assert!(text.contains("### Source tool calls and results"));
        assert_eq!(markdown(&session)?, text);
        assert!(parse_fragment("key=duplicate&key=again").is_err());
        assert!(parse_fragment("key=first&s=../../").is_err());
        Ok(())
    }
}
