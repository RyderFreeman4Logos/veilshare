use std::{fs, net::Ipv4Addr, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{
        DefaultBodyLimit, Path as AxumPath, Request as HttpRequest, State as AxumState,
        rejection::JsonRejection,
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use reqwest::Url;
use serde::Serialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::sync::{Semaphore, mpsc, oneshot};
use veilshare_core::{
    crypto::DataKey,
    lineage::{self, Decision, ShareRecord},
    schema::{FeedEntry, ShareRequest, session_path, valid_share_id},
    wire::{self, Compression, FEED_PATH, NonceReservation},
};
use zeroize::Zeroizing;

use crate::{
    config::{Config, check_dir, now, random_hex},
    db::{Db, Pending, ShareReceipt, State},
    github::{ExpectedFiles, Files, Github, Tree, digest},
};

pub struct Publisher {
    pub config: Config,
    pub db: Db,
    pub remote: Github,
    pub key: DataKey,
    pub identity: Zeroizing<String>,
}

#[derive(Serialize)]
struct ShareResponse {
    share_id: String,
    revision: u32,
    action: String,
    share_url: String,
    feed_url: String,
    count: usize,
}

impl Publisher {
    fn state(&self) -> Result<State> {
        self.db.state()?.context("vault has not been initialized")
    }

    fn encrypt<T: Serialize>(&self, path: &str, value: &T) -> Result<Vec<u8>> {
        let plaintext = Zeroizing::new(serde_json::to_vec(value)?);
        let nonce = NonceReservation::reserve(|| self.db.reserve())?;
        Ok(wire::encrypt_blob(
            &self.key,
            path,
            &plaintext,
            Compression::Gzip,
            nonce,
        )?)
    }

    pub async fn recover(&mut self) -> Result<()> {
        let Some(mut pending) = self.db.pending()? else {
            return Ok(());
        };
        let baseline = self.state()?;
        let mut head = self
            .remote
            .head()
            .await?
            .context("archive branch disappeared")?;
        for attempt_index in 0..3 {
            if let Some(attempt) = &pending.attempt
                && self.remote.installed(attempt, &head).await?
            {
                if head != attempt.commit {
                    let tree = self.remote.tree(&head).await?;
                    self.remote
                        .check_baseline(
                            &tree,
                            &pending.next.envelope_digest,
                            &pending.next.feed_digest,
                        )
                        .await?;
                    self.remote.check_files(&tree, &pending.files).await?;
                    self.remote
                        .verify_expected_files(&tree, &pending.expected_files, Some(&pending.files))
                        .await?;
                }
                return self.db.finalize(&pending);
            }
            let tree = self.remote.tree(&head).await?;
            self.remote
                .check_baseline(&tree, &baseline.envelope_digest, &baseline.feed_digest)
                .await?;
            self.remote
                .verify_expected_files(&tree, &pending.expected_files, None)
                .await?;
            if pending
                .attempt
                .as_ref()
                .is_none_or(|attempt| attempt.parent != head)
            {
                pending.attempt = Some(self.remote.prepare(&head, &tree, &pending.files).await?);
                self.db.set_attempt(&pending)?;
            }
            let attempt = pending.attempt.as_ref().context("missing staged commit")?;
            let applied = self.remote.apply(attempt).await;
            head = self
                .remote
                .head()
                .await?
                .context("archive branch unavailable after update")?;
            if head == attempt.commit {
                return self.db.finalize(&pending);
            }
            if head == attempt.parent && attempt_index == 2 {
                applied?;
            }
            let jitter = random_hex::<1>()?;
            let jitter = u64::from_str_radix(&jitter, 16)?;
            tokio::time::sleep(Duration::from_millis(150 * (attempt_index + 1) + jitter)).await;
        }
        anyhow::bail!("publication is pending remote reconciliation")
    }

    pub async fn stage(&mut self, files: Files, next: State) -> Result<()> {
        self.stage_operation(files, next, None, ExpectedFiles::new())
            .await
    }

    pub async fn stage_assets(
        &mut self,
        files: Files,
        next: State,
        expected: ExpectedFiles,
    ) -> Result<()> {
        self.stage_operation(files, next, None, expected).await
    }

    async fn stage_operation(
        &mut self,
        files: Files,
        next: State,
        receipt: Option<ShareReceipt>,
        expected_files: ExpectedFiles,
    ) -> Result<()> {
        self.db.stage(&Pending {
            id: random_hex::<16>()?,
            files,
            next,
            attempt: None,
            receipt,
            expected_files,
        })?;
        self.recover().await
    }

    pub async fn publish_feed(&mut self, mut files: Files, mut next: State) -> Result<()> {
        self.update_feed(&mut files, &mut next)?;
        self.stage(files, next).await
    }

    fn update_feed(&self, files: &mut Files, next: &mut State) -> Result<()> {
        next.feed.validate()?;
        let encrypted = self.encrypt(FEED_PATH, &next.feed)?;
        next.feed_digest = Some(digest(&encrypted));
        files.insert(FEED_PATH.into(), Some(encrypted));
        Ok(())
    }

    async fn share(
        &mut self,
        request: ShareRequest,
        operation: Option<String>,
    ) -> Result<ShareResponse> {
        request.validate()?;
        ensure!(
            !request.is_force_new() || operation.is_some(),
            "force-new requires an idempotency key"
        );
        self.remote.verify_site(&self.config).await?;
        self.remote.verify_viewer(&self.config).await?;
        self.recover().await?;
        let fingerprint = operation
            .as_ref()
            .map(|_| serde_json::to_vec(&request).map(|data| digest(&data)))
            .transpose()?;
        if let Some(operation) = &operation
            && let Some(saved) = self.db.receipt(operation)?
        {
            ensure!(
                fingerprint.as_deref() == Some(&saved.fingerprint),
                "idempotency key was reused for a different request"
            );
            return self.share_response(saved.share_id, saved.revision, &saved.action, saved.count);
        }
        let receipt = |result: &ShareResponse| {
            operation
                .zip(fingerprint)
                .map(|(operation, fingerprint)| ShareReceipt {
                    operation,
                    fingerprint,
                    share_id: result.share_id.clone(),
                    revision: result.revision,
                    action: result.action.clone(),
                    count: result.count,
                })
        };
        let mut next = self.state()?;
        ensure!(
            next.feed_digest.is_some(),
            "initialize the deployment before sharing"
        );
        let (id, revision, action, forked_from, created_at) =
            match lineage::decide(&request, &next.records)? {
                Decision::Unchanged { share_id, revision } => {
                    let entry = next
                        .feed
                        .sessions
                        .iter()
                        .find(|row| row.share_id == share_id)
                        .context("share state is inconsistent")?;
                    let result =
                        self.share_response(share_id, revision, "unchanged", entry.turn_count)?;
                    if let Some(receipt) = receipt(&result) {
                        self.db.save_receipt(&receipt)?;
                    }
                    return Ok(result);
                }
                Decision::Update { share_id, revision } => {
                    let existing = next
                        .records
                        .iter()
                        .find(|row| row.share_id == share_id)
                        .context("share state is inconsistent")?;
                    (
                        share_id,
                        revision,
                        "updated",
                        existing.forked_from.clone(),
                        existing.created_at.clone(),
                    )
                }
                Decision::Create { forked_from } => {
                    let id = random_hex::<16>()?;
                    ensure!(
                        next.records.iter().all(|row| row.share_id != id),
                        "random share ID collision"
                    );
                    let action = if forked_from.is_some() {
                        "forked"
                    } else {
                        "created"
                    };
                    (id, 1, action, forked_from, now()?)
                }
            };
        let chat_id = request.chat_id.clone();
        let exported_at = now()?;
        let snapshot =
            request.into_snapshot(id.clone(), revision, forked_from, exported_at.clone());
        snapshot.validate()?;
        let path = session_path(&id)?;
        let encrypted = self.encrypt(&path, &snapshot)?;
        let entry =
            FeedEntry::from_snapshot(&snapshot, created_at.clone(), encrypted.len() as u64)?;
        let result = self.share_response(id.clone(), revision, action, entry.turn_count)?;
        let record = ShareRecord::from_snapshot(chat_id, &snapshot, created_at)?;
        next.records.retain(|row| row.share_id != id);
        next.records.push(record);
        next.feed.sessions.retain(|row| row.share_id != id);
        next.feed.sessions.push(entry);
        next.feed
            .sessions
            .sort_by(|a, b| a.share_id.cmp(&b.share_id));
        next.feed.generated_at = exported_at;
        let mut files = Files::from([(path, Some(encrypted))]);
        self.update_feed(&mut files, &mut next)?;
        self.stage_operation(files, next, receipt(&result), ExpectedFiles::new())
            .await?;
        Ok(result)
    }

    pub async fn unpublish(&mut self, id: &str) -> Result<bool> {
        ensure!(valid_share_id(id), "invalid share ID");
        self.recover().await?;
        let mut next = self.state()?;
        let Some(record) = next
            .records
            .iter_mut()
            .find(|row| row.share_id == id && !row.revoked)
        else {
            return Ok(false);
        };
        record.revoked = true;
        next.feed.sessions.retain(|row| row.share_id != id);
        next.feed.generated_at = now()?;
        self.publish_feed(Files::from([(session_path(id)?, None)]), next)
            .await?;
        Ok(true)
    }

    pub async fn inspect_remote(&mut self) -> Result<(String, Tree)> {
        let head = self
            .remote
            .head()
            .await?
            .context("archive branch is missing")?;
        let state = self.state()?;
        let tree = self.remote.tree(&head).await?;
        self.remote
            .check_baseline(&tree, &state.envelope_digest, &state.feed_digest)
            .await?;
        Ok((head, tree))
    }

    fn share_response(
        &self,
        id: String,
        revision: u32,
        action: &str,
        count: usize,
    ) -> Result<ShareResponse> {
        let base = crate::config::base_url(&self.config.pages_url, false)?;
        let mut link = base.clone();
        link.set_fragment(Some(&format!("s={id}&key={}", self.identity.trim())));
        let mut feed_url: Url = base;
        feed_url.set_fragment(Some(&format!("key={}", self.identity.trim())));
        Ok(ShareResponse {
            share_id: id,
            revision,
            action: action.to_owned(),
            share_url: link.to_string(),
            feed_url: feed_url.to_string(),
            count,
        })
    }
}

enum Work {
    Share(Box<ShareRequest>, Option<String>),
    Revoke(String),
}

struct Request {
    work: Work,
    reply: oneshot::Sender<Result<Value>>,
}

#[derive(Clone)]
struct App {
    token: Arc<Zeroizing<String>>,
    queue: mpsc::Sender<Request>,
}

fn response(status: StatusCode, value: Value) -> Response {
    let mut response = (status, Json(value)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn error(status: StatusCode, code: &'static str, message: &'static str) -> Response {
    response(status, json!({"error":{"code":code,"message":message}}))
}

fn authenticated(app: &App, headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|given| bool::from(given.as_bytes().ct_eq(app.token.as_bytes())))
}

async fn require_auth(
    AxumState(app): AxumState<App>,
    request: HttpRequest,
    next: Next,
) -> Response {
    if !authenticated(&app, request.headers()) {
        return error(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "A valid local API token is required.",
        );
    }
    next.run(request).await
}

async fn submit(app: App, work: Work) -> Response {
    let (reply, completed) = oneshot::channel();
    if app.queue.try_send(Request { work, reply }).is_err() {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "Publisher is busy; retry later.",
        );
    }
    match tokio::time::timeout(Duration::from_secs(90), completed).await {
        Ok(Ok(Ok(value))) => response(StatusCode::OK, value),
        Ok(Ok(Err(_))) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "publish_failed",
            "Publication could not be confirmed; retry the same explicit share.",
        ),
        _ => error(
            StatusCode::GATEWAY_TIMEOUT,
            "pending",
            "Publication may still be pending; retry the same explicit share.",
        ),
    }
}

async fn share(
    AxumState(app): AxumState<App>,
    headers: HeaderMap,
    body: std::result::Result<Json<ShareRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(request)) = body else {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_snapshot",
            "Invalid JSON or request exceeds the size limit.",
        );
    };
    if request.validate().is_err() {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_snapshot",
            "Snapshot is not a complete root-to-leaf conversation.",
        );
    }
    let operation = if let Some(value) = headers.get("idempotency-key") {
        let Ok(value) = value.to_str() else {
            return error(
                StatusCode::BAD_REQUEST,
                "invalid_operation",
                "Invalid idempotency key.",
            );
        };
        if !(16..=128).contains(&value.len())
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return error(
                StatusCode::BAD_REQUEST,
                "invalid_operation",
                "Invalid idempotency key.",
            );
        }
        Some(value.to_owned())
    } else {
        None
    };
    if request.is_force_new() && operation.is_none() {
        return error(
            StatusCode::BAD_REQUEST,
            "operation_required",
            "Force-new requests require an idempotency key.",
        );
    }
    submit(app, Work::Share(Box::new(request), operation)).await
}

async fn revoke(AxumState(app): AxumState<App>, AxumPath(id): AxumPath<String>) -> Response {
    if !valid_share_id(&id) {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid_share",
            "Invalid share ID.",
        );
    }
    submit(app, Work::Revoke(id)).await
}

fn router(app: App) -> Router {
    let capacity = Arc::new(Semaphore::new(8));
    Router::new()
        .route("/api/v1/share", post(share))
        .route("/api/v1/revoke/{share_id}", post(revoke))
        .layer(DefaultBodyLimit::max(wire::MAX_PLAINTEXT_BYTES))
        .layer(middleware::from_fn(
            move |request: HttpRequest, next: Next| {
                let slots = capacity.clone();
                async move {
                    let Ok(_slot) = slots.try_acquire() else {
                        return error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "busy",
                            "Publisher is busy; retry later.",
                        );
                    };
                    tokio::time::timeout(Duration::from_secs(95), next.run(request))
                        .await
                        .unwrap_or_else(|_| {
                            error(StatusCode::GATEWAY_TIMEOUT, "pending", "Request timed out.")
                        })
                }
            },
        ))
        .layer(middleware::from_fn_with_state(app.clone(), require_auth))
        .route(
            "/health",
            get(|| async { Json(json!({"status":"ok","version":env!("CARGO_PKG_VERSION")})) }),
        )
        .with_state(app)
}

pub async fn serve(mut publisher: Publisher, token: Zeroizing<String>) -> Result<()> {
    ensure!(token.len() == 64, "invalid local API token");
    publisher.recover().await?;
    publisher.inspect_remote().await?;
    let port = publisher.config.port;
    let socket = publisher.config.socket.clone();
    let (queue, mut receiver) = mpsc::channel::<Request>(8);
    let app = router(App {
        token: Arc::new(token),
        queue,
    });
    let mut worker = tokio::spawn(async move {
        while let Some(request) = receiver.recv().await {
            let result = match request.work {
                Work::Share(request, operation) => publisher
                    .share(*request, operation)
                    .await
                    .and_then(|value| Ok(serde_json::to_value(value)?)),
                Work::Revoke(id) => publisher
                    .unpublish(&id)
                    .await
                    .map(|removed| json!({ "removed":removed })),
            };
            if result.is_err() {
                eprintln!("VeilShare publication needs retry or recovery; run inspect for status.");
            }
            let _ = request.reply.send(result);
        }
    });
    let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    if let Some(path) = socket.as_deref() {
        let unix = bind_socket(path).await?;
        tokio::select! {
            result = axum::serve(tcp, app.clone()) => result?,
            result = axum::serve(unix, app) => result?,
            result = &mut worker => { result?; anyhow::bail!("publication worker stopped") }
            result = tokio::signal::ctrl_c() => result?,
        }
    } else {
        tokio::select! {
            result = axum::serve(tcp, app) => result?,
            result = &mut worker => { result?; anyhow::bail!("publication worker stopped") }
            result = tokio::signal::ctrl_c() => result?,
        }
    }
    // A stopped worker leaves any attempted ref update in the SQLite outbox.
    Ok(())
}

async fn bind_socket(path: &Path) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    check_dir(path.parent().context("invalid Unix socket path")?)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            ensure!(
                metadata.file_type().is_socket() && metadata.uid() == unsafe { libc::geteuid() },
                "refusing to replace an unrelated Unix socket path"
            );
            if tokio::net::UnixStream::connect(path).await.is_ok() {
                anyhow::bail!("Unix socket already has a listener");
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(e) => return Err(e.into()),
    }
    Ok(tokio::net::UnixListener::bind(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::sync::atomic::{AtomicU8, Ordering};
    use veilshare_core::{
        crypto::{create_vault, unwrap_vault_key},
        schema::FeedManifest,
    };
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{header, method, path, query_param},
    };

    const OLD: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const NEW: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const TREE: &str = "3333333333333333333333333333333333333333333333333333333333333333";
    const BLOB: &str = "4444444444444444444444444444444444444444444444444444444444444444";
    const ENVELOPE_BLOB: &str = "5555555555555555555555555555555555555555555555555555555555555555";
    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn chat() -> Value {
        json!({
            "chat_id":"fixture-chat", "leaf_message_id":"leaf", "title":"Synthetic title",
            "force_new":true, "ordered_messages":[
                {"id":"root","parent_id":null,"role":"user","content":"Synthetic publish marker"},
                {"id":"leaf","parent_id":"root","role":"assistant","content":"Synthetic answer"},
            ],
        })
    }

    #[tokio::test]
    async fn lost_ref_response_recovers_without_duplicate_force_new() -> Result<()> {
        let server = MockServer::start().await;
        let remote = Github::mock(&server.uri())?;
        Mock::given(method("GET"))
            .and(path("/repos/test/archive/viewer/"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"fixture viewer"))
            .mount(&server)
            .await;
        let temp = tempfile::tempdir()?;
        let db_path = temp.path().join("state.db");
        let db = Db::open(&db_path, true)?;
        let keypair = create_vault("2026-12-05T10:00:00Z")?;
        let envelope = keypair.envelope.clone();
        let prior = b"previous encrypted synthetic manifest";
        let step = Arc::new(AtomicU8::new(0));
        let read_stage = step.clone();
        let patch_stage = step.clone();
        let base = "/repos/test/archive";
        Mock::given(method("GET"))
            .and(path(format!("{base}/git/ref/heads/main")))
            .respond_with(
                move |_: &wiremock::Request| match read_stage.load(Ordering::SeqCst) {
                    0 => ResponseTemplate::new(200).set_body_json(json!({"object":{"sha":OLD}})),
                    1 => {
                        read_stage.store(2, Ordering::SeqCst);
                        ResponseTemplate::new(503)
                    }
                    _ => ResponseTemplate::new(200).set_body_json(json!({"object":{"sha":NEW}})),
                },
            )
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path(format!("{base}/git/refs/heads/main")))
            .respond_with(move |_: &wiremock::Request| {
                patch_stage.store(1, Ordering::SeqCst);
                ResponseTemplate::new(503)
            })
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{base}/git/commits/{OLD}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"tree":{"sha":TREE}})))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("{base}/git/trees/{TREE}")))
            .and(query_param("recursive", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "sha": TREE, "truncated": false, "tree": [
                    {"path": "data", "type": "tree", "mode": "040000", "sha": TREE},
                    {"path": FEED_PATH, "type": "blob", "mode": "100644",
                        "sha": BLOB, "size": prior.len()},
                    {"path": crate::github::ENVELOPE, "type": "blob", "mode": "100644",
                        "sha": ENVELOPE_BLOB, "size": envelope.len()}
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;
        for (oid, bytes) in [
            (BLOB, prior.as_slice()),
            (ENVELOPE_BLOB, envelope.as_slice()),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("{base}/git/blobs/{oid}")))
                .and(header("accept", "application/vnd.github.raw+json"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes.to_vec()))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(path(format!("{base}/contents/{FEED_PATH}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"stale ciphertext"))
            .expect(0)
            .mount(&server)
            .await;
        for (resource, result, n) in [("blobs", BLOB, 2), ("trees", TREE, 1), ("commits", NEW, 1)] {
            Mock::given(method("POST"))
                .and(path(format!("{base}/git/{resource}")))
                .respond_with(ResponseTemplate::new(201).set_body_json(json!({"sha":result})))
                .expect(n)
                .mount(&server)
                .await;
        }

        db.seed(&State {
            feed: FeedManifest::new("2026-12-05T10:00:00Z".into()),
            records: Vec::new(),
            envelope_digest: digest(&envelope),
            feed_digest: Some(digest(prior)),
        })?;
        let mut publisher = Publisher {
            config: Config {
                repository: "test/archive".into(),
                branch: "main".into(),
                pages_url: "https://test.github.io/archive/".into(),
                port: 18421,
                socket: None,
            },
            db,
            remote,
            key: unwrap_vault_key(&keypair.identity, &envelope)?,
            identity: keypair.identity.clone(),
        };
        let receipt_key = Some("synthetic-operation-123".to_owned());
        assert!(
            publisher
                .share(serde_json::from_value(chat())?, receipt_key.clone())
                .await
                .is_err()
        );
        assert_eq!(publisher.db.nonce_count()?, 2);
        assert!(publisher.db.state()?.unwrap().feed.sessions.is_empty());
        let provisional_id = publisher.db.pending()?.unwrap().next.feed.sessions[0]
            .share_id
            .clone();
        drop(publisher.db);
        publisher.db = Db::open(&db_path, false)?;
        publisher.recover().await?;
        let recovered = publisher
            .share(serde_json::from_value(chat())?, receipt_key)
            .await?;
        assert_eq!(recovered.share_id, provisional_id);
        assert_eq!(recovered.revision, 1);
        assert_eq!(publisher.db.nonce_count()?, 2);
        assert!(publisher.db.pending()?.is_none());
        assert_eq!(publisher.db.state()?.unwrap().feed.sessions.len(), 1);
        let requests = server.received_requests().await.unwrap();
        for request in requests
            .iter()
            .filter(|r| r.url.path().ends_with("/git/blobs"))
        {
            let body: Value = serde_json::from_slice(&request.body)?;
            let bytes = STANDARD.decode(body["content"].as_str().unwrap())?;
            assert!(bytes.starts_with(b"VSH1"));
            assert!(!bytes.windows(b"Synthetic".len()).any(|b| b == b"Synthetic"));
        }
        let tree = requests
            .iter()
            .find(|r| r.url.path().ends_with("/git/trees") && r.method.as_str() == "POST")
            .unwrap();
        let tree: Value = serde_json::from_slice(&tree.body)?;
        let paths: Vec<_> = tree["tree"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["path"].as_str().unwrap())
            .collect();
        assert_eq!(
            paths,
            vec![FEED_PATH, &format!("data/sessions/{provisional_id}.enc")]
        );
        let patch = requests
            .iter()
            .find(|r| r.method.as_str() == "PATCH")
            .unwrap();
        let body: Value = serde_json::from_slice(&patch.body)?;
        assert_eq!(body, json!({"sha":NEW,"force":false}));
        Ok(())
    }

    #[tokio::test]
    async fn local_api_denies_auth_ambiguity_and_unkeyed_force_new() -> Result<()> {
        let (queue, mut requests) = mpsc::channel(1);
        let app = router(App {
            token: Arc::new(Zeroizing::new(TOKEN.into())),
            queue,
        });
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = reqwest::Client::new();
        let url = format!("http://{address}/api/v1/share");
        assert_eq!(client.post(&url).json(&chat()).send().await?.status(), 401);
        assert_eq!(
            client
                .post(&url)
                .bearer_auth(TOKEN)
                .json(&chat())
                .send()
                .await?
                .status(),
            400
        );
        assert!(requests.try_recv().is_err());
        server.abort();
        Ok(())
    }
}
