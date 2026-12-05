use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{Client, Method, Response, StatusCode, Url, redirect::Policy};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::Config;

pub const ENVELOPE: &str = "data/vault.key.age";
const USER_AGENT: &str = concat!("VeilShare/", env!("CARGO_PKG_VERSION"));
const VIEWER_MARKER: &str = ".veilshare-viewer";

pub type Files = BTreeMap<String, Option<Vec<u8>>>;
pub type ExpectedFiles = BTreeMap<String, Option<String>>;

#[derive(Deserialize)]
struct Site {
    html_url: String,
    cname: Option<String>,
    source: SiteSource,
    public: bool,
    https_enforced: bool,
}

#[derive(Deserialize)]
struct SiteSource {
    branch: String,
    path: String,
}

pub struct Github {
    client: Client,
    token: Zeroizing<String>,
    base: Url,
    branch: String,
}

#[derive(Deserialize)]
struct Repo {
    full_name: String,
    default_branch: String,
    private: bool,
}

#[derive(Deserialize)]
struct ObjectRef {
    object: Object,
}

#[derive(Deserialize)]
struct Object {
    sha: String,
}

#[derive(Deserialize)]
struct Commit {
    tree: Object,
}

#[derive(Deserialize)]
pub struct Tree {
    sha: String,
    truncated: bool,
    tree: Vec<TreeEntry>,
}

#[derive(Deserialize)]
struct TreeEntry {
    path: String,
    #[serde(rename = "type")]
    kind: String,
    mode: String,
    sha: String,
    size: Option<usize>,
}

impl Tree {
    fn entry(&self, path: &str) -> Result<Option<&TreeEntry>> {
        check_path(path)?;
        for (index, _) in path.match_indices('/') {
            if let Some(parent) = self.find(&path[..index]) {
                ensure!(
                    parent.kind == "tree" && parent.mode == "040000",
                    "archive path crosses a non-directory"
                );
            }
        }
        let entry = self.find(path);
        if let Some(entry) = entry {
            ensure!(
                entry.kind == "blob" && matches!(entry.mode.as_str(), "100644" | "100755"),
                "archive path is not a regular file"
            );
        }
        Ok(entry)
    }

    fn find(&self, path: &str) -> Option<&TreeEntry> {
        self.tree
            .binary_search_by(|entry| entry.path.as_str().cmp(path))
            .ok()
            .map(|index| &self.tree[index])
    }
}

#[derive(Serialize)]
struct Change<'a> {
    path: &'a str,
    mode: &'static str,
    #[serde(rename = "type")]
    kind: &'static str,
    sha: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attempt {
    pub parent: String,
    pub commit: String,
}

pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn archive_client() -> Result<Client> {
    Ok(Client::builder()
        .user_agent(USER_AGENT)
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .build()?)
}

async fn safe_response(response: Response, label: &'static str) -> Result<Response> {
    let status = response.status();
    if !status.is_success() {
        let retry = response
            .headers()
            .get("retry-after")
            .and_then(|val| val.to_str().ok())
            .and_then(|val| val.parse::<u32>().ok());
        bail!(
            "{label}: HTTP {status}{}",
            retry.map_or_else(String::new, |n| format!(" (retry after {n}s)"))
        );
    }
    Ok(response)
}

pub async fn limited_body(mut response: Response, cap: usize) -> Result<Vec<u8>> {
    ensure!(
        response
            .content_length()
            .is_none_or(|len| len <= cap as u64),
        "response exceeds size limit"
    );
    let mut result = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow!("response body unavailable"))?
    {
        ensure!(
            result.len().saturating_add(chunk.len()) <= cap,
            "response exceeds size limit"
        );
        result.extend_from_slice(&chunk);
    }
    Ok(result)
}

impl Github {
    pub fn new(config: &Config, token: Zeroizing<String>) -> Result<Self> {
        config.validate()?;
        ensure!(
            token.starts_with("github_pat_")
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "a fine-grained GitHub PAT is required"
        );
        Ok(Self {
            client: archive_client()?,
            token,
            base: Url::parse(&format!(
                "https://api.github.com/repos/{}/",
                config.repository
            ))?,
            branch: config.branch.clone(),
        })
    }

    fn url<'a>(&self, segments: impl IntoIterator<Item = &'a str>) -> Result<Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| anyhow!("invalid GitHub URL"))?
            .pop_if_empty()
            .extend(segments);
        Ok(url)
    }

    async fn request(
        &self,
        method: Method,
        url: Url,
        accept: &str,
        body: Option<Value>,
    ) -> Result<Response> {
        let mut req = self
            .client
            .request(method, url)
            .bearer_auth(self.token.as_str())
            .header("X-GitHub-Api-Version", "2022-11-28")
            .header("Accept", accept);
        if let Some(body) = body {
            req = req.json(&body);
        }
        req.send().await.map_err(|e| {
            if e.is_timeout() {
                anyhow!("GitHub request timed out")
            } else {
                anyhow!("GitHub request failed")
            }
        })
    }

    async fn json<T: DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        body: Option<Value>,
    ) -> Result<T> {
        let response = self
            .request(
                method,
                self.url(segments.iter().copied())?,
                "application/vnd.github+json",
                body,
            )
            .await?;
        let bytes = limited_body(
            safe_response(response, "GitHub API").await?,
            16 * 1024 * 1024,
        )
        .await?;
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("unexpected GitHub JSON response"))
    }

    pub async fn validate_repo(&self, name: &str) -> Result<()> {
        let repo: Repo = self.json(Method::GET, &[], None).await?;
        ensure!(
            repo.full_name.eq_ignore_ascii_case(name),
            "GitHub resolved a different repository"
        );
        ensure!(
            !repo.private,
            "the deployment repository must serve a public Pages archive"
        );
        ensure!(
            !name.eq_ignore_ascii_case("RyderFreeman4Logos/veilshare")
                && !name.eq_ignore_ascii_case("RyderFreeman4Logos/veilshare-template"),
            "source and template repositories cannot contain vault data"
        );
        Ok(())
    }

    pub async fn verify_site(&self, config: &Config) -> Result<()> {
        let url = crate::config::base_url(&config.pages_url, false)?;
        if config.canonical_site(&url) {
            return Ok(());
        }
        let site: Site = self
            .json(Method::GET, &["pages"], None)
            .await
            .context("custom domains require Pages read permission to verify their binding")?;
        let site_url =
            Url::parse(&site.html_url).map_err(|_| anyhow!("invalid custom Pages site"))?;
        ensure!(
            site.public
                && site.https_enforced
                && site_url == url
                && site.cname.as_deref() == url.host_str()
                && site.source.branch == config.branch
                && site.source.path == "/",
            "custom domain does not match the configured public HTTPS Pages root"
        );
        Ok(())
    }

    pub async fn verify_viewer(&self, config: &Config) -> Result<()> {
        #[cfg(test)]
        if self.base.scheme() == "http" {
            return check_viewer(&self.client, self.base.join("viewer/")?, b"fixture viewer").await;
        }
        let url = crate::config::base_url(&config.pages_url, false)?;
        check_viewer(&self.client, url, crate::assets::index()?).await
    }

    pub async fn verify_expected_files(
        &self,
        tree: &Tree,
        expected: &ExpectedFiles,
        installed_writes: Option<&Files>,
    ) -> Result<()> {
        for (path, expected) in expected {
            if installed_writes.is_some_and(|writes| writes.contains_key(path)) {
                continue;
            }
            let old = self
                .file(tree, path, veilshare_core::wire::MAX_BLOB_BYTES)
                .await?;
            ensure!(
                &old.as_deref().map(digest) == expected,
                "a viewer path changed during publication"
            );
        }
        Ok(())
    }

    pub async fn head(&self) -> Result<Option<String>> {
        let url = self.url(
            ["git", "ref", "heads"]
                .into_iter()
                .chain(self.branch.split('/')),
        )?;
        let response = self
            .request(Method::GET, url, "application/vnd.github+json", None)
            .await?;
        if matches!(
            response.status(),
            StatusCode::NOT_FOUND | StatusCode::CONFLICT
        ) {
            return Ok(None);
        }
        let bytes = limited_body(safe_response(response, "read Git ref").await?, 65536).await?;
        let result: ObjectRef =
            serde_json::from_slice(&bytes).context("invalid Git ref response")?;
        checked_oid(result.object.sha).map(Some)
    }

    pub async fn initialize_branch(&self) -> Result<String> {
        if let Some(head) = self.head().await? {
            return Ok(head);
        }
        let repo: Repo = self.json(Method::GET, &[], None).await?;
        ensure!(
            self.branch == repo.default_branch,
            "empty repository requires its configured default branch"
        );
        let response = self
            .request(
                Method::GET,
                self.url(["branches"])?,
                "application/vnd.github+json",
                None,
            )
            .await?;
        let entries: Vec<Value> = serde_json::from_slice(
            &limited_body(safe_response(response, "list branches").await?, 128_000).await?,
        )?;
        ensure!(
            entries.is_empty(),
            "target branch is missing from a non-empty repository"
        );
        let response = self
            .request(
                Method::PUT,
                self.url(["contents", ".nojekyll"])?,
                "application/vnd.github+json",
                Some(
                    json!({"message":"Initialize static archive", "content":STANDARD.encode(b"\n"),
                    "author":person(), "committer":person()}),
                ),
            )
            .await?;
        safe_response(response, "initialize empty branch").await?;
        self.head()
            .await?
            .context("GitHub did not create the requested branch")
    }

    pub async fn file(&self, tree: &Tree, path: &str, cap: usize) -> Result<Option<Vec<u8>>> {
        let Some(entry) = tree.entry(path)? else {
            return Ok(None);
        };
        let size = entry.size.context("missing Git blob size")?;
        ensure!(size <= cap, "response exceeds size limit");
        let oid = checked_oid(entry.sha.clone())?;
        // The Contents API can return stale bytes for a pinned SHA-256 commit.
        let url = self.url(["git", "blobs", &oid])?;
        let response = self
            .request(Method::GET, url, "application/vnd.github.raw+json", None)
            .await?;
        let bytes = limited_body(safe_response(response, "read Git blob").await?, size).await?;
        ensure!(bytes.len() == size, "Git blob size differs from the tree");
        Ok(Some(bytes))
    }

    pub async fn tree(&self, head: &str) -> Result<Tree> {
        let commit: Commit = self
            .json(Method::GET, &["git", "commits", head], None)
            .await?;
        let tree = checked_oid(commit.tree.sha)?;
        let mut url = self.url(["git", "trees", &tree])?;
        url.query_pairs_mut().append_pair("recursive", "1");
        let response = self
            .request(Method::GET, url, "application/vnd.github+json", None)
            .await?;
        let mut snapshot: Tree = serde_json::from_slice(
            &limited_body(
                safe_response(response, "read deployment tree").await?,
                16 * 1024 * 1024,
            )
            .await?,
        )?;
        ensure!(snapshot.sha == tree, "unexpected Git tree object");
        ensure!(!snapshot.truncated, "deployment tree is too large");
        snapshot.tree.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        ensure!(
            snapshot
                .tree
                .windows(2)
                .all(|pair| pair[0].path != pair[1].path),
            "deployment tree contains duplicate paths"
        );
        Ok(snapshot)
    }

    #[cfg(test)]
    pub fn mock(uri: &str) -> Result<Self> {
        Ok(Self {
            client: archive_client()?,
            token: Zeroizing::new("github_pat_synthetic_test".to_owned()),
            base: Url::parse(&format!("{uri}/repos/test/archive/"))?,
            branch: "main".into(),
        })
    }

    pub async fn prepare(&self, parent: &str, base: &Tree, files: &Files) -> Result<Attempt> {
        for path in files.keys() {
            base.entry(path)?;
        }
        let mut tree = Vec::new();
        for (path, data) in files {
            let sha = match data {
                Some(data) => {
                    let object: Object = self
                        .json(
                            Method::POST,
                            &["git", "blobs"],
                            Some(json!({ "content": STANDARD.encode(data), "encoding": "base64" })),
                        )
                        .await?;
                    Some(checked_oid(object.sha)?)
                }
                None => None,
            };
            tree.push(Change {
                path,
                mode: "100644",
                kind: "blob",
                sha,
            });
        }
        let new_tree: Object = self
            .json(
                Method::POST,
                &["git", "trees"],
                Some(json!({"base_tree":base.sha, "tree":tree})),
            )
            .await?;
        let new_tree = checked_oid(new_tree.sha)?;
        let result: Object = self.json(Method::POST, &["git", "commits"], Some(json!({
            "message": "Update VeilShare archive",
            "tree": new_tree, "parents": [parent], "author": person(), "committer": person(),
        }))).await?;
        Ok(Attempt {
            parent: parent.to_owned(),
            commit: checked_oid(result.sha)?,
        })
    }

    pub async fn apply(&self, attempt: &Attempt) -> Result<()> {
        let url = self.url(
            ["git", "refs", "heads"]
                .into_iter()
                .chain(self.branch.split('/')),
        )?;
        let response = self
            .request(
                Method::PATCH,
                url,
                "application/vnd.github+json",
                Some(json!({"sha":attempt.commit,"force":false})),
            )
            .await?;
        safe_response(response, "advance Git ref").await?;
        Ok(())
    }

    pub async fn installed(&self, attempt: &Attempt, remote: &str) -> Result<bool> {
        if remote == attempt.commit {
            return Ok(true);
        }
        if remote == attempt.parent {
            return Ok(false);
        }
        let range = format!("{}...{remote}", attempt.commit);
        let comparison: Value = self.json(Method::GET, &["compare", &range], None).await?;
        Ok(matches!(
            comparison["status"].as_str(),
            Some("ahead" | "identical")
        ))
    }

    pub async fn check_baseline(
        &self,
        tree: &Tree,
        envelope: &str,
        feed: &Option<String>,
    ) -> Result<()> {
        let remote_envelope = self.file(tree, ENVELOPE, 65536).await?;
        let remote_feed = self
            .file(
                tree,
                veilshare_core::wire::FEED_PATH,
                veilshare_core::wire::MAX_BLOB_BYTES,
            )
            .await?;
        let observed_feed = remote_feed.as_deref().map(digest);
        let envelope_valid = remote_envelope.as_deref().map(digest).as_deref() == Some(envelope);
        if feed.is_some() {
            ensure!(
                envelope_valid && &observed_feed == feed,
                "deployment vault diverged from local state"
            );
        } else {
            ensure!(
                remote_envelope.is_none() && observed_feed.is_none(),
                "deployment already contains vault data"
            );
            let marked = tree.entry(VIEWER_MARKER)?.is_some();
            for entry in tree.tree.iter().filter(|entry| entry.kind != "tree") {
                tree.entry(&entry.path)?;
                ensure!(
                    entry.mode == "100644",
                    "deployment tree contains a non-regular file"
                );
                ensure!(
                    entry.path == ".nojekyll"
                        || (marked
                            && (matches!(
                                entry.path.as_str(),
                                VIEWER_MARKER | "README.md" | "index.html"
                            ) || entry.path.starts_with("assets/"))),
                    "initialization would overwrite unrelated repository content"
                );
            }
            if marked {
                let marker = self.file(tree, VIEWER_MARKER, 1024).await?;
                ensure!(
                    marker
                        .as_deref()
                        .is_some_and(|bytes| bytes.starts_with(b"VeilShare viewer ")),
                    "invalid deployment template marker"
                );
            }
        }
        Ok(())
    }

    pub async fn check_files(&self, tree: &Tree, files: &Files) -> Result<()> {
        for (path, bytes) in files {
            let limit = bytes
                .as_ref()
                .map_or(veilshare_core::wire::MAX_BLOB_BYTES, Vec::len);
            let observed = self.file(tree, path, limit).await?;
            ensure!(
                &observed == bytes,
                "remote archive content changed during recovery"
            );
        }
        Ok(())
    }
}

async fn check_viewer(client: &Client, url: Url, expected: &[u8]) -> Result<()> {
    let response = client
        .get(url)
        .header("Cache-Control", "no-cache")
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|_| anyhow!("Pages viewer could not be reached"))?;
    // The HTTP client disallows redirects. Do not disclose a fragment to an
    // unverified page, including a Pages redirect to a repository custom domain.
    ensure!(
        response.status() == StatusCode::OK,
        "Pages viewer is unavailable or redirected"
    );
    let bytes = limited_body(response, expected.len()).await?;
    ensure!(
        bytes == expected,
        "Pages viewer does not match the publisher build"
    );
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn viewer_requires_exact_nonredirected_html() -> Result<()> {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };
    let server = MockServer::start().await;
    let client = archive_client()?;
    let base = Url::parse(&server.uri())?;
    Mock::given(method("GET"))
        .and(path("/clone"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"viewer"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/redirect"))
        .respond_with(ResponseTemplate::new(302).insert_header("Location", "/clone"))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/other"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(b"other!"))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        check_viewer(&client, base.join("redirect")?, b"viewer")
            .await
            .is_err()
    );
    assert!(
        check_viewer(&client, base.join("other")?, b"viewer")
            .await
            .is_err()
    );
    check_viewer(&client, base.join("clone")?, b"viewer").await
}

fn person() -> Value {
    json!({"name": "VeilShare", "email": "veilshare@users.noreply.github.com"})
}

fn checked_oid(sha: String) -> Result<String> {
    ensure!(
        matches!(sha.len(), 40 | 64)
            && sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "invalid Git object ID"
    );
    Ok(sha)
}

#[cfg(test)]
#[test]
fn git_object_ids_support_sha1_and_sha256() {
    for length in [40, 64] {
        let oid = "a".repeat(length);
        assert_eq!(checked_oid(oid.clone()).unwrap(), oid);
        assert!(checked_oid("a".repeat(length - 1)).is_err());
        assert!(checked_oid(format!("{}?", "a".repeat(length - 1))).is_err());
    }
}

#[cfg(test)]
#[test]
fn archive_paths_reject_symlinks_and_file_ancestors() -> Result<()> {
    let tree: Tree = serde_json::from_value(json!({
        "sha": "a".repeat(40), "truncated": false, "tree": [
            {"path": "data", "type": "tree", "mode": "040000", "sha": "b".repeat(40)},
            {"path": "data/feed.json.enc", "type": "blob", "mode": "100644",
                "sha": "c".repeat(40), "size": 11},
            {"path": "data/sessions", "type": "blob", "mode": "120000",
                "sha": "d".repeat(40), "size": 11}
        ]
    }))?;
    assert!(tree.entry("data/feed.json.enc")?.is_some());
    assert!(tree.entry("data/missing")?.is_none());
    assert!(tree.entry("data/sessions").is_err());
    assert!(tree.entry("data/sessions/new.enc").is_err());
    Ok(())
}

fn check_path(path: &str) -> Result<()> {
    ensure!(
        path.len() <= 512
            && path.split('/').all(|part| !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))),
        "invalid repository path"
    );
    Ok(())
}
