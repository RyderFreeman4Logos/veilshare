# 04 · Local daemon, state, GitHub publication & recovery

[Specification index](./README.md)

## Local daemon

Use Rust axum/Tokio. Default loopback 127.0.0.1:18421; no public listener, tunnel, or reverse proxy. Prefer Unix domain socket for container deployments where feasible (mount socket directory and enforce ownership); document a supported alternative using host networking or an explicitly restricted bridge binding. A Docker container's localhost is not the host's localhost. Do not imply host.docker.internal reaches a host loopback listener automatically. Non-loopback bind is opt-in (--allow-lan) with explicit warning, source/network restriction and authentication, not default.

- Config: ~/.config/veilshare/config.toml; state: ~/.local/share/veilshare/state.db. Honor XDG directories. Parent dirs 0700; secret/config/state files 0600 including SQLite WAL/SHM and temporary files. Avoid symlink races and permissive umask. Do not expose secrets in crash reports.
- Use a random local_api_token and constant-time comparison. All mutating endpoints authenticated; reject missing, malformed or incorrect tokens. No permissive CORS. Validate content-type, request size and schema. Rate/queue limits, cancellation policy, timeouts. Health endpoint returns only nonsecret health/version.
- One writer per vault. Enforce process lock and SQLite constraints. Serialized Tokio mpsc queue with bounded capacity; return explicit busy/retry response when saturated.
- Do not trust caller-provided chat IDs as authorization. Open WebUI integration must validate the current user's permission and source snapshot; local token is privileged.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | /health | Minimal health/version |
| POST | /api/v1/share | Share selected snapshot, optional force_new |
| POST | /api/v1/revoke/{share_id} | Unpublish alias; no cryptographic revocation |

Share request includes chat_id, leaf_message_id, ordered_messages, title, optional system_prompt and clone/source metadata, mode. Validate and normalize before scheduling writes. Successful response includes share_id, revision, action (created/updated/forked/unchanged), share_url, feed_url and count. Secret-bearing response must never be logged; provide no-store where appropriate. Errors return structured code/message without secrets or raw payload. Consider durable operation ID/idempotency key; retries must not produce duplicate revisions.

## GitHub publisher

One dedicated deployment repo and branch. Use fine-grained PAT scoped only to that repo, Contents read/write for normal publishing. Original user preference is no expiration if GitHub allows it; permit finite tokens and explain the risk of long-lived credentials. Pages setup or template management may require separate permissions, granted only for setup, not steady state.

Use the Git Data API, not one commit per file:

1. GET /repos/{owner}/{repo}/git/ref/heads/{branch} -> base commit.
2. GET /repos/{owner}/{repo}/git/commits/{sha} -> base tree.
3. POST /repos/{owner}/{repo}/git/blobs for session and manifest ciphertext (base64).
4. POST /repos/{owner}/{repo}/git/trees with base_tree and changed entries.
5. POST /repos/{owner}/{repo}/git/commits with one parent, neutral fixed message and configured neutral author/committer.
6. PATCH /repos/{owner}/{repo}/git/refs/heads/{branch} with force=false.

No titles, lineage or plaintext content in paths, commit messages, issue logs, Git metadata or remote diagnostics. Public metadata still reveals account/repository identity, timestamps, size, frequency and number of changed files. No claim of zero metadata leakage.

Support initialization of empty repos by explicitly bootstrapping a branch using an appropriate GitHub-supported method. Validate the branch, repo identity and Pages configuration. Never overwrite unrelated files or an existing initialized vault.

## Durable publication state machine

A GitHub atomic ref update is not atomic with local SQLite or with CDN propagation. Use a durable outbox/pending-operation state:

- Reserve nonce budget, compute intended revision, record operation identity and staged ciphertext/expected digests with durable permissions.
- Upload blobs and proposed tree/commit. Record expected remote parent and commit SHA before attempting ref update.
- If success or ambiguous network failure, inspect remote ref/history and expected encrypted manifest to determine whether commit landed. Never blindly increment revision on timeout.
- Finalize local shares/feed state only after verifying the remote outcome. On startup recover pending operations idempotently; block conflicting writes until resolved.
- On 409/422 or non-fast-forward, reread remote state, reconcile expected changes and preserve unrelated remote files. Retry up to three attempts with jitter. Do not force push. Reject conflicting concurrent writers or unknown vault state; require explicit recovery.
- Unpublish removes the live blob and manifest entry in one commit, preserves local tombstone; never claim deletion from Git history.
- Frontend upgrade changes only viewer/assets (including deliberate removal of stale assets where safe), never data. Keep pending publication and upgrade serialized.

## Delivery consistency

GitHub Pages can serve a stale feed and newer session or vice versa during deployment. Validate authenticated content against manifest revision/hash/path/size. On mismatch, bounded retry of fresh manifest and blobs, then explicit stale/inconsistent state error; no partial overwrite. Prefer a documented cache/revalidation policy compatible with Pages. Distinguish commit success from actual Pages availability; report the latter as pending until verified if necessary.

## Tests

Mock GitHub with wiremock: first publication, no-op, branch conflict, 429/backoff, upload failure, commit failure, lost response after ref update, process crash at each durable boundary, restart recovery, revoked sessions, unrelated remote changes and initial empty branch. Real smoke test in a disposable repo after explicit permission; verify no plaintext or credentials anywhere in Git objects, logs or fixtures.
