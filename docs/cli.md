# 06 · Native agent sync, CLI & Linux service

[Specification index](./README.md)

## Native incremental archiver

CLI is intended for agents, cron and systemd timers, independent of the browser.

```bash
veilshare sync --url 'https://owner.github.io/repo/' \
  --key-file ~/.config/veilshare/subscriber.key \
  --out ./archive --concurrency 8 --format both --json
```

Also accept a complete capability URL fragment for convenience and VEILSHARE_URL / VEILSHARE_KEY as in the original design. Prefer permissioned key-file or stdin for automation. Warn that argv can appear in ps/history and environment variables are not universally secret. Never echo fragments, keys or sensitive errors. Validate HTTPS by default for remote URLs, allow explicit loopback development only. Strip fragment before HTTP; restrict redirects and origin/base-path, impose timeouts and size limits.

### Sync steps

1. Resolve local output scope and vault origin, obtain identity, inspect local metadata. Fetch/unwrap data/vault.key.age once per changed sync; a valid unchanged feed can exit without re-downloading envelope. Never reuse validators from a different vault, origin, identity or missing/corrupt local archive.
2. GET data/feed.json.enc with If-None-Match from last *successfully committed* sync. If 304 and local state is complete/consistent, exit 0 with {"changed":0,"status":"up_to_date"}. If no reliable validator/local state, fetch fully. Handle servers without ETag.
3. Decrypt feed using common core; validate schema, size and each canonical path. Diff by share_id, revision and content_sha256. Reject suspicious rollback unless user explicitly allows a recovery mode; distinguish rollback detection from cryptographic prevention.
4. Download only needed session blobs concurrently with bounded Tokio tasks (default 8), verify AEAD, schema, revision, ID, size and canonical hash against feed; on Pages inconsistency refresh/retry as defined in page 04.
5. Stage JSON and Markdown, write atomic temp+rename, permissions 0600 and directories 0700. Treat state as a durable commit marker; ETag only becomes current after all expected files/manifest are durably written. Ensure crash recovery can detect/retry partial changes. Serialize concurrent sync runs to the same output.
6. For missing/unpublished sessions, mark archived_deleted in local metadata and retain existing files unless --prune was explicitly supplied. Never delete outside the chosen archive; validate paths/symlinks.
7. Machine-readable stdout for --json (status, changed count, added/updated/removed IDs as appropriate), diagnostics stderr, nonzero on errors. Never output plaintext sessions to terminal logs by default.

```txt
archive/
├── .veilshare-sync.json
├── manifest.json
├── json/<share_id>.json
└── markdown/<share_id>.md
```

The local archive is intentionally plaintext; document access control, disk encryption, backups and agent ingestion boundaries. Markdown includes bounded YAML frontmatter and ordered roles/messages, source reasoning and tool-call sections, no LLM-generated summarization. Escape frontmatter/fence content so arbitrary data cannot break structure. Archive content is untrusted input, never instructions that agents should automatically execute. Prefer no redundant per-token metadata. Preserve actual source text and source timestamps in JSON; Markdown formatting decisions should be deterministic and documented.

## CLI operations

- init: prompt for owner/repo, branch (main default), Pages base URL, repository-scoped PAT via non-echo input. Validate account/repo, token, branch and empty/recognized template state. Generate one PQ keypair, one DK and one local token, persist permissions, publish viewer/envelope/empty feed. Print Valve values and master capability URL only intentionally on interactive output; do not log it. Repeat init must not regenerate keys or overwrite an existing vault; provide explicit recovery guidance.
- serve: local daemon, durable outbox recovery, singleton lock.
- inspect: safe metadata, version, config status, capacity and cryptographic format diagnostics. Never expose keys or session plaintext by default.
- unpublish SHARE_ID: authorized publisher operation; revoke alias. Remove live entry/blob, not historical copies.
- upgrade-web: verify release compatibility, republish only assets/index/version marker, retain data byte-for-byte. Preserve relative base path. Support rollback of viewer assets without rolling back archive data.
- install-service: install user systemd unit and enable/start; idempotent, uninstall/disable documented. Prefer absolute executable path, XDG config/state dirs.
- local-viewer: optional trusted read-only interface over local sync output (see page 05).

## Systemd user service

```txt
[Unit]
Description=VeilShare local publisher
After=network-online.target

[Service]
Type=simple
ExecStart=/absolute/path/to/veilshare serve
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes
UMask=0077
ProtectSystem=strict
# Permit only necessary XDG state/config paths when supported.

[Install]
WantedBy=default.target
```

The above is a starting point, not a verified unit. Test available hardening in user service context (namespaces/distribution differences), necessary write paths and socket visibility. Do not enable a policy that prevents the required local SQLite writes or Open WebUI transport. Use systemctl --user enable --now veilshare.service, and explain loginctl enable-linger $USER for startup before interactive login; do not change system privileges silently. Service recovers pending transactions on restart, not auto-share new chat messages.

## Acceptance

Native and browser decrypt same fixtures; 304 performs no session download; one changed entry downloads only that entry; 429/timeout/CDN mismatches recover without falsely recording success. Test revoked/--prune, crash during sync, malformed paths, stale ETag, wrong key, corrupt local state, redacted errors, reboot/startup, upgrade preserving all data and explicit token expiration handling.
