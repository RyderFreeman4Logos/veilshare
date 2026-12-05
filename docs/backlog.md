# 08 · GitHub issue backlog & dependency graph

[Specification index](./README.md)

## Instructions for Codex

Create these issues in RyderFreeman4Logos/veilshare after verifying the repository exists under the correct owner. Stable identifiers in issue titles, English descriptions, dependencies and acceptance criteria. Use GitHub issue numbers after creation; do not assume VS identifiers equal GitHub numbering. Search existing open/closed issues for identifier before creating; do not duplicate. Copy detailed component specs into docs and link from relevant issues. Labels P0/P1 and area labels are suggested; no assignee unless requested.

### VS-01 \[P0\] Bootstrap workspace and freeze implementation contracts

Depends on: none. Create Rust 2024 workspace, crates, frontend scaffold, AGENTS.md, docs, lockfiles, dual license. Confirm latest stable dependencies and actual MSRV. Document immutable one-vault/one-DK design, source vs deployment repos, schemas and VSH1. Acceptance: native and wasm target builds in CI; no custom crypto or unapproved per-content keys.

### VS-02 \[P0\] Implement VSH1 crypto, PQ envelope and nonce budget

Depends on VS-01. Implement hybrid age envelope, random DK, header/AAD, AES-256-GCM, gzip, bounded decompression, zeroization and explicit version checks. Define nonce budget reservation interface for durable state. Acceptance: deterministic synthetic KAT, tampering/path swap fail, wrong key fail, upstream PQ verification, no fallback.

### VS-03 \[P0\] Define schemas, normalization and canonical digest

Depends on VS-01. Implement FeedManifest, SessionSnapshot, Message, Reasoning and ToolCall models. Canonical hash excludes publication-only metadata. Preserve available structured and raw source content with privacy whitelist. Acceptance: stable digest, fixtures and roundtrips, all schema fields documented and bounded, 32-hex IDs.

### VS-04 \[P0\] Implement deterministic lineage and explicit snapshot semantics

Depends on VS-03. Pure lineage engine, compatible prefix fingerprints, exact/linear/force-new/fork/upstream/clone decisions. Acceptance: test all cases from page 03, no branch mutation, no auto-publish, deterministic tie-breaking.

### VS-05 \[P0\] Config, init state, SQLite and durable publication outbox

Depends on VS-02, VS-03, VS-04. Secure XDG paths, configuration checks, single writer lock, nonce reservations, pending operation journal, local state recovery. Acceptance: crash tests, restart/idempotency, no reset of nonce budget, init cannot overwrite existing vault, secrets never logged.

### VS-06 \[P0\] Atomic GitHub publisher and Pages consistency

Depends on VS-02, VS-03, VS-05. Fine-grained repo token; Git Data API session+feed one commit; neutral commit metadata; no force push. Reconcile ambiguous ref update and conflicts; handle CDN mismatches, empty repo initialization, limits/rate errors. Acceptance: mock API and recovery tests, no plaintext in Git objects; verified disposable repo smoke test when authorized.

### VS-07 \[P0\] Local authenticated daemon and serialized queue

Depends on VS-04, VS-05, VS-06. axum, loopback/default socket, auth, bounded queue, request validation, structured responses, idempotency and explicit unpublish. Acceptance: bad auth rejected, no public listener, concurrent clicks serialized, process restart recovers outbox.

### VS-08 \[P0\] Open WebUI Action and container integration

Depends on VS-03, VS-07. Validate latest stable Action API, async invocation, authorized chat lookup, parent traversal and whitelisted payload, clean notifications, system prompt opt-in. Test Docker networking alternatives. Acceptance: click earlier message exports only selected ancestry; subsequent turns do not publish; no model inference; real supported Open WebUI version tested.

### VS-09 \[P0\] Minimal PQ WASM bridge and native Web Crypto

Depends on VS-02. Rust age unwrap function, browser import once, bounded parallel decrypt and decompression. Acceptance: real PQ envelope interoperability, browser/node KAT, no duplicate per-blob key import, no classical fallback or extra key hierarchy.

### VS-10 \[P0\] Static human viewer and hardened rendering

Depends on VS-03, VS-09. Vite relative assets, capability fragment routing, sidebar, dark/light, reasoning/tool cards, Markdown/KaTeX/highlight, raw export, strict sanitization and CSP, no third-party requests. Acceptance: browser tests, malicious-content test suite, no secret HTTP transmission, Pages path/deep links, fork labels, stale content detection.

### VS-11 \[P0\] Trusted local viewer and explicit hosting trust boundary

Depends on VS-09, VS-10 (and VS-12 for local archive source). Implement read-only trusted local viewer without remotely served UI code, reuse embedded release assets or local sync archive; document active hosting threat, memory/metadata limits and key-holder trust. Acceptance: no remote code fetching, loopback-only viewer, safe handling of local plaintext; SECURITY.md accurately describes limitations.

### VS-12 \[P1\] Incremental agent archive CLI

Depends on VS-02, VS-03, VS-06. ETag/304, per-share diff, bounded downloads, verify feed/session consistency, durable JSON/Markdown and sync state, archived_deleted and explicit prune, key-file/stdin support. Acceptance: unchanged no downloads, partial failure retry, atomic files, no secrets, proper stdout/stderr.

### VS-13 \[P1\] Init, inspect, unpublish, upgrade and systemd installation

Depends on VS-05, VS-06, VS-07, VS-10. Wire CLI end-to-end, embed web/dist, secure prompts, preserve vault across UI upgrades, explicit unpublish semantics and user service. Acceptance: blank repo initialization, repeat init safe, install/reboot recovery, upgrade data untouched, token validation and documented uninstall.

### VS-14 \[P1\] CI, release packaging, documentation and end-to-end tests

Depends on all core implementation issues. cargo fmt/clippy/test, wasm build, frontend typecheck/test/build, browser tests, security checks, x86_64 and aarch64 Linux release artifacts, dual licensing, setup guide, protocol docs and threat model. Acceptance: release pipeline reproducible, actual tested matrix recorded, all P0 tests pass, no secret material in build output.

### VS-15 \[P1\] Deployment-only GitHub template and cross-account archives

Depends on VS-10, VS-13, VS-14 release artifact generation. Create separate RyderFreeman4Logos/veilshare-template (public, marked as template); CI/release publishes compiled viewer and setup docs/version only. No actual envelope, DK, identity, PAT, feed or conversation. A different account uses template to create independent repo, enables Pages, generates repo-scoped PAT, runs init; blank repo alternative remains supported. Updates via upgrade-web, not recreating/forking deployment. Acceptance: deploy at different owner/repo names, correct relative paths, native sync and deep links work, asset-only upgrades preserve encrypted data, template contains no sensitive data. Avoid granting source CI access to user deployment repos.

## Dependency ordering

- Wave A: VS-01.
- Wave B: VS-02 and VS-03 in parallel, then VS-04 and VS-09.
- Wave C: VS-05 -> VS-06 -> VS-07 -> VS-08; VS-10 in parallel after VS-03/09.
- Wave D: VS-12 -> VS-11; VS-13 after its dependencies.
- Wave E: VS-14 release tests -> VS-15 template; final release gate includes cross-account deployment.
- VS-11 is P0 even though it depends on VS-12; schedule the relevant native local archive functionality early. P0 means required before release, not strictly earlier than all P1 tasks.

## Working agreement

Make PRs and commits traceable to VS identifiers. Keep tasks narrow and testable; use separate agents only where contracts are frozen. Do not claim a feature implemented until tests run; record blockers, deviations and failed compatibility checks in the relevant issue. The user, not the agent, decides any change to key hierarchy, target owner or intended audience.
