# 09 · Release acceptance & deployment runbook

[Specification index](./README.md)

## Definition of done

Release only after core correctness, security and cross-runtime interoperability tests pass. The following are requirements, not claims of completed work.

### Cryptographic correctness

- [ ] Exactly one hybrid age PQ identity/recipient and one shared 256-bit DK per vault; no per-content keys or extra application KDF.
- [ ] Verified upstream hybrid age format with no classical-only recipients; native and WASM unwrap identical DK.
- [ ] VSH1 header, random nonce, AES-256-GCM tag, path/header AAD and gzip interoperate between native and Web Crypto.
- [ ] Wrong key, path swap, header tamper, invalid tag, decompression bomb and malformed schema fail safely.
- [ ] Nonce budget is durable and cannot silently reset; single writer enforced.
- [ ] No secret or plaintext conversation in source/template repository, remote Git metadata or diagnostics.

### Snapshot correctness and publication

- [ ] Share click freezes exact branch ancestry; further chat turns have no remote effect until explicit share.
- [ ] Unchanged share makes no new commit; explicit linear continuation updates same link and increments revision.
- [ ] Cloned chat, sibling regeneration, edited ancestor, earlier message and force_new behave independently as specified.
- [ ] Session + feed update in one Git commit; crash/retry/ref conflict tests prove recovery without duplicate revisions.
- [ ] Pages stale or mixed revisions rejected and retried; no partial local archive overwrite.
- [ ] Unpublish removes current entry/blob; docs explicitly state old Git history and downloaded copies remain.

### User experience

- [ ] Browser loads under arbitrary GitHub Pages project path and decrypts a deep link with one key import.
- [ ] Dark/light theme, search/sort, reasoning/tools, Markdown/code/KaTeX, fork links and export work.
- [ ] No third-party network requests during normal rendering; no URL fragment in HTTP requests; malicious markup inert.
- [ ] Trusted local viewer/native archive mode works without running code from the hosting service.
- [ ] Actual supported Open WebUI stable release(s) tested, including container transport.
- [ ] Native sync 304 returns cleanly with no unnecessary blob downloads; one changed session downloads only that session.
- [ ] Archived_deleted retains local data unless explicit prune; all paths and permissions validated.

### Packaging and operations

- [ ] CI: cargo fmt --check; cargo clippy -- -D warnings; cargo test; wasm-pack/wasm-bindgen build; frontend typecheck/build/test; real-browser tests.
- [ ] Verified MSRV and stable Rust builds, Linux x86_64/aarch64 binaries with embedded viewer.
- [ ] README, SECURITY.md, protocol/schema docs, compatibility matrix, MIT OR Apache-2.0 license.
- [ ] systemd user service persists across restart, with documented linger requirement; pending publishes recover, never auto-share chats.
- [ ] Viewer-only upgrade preserves all encrypted data and vault identity; version compatibility verified.
- [ ] Public deployment template has built assets only; tested on a distinct account or authorized disposable repo. Never fake a cross-account test if access is unavailable.

## End-user deployment path

1. Obtain a verified VeilShare release binary for Linux. Keep a trusted local copy.
2. Create an independent repo in the desired GitHub account using the template (or an empty public repo). Configure Pages for the intended branch/site; use .nojekyll.
3. Create a fine-grained PAT scoped to only this deployment repo, Contents read/write. Use separate administrative authorization if needed to configure Pages. No mandatory source-repo token or broad account PAT.
4. Run veilshare init; enter repo, branch, Pages URL and PAT securely. It creates a new vault only for a new deployment.
5. Run veilshare install-service (or serve for testing). Follow linger instructions if needed for boot without login.
6. Install the Open WebUI Action from the matching release; set daemon URL/local token. For Docker, choose the tested local connection method. Leave system prompt export disabled unless specifically intended.
7. Click Share on a synthetic test conversation, check exact selected branch, open generated capability link, verify another authorized browser and native subscriber. Share real links only with the intended group.
8. For future frontend updates, install new release and run veilshare upgrade-web. Do not recreate repo or keys.
9. For backup/recovery, protect identity, local config/state and nonce budget, wrapped key, encrypted archive and any plaintext sync outputs. Never run simultaneous writers after restoring backup; follow documented reconciliation/recovery procedures.

## Release evidence and handoff

Attach to release notes: versions of Rust/age/Open WebUI/browser toolchain tested, commands and summaries of test results, known limitations, wire/schema version, checksums for release artifacts, setup and recovery steps. Clearly distinguish mock tests from real GitHub Pages and Open WebUI end-to-end tests. Any blocked acceptance criterion must be visible rather than silently waived.

## Non-goals

No general-purpose secure messaging, per-recipient revocation, automatic publishing, anonymous hosting, hosted relay, remote Open WebUI exposure, binary attachment backup in v1, new LLM inference, proof of secrecy against malicious viewer code or compromised devices. Feature proposals must preserve the core minimal-key trusted-circle model.
