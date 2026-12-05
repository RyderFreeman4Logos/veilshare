# 07 · Threat model, limitations & security review

[Specification index](./README.md)

## Security goals

Confidentiality and integrity of encrypted content at rest on a public hosting service, with one intentionally shared archive capability; minimal local network exposure; deterministic snapshot publication; no third-party web dependencies. Do not describe this as unconditional zero knowledge, zero local attack surface, anonymity, sender authentication against key holders, or protection from compromised endpoints.

| Adversary / event | Guarantee or limitation |
| --- | --- |
| Passive public repo/CDN reader | Sees ciphertext and public metadata; cannot read contents absent key under assumed crypto security |
| Path substitution or modified ciphertext | AEAD verification fails; manifest cross-check rejects mismatches |
| Active hosting or supply-chain compromise | Hosted JavaScript/WASM may steal the fragment or plaintext; trusted local viewer/native subscriber reduces this risk |
| Legitimate capability holder | Can read entire vault and old ciphertext, share the capability, copy plaintext, and generate cryptographically valid blobs if also able to deliver them |
| GitHub write-token compromise | Can modify served code, delete/replay ciphertext; token alone does not directly decrypt existing data |
| Local machine/browser/extension compromise | May read source chats, DK/identity or plaintext |
| Unpublish or audience change | No retroactive confidentiality; previously distributed keys/data cannot be recalled |
| Traffic analysis | Public timestamps, repo/account identity, ciphertext sizes, file counts and update patterns remain observable |

## Hard boundaries

- A single key for a single group is deliberate. Do not introduce per-file/session keys, per-recipient identity, account system, ACL or additional HKDF.
- Fresh random nonce and durable global invocation count; enforce budget and single writer. Authenticated header and path. No fallback to classical-only age.
- Symmetric AEAD is not a digital signature. Since all readers know DK, their ciphertext is not distinguishable from publisher ciphertext without an additional authenticity mechanism. This is accepted for the trusted-group model; GitHub write permission remains separately controlled. Do not introduce a signing key as a mandatory requirement without user approval.
- AAD binds paths but does not stop rollback/replay at the same path. Local subscriber state may detect suspicious older revisions, not prove freshness to new readers. No general anti-rollback guarantee without a separate trusted freshness mechanism.
- HTTPS and a fragment do not protect against compromised executing code. No secret query strings, external requests, analytics, unsafe markup, or accidental session-content injection into agent instructions.
- The public archive can retain old ciphertext via Git commits and caches. unpublish is discovery removal. Exceptional manual fresh vault migration changes future access but cannot erase historical access.

## Operational controls

- Separate source, template and data repos; never use real secrets or conversations in CI. Generate synthetic test fixtures. Minimize GitHub token scope and store tokens locally with owner-only access; finite expiry encouraged when acceptable, no-expiry supported only if platform permits and user elects.
- Secret-free structured logs and error messages. Avoid secret CLI arguments, environment dumps, notifications persisted into chat history, browser persistence and crash reporting. Treat printed capability as sensitive.
- Default loopback/Unix socket, bearer token, least privilege, bounded input/queue/decompression/concurrency, path validation, lock and crash-safe state. No direct public Open WebUI access.
- Render all source content as untrusted, strict DOMPurify and CSP, no executable HTML, no remote images/scripts/fonts. Run real-browser tests and dependency audits.
- Warn publisher before sharing: tools or system prompt may contain credentials or personally identifying information within ordinary text that field whitelists cannot identify. Default system prompt off. Do not claim automatic secret redaction can guarantee safety.

## Capacity and reliability

Check current [GitHub Pages limits](https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits) at implementation and document observed limits. Plan for approximately 1 GB published site limit, monthly bandwidth soft limit and build-frequency constraints subject to current GitHub policy. Estimate live site bytes and Git history growth, warn before capacity limits, handle rate limiting, distinguish remote commit success from CDN deployment. No automatic splitting into multiple encryption keys or vaults.

## Review decisions relative to initial draft

1. Full 18-byte header in AAD, not only VSH1/version.
2. 128-bit ID means 32 hex characters.
3. Use compatible ancestry fingerprints and deterministic hash projection.
4. Durable outbox and nonce reservations; verify ambiguous GitHub writes.
5. Local socket/networking guide instead of assuming host.docker.internal reaches loopback.
6. unpublish as honest command name; revoke alias.
7. Trusted local viewer option; clearly document GitHub Pages active-code trust.
8. Validate actual current age/Open WebUI APIs and MSRV in CI.
9. Deployment template separate from source, and independent across GitHub accounts.
10. No claim of zero metadata, no guaranteed browser memory erasure, no guarantee against shared-key holders.

These are engineering corrections that preserve the user's original minimal-key, trusted-circle design. Any material scope change beyond them requires a documented proposal rather than a silent implementation decision.
