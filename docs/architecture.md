# 01 · Architecture, workspace & repository contracts

[Specification index](./README.md)

## Scope and boundaries

VeilShare publishes user-selected, locally available Open WebUI conversation snapshots to a static GitHub Pages archive. It is neither a live chat server nor a multi-tenant collaboration platform. One deployment has one trusted readership and one vault. A capability grants read access to the entire vault, including old ciphertext obtainable from history. Do not add access-control machinery, LLM processing, or a hosted backend.

### Data flow

1. Open WebUI Action identifies the clicked message and exports only its root-to-leaf ancestry.
2. Authenticated local request enters the Rust daemon's serialized publish queue.
3. Daemon validates the snapshot, resolves lineage, normalizes content, compresses and encrypts the session and feed using the same DK, and atomically publishes them through the Git Data API.
4. GitHub Pages serves the versioned static viewer and encrypted data. The browser unwraps the DK once, decrypts the manifest, then loads selected sessions or bounded prefetches.
5. Native Rust subscribers use conditional HTTP requests and archive the decrypted JSON and Markdown locally.

## Source repository

```txt
veilshare/
├── Cargo.toml
├── Cargo.lock
├── LICENSE-MIT
├── LICENSE-APACHE
├── README.md
├── SECURITY.md
├── AGENTS.md
├── docs/
├── crates/
│   ├── veilshare-core/src/
│   │   ├── lib.rs
│   │   ├── crypto.rs
│   │   ├── wire.rs
│   │   ├── schema.rs
│   │   └── lineage.rs
│   ├── veilshare-wasm/src/lib.rs
│   └── veilshare/src/
│       ├── main.rs
│       ├── config.rs
│       ├── db.rs
│       ├── github.rs
│       ├── daemon.rs
│       ├── sync.rs
│       ├── service.rs
│       └── assets.rs
├── web/
│   ├── package.json
│   ├── vite.config.ts
│   ├── index.html
│   └── src/
│       ├── main.ts
│       ├── crypto/{vault.ts,pool.ts}
│       ├── parser/content.ts
│       └── ui/
├── integrations/openwebui/veilshare_action.py
├── tests/
└── .github/workflows/
```

- Rust 2024; original minimum Rust version target 1.87 or newer as required by dependencies. Declare and test an actual MSRV, rather than asserting 1.87 without testing. Use latest stable compatible releases, lockfiles and reproducible CI.
- `veilshare-core`: portable format, crypto, schemas, canonicalization, lineage. Separate WASM-compatible dependency features from native networking/database code.
- `veilshare-wasm`: minimal wasm-bindgen bridge for age PQ key unwrapping. No browser-facing networking or redundant symmetric cipher.
- `veilshare`: clap CLI and axum daemon, Tokio, SQLite (rusqlite or sqlx), GitHub client, sync, service installation, embedded web assets.
- Frontend: TypeScript/Vite, Markdown renderer, highlight.js, KaTeX, DOMPurify, native Web Crypto and DecompressionStream. Keep dependencies minimal and assets self-contained.
- Python Action: Open WebUI's installed APIs/Pydantic plus Python standard library; no separate pip installation. Verify supported Open WebUI versions.

## Published deployment layout

```txt
deployment-repo/
├── .nojekyll
├── index.html
├── assets/
│   ├── ... hashed JS/CSS/fonts
│   └── ... WASM
└── data/
    ├── vault.key.age
    ├── feed.json.enc
    └── sessions/
        └── <32-lowercase-hex-share-id>.enc
```

The actual deployment repo can live under any GitHub account. Do not hard-code development ownership, repository name, Pages project path or a single domain. Use relative asset/data URLs under the configured base path; support normal project Pages and explicitly configured custom domains.

## Deployment template

Create the optional public `RyderFreeman4Logos/veilshare-template` only after a functioning viewer exists. Mark it as a GitHub template. Build the template from release artifacts; no source build needed in a deployment repo. Include viewer assets, .nojekyll, README with Pages setup and a version marker, but no live data, test secrets, wrapped DK or pre-generated identity. Source releases should contain the same assets embedded in the CLI. A user can initialize a blank repo without the template.

## Constraints and defaults

- One public development repository, one optional template, independent deployment repositories.
- CLI commands: init, serve, sync, inspect, unpublish (revoke alias), install-service, upgrade-web; optional trusted local viewer as described in page 05.
- One publishing writer per vault in v1. Multiple subscribers allowed. No direct client-side writes, per-recipient keys, automated message publication or external analytics.
- Explicit configuration for branch, base URL, local transport and archive limits.
- References to verify at implementation: [Rust edition guide](https://doc.rust-lang.org/edition-guide/), [age crate documentation](https://docs.rs/age/latest/age/), [Open WebUI documentation](https://docs.openwebui.com/), [GitHub Pages documentation](https://docs.github.com/en/pages).
