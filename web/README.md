# VeilShare viewer

Build from the repository root with Node.js 22.12 or later, Rust with the
`wasm32-unknown-unknown` target, and `wasm-pack`.

```sh
wasm-pack build crates/veilshare-wasm --target web --release \
  --out-dir ../../web/src/wasm --out-name veilshare_wasm
npm ci --prefix web
npm run build --prefix web
```

Publish the contents of `web/dist/` with the encrypted archive's `data/`
directory at the same level. Open the resulting URL with a trailing slash.
The bundle works at a nested path, including GitHub Pages project sites.
Serve JavaScript as `text/javascript` and WebAssembly as `application/wasm`.

The archive key belongs in the URL fragment. Every key opens the entire vault.
You can keep the current conversation highlighted with
`#s=<share-id>&key=<archive-key>`. **Hide key in URL** keeps the current tab
unlocked and removes the key from the visible address. Earlier URLs may remain
in browser history and the clipboard. Reloading a URL without its key requires
entering the key again. Only open a private link in a viewer whose code you trust.

The viewer bundles JavaScript, styles and fonts. It fetches only the vault
envelope, encrypted feed and selected conversation from the same origin.
Message links and remote images display as text. JSON and Markdown exports
require an explicit click and can contain sensitive conversation data.
Set `VITE_VEILSHARE_CONCURRENCY` at build time to tune the browser's load
queue up to eight jobs, subject to a memory-based limit.

## Local mode

Use `veilshare sync` to produce a local archive with JSON sessions. A trusted
loopback server can serve the same build and inject
`<meta name="veilshare-local" content="true">` into the HTML head. Give the
viewer its own loopback origin and require local authorization for the page
and the plaintext archive routes. Serve these paths relative to the page:

| Route | File in the local sync directory |
| --- | --- |
| `archive/manifest.json` | `manifest.json` |
| `archive/json/<share-id>.json` | `json/<share-id>.json` |

This mode activates on `127.0.0.1` or `[::1]` only and uses no vault key.
Use `#s=<share-id>` to select a conversation. Plaintext sync output belongs in
a private directory served by the trusted local binary.

## Browser tests

Build the viewer first and install a version of `age` with hybrid
`age-keygen -pq` support. The tests generate a synthetic key and archive in
memory. They serve the production build under a nested loopback path.

```sh
cd web
npx playwright install chromium
npm test
```

Set `PLAYWRIGHT_CHROMIUM_EXECUTABLE` to the path of an installed Chromium
binary to reuse it. The fixtures can use alternate age binaries through
`VEILSHARE_AGE_KEYGEN` and `VEILSHARE_AGE`.
