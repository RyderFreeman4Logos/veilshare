# 05 · Open WebUI Action & static human viewer

[Specification index](./README.md)

## Open WebUI integration

File integrations/openwebui/veilshare_action.py. Goal: ultra-thin Action Function. Use Python standard library (urllib.request, json, asyncio) and Open WebUI's installed Pydantic and Chats APIs; no separately installed Python packages.

### Configuration (Valves)

- daemon_url: str = "[http://127.0.0.1:18421](http://127.0.0.1:18421)"
- local_api_token: str = ""
- include_system_prompt: bool = False
- Optional documented local Unix socket transport when supported.

### Execution

1. Share (VeilShare) icon under a specific assistant message. Capture the actual clicked message ID and chat ID, not simply the latest message.
2. Verify current supported Action contract against [official Open WebUI docs](https://docs.openwebui.com/) and stable source. Use body\["chat_id"\] and body\["id"\] when provided; do not assume **metadata** is accepted. Use async action and offload blocking urllib calls so one share does not block the event loop.
3. Validate user access to that chat. Load full stored chat via the supported Chats model method (original proposal: Chats.get_chat_by_id(chat_id)), not truncated body\["messages"\].
4. Traverse history.messages mapping using parentId from clicked target to root; guard cycle/missing parent; reverse. Reject invalid or still-incomplete selected snapshots rather than silently exporting the wrong branch.
5. Whitelist exportable fields, preserve available raw content and structured reasoning/tools/sources/usage. Explicit opt-in to system prompt. No local email, avatar base64, file paths, auth or hidden settings. Treat embedded tool result data as potentially sensitive. No model inference, automatic publishing, or retrieving private internal reasoning not actually stored.
6. POST an authenticated local request with a finite timeout. Present the URL in a private dialog with a Copy link button. Send operation status, revision and count in a separate notification. Keep the capability out of chat content, debug logs and future model context.
7. For Docker, document loopback vs bridge vs host network and the supported local transport. Provide example compose/volume configuration tested against actual supported releases.

## Static viewer

TypeScript/Vite, self-contained build with relative paths. No external JavaScript, stylesheets, fonts, trackers, analytics, images, or automatic external navigation. Embed KaTeX fonts and highlighting assets. Prefer loading the manifest first, then selected session; bounded prefetch optional.

### Capability URL

```txt
https://<owner>.github.io/<repo>/#key=<AGE-PQ-IDENTITY>
https://<owner>.github.io/<repo>/#s=<share_id>&key=<AGE-PQ-IDENTITY>
```

Parse and validate fragment locally. Never put the secret in query, path, request headers, analytics, console output, storage or error reports. The fragment is not transmitted in normal HTTP requests, but the executing page can read it. A share link grants the full archive, not only the highlighted session. Reject duplicate or malformed parameters. Keep navigation working without accidentally transferring the key. Do not persist secrets in localStorage/sessionStorage by default. Explain browser history and clipboard leakage; consider an explicit safe mode that removes the key from the visible fragment after import, rather than silently changing the shareable URL behavior.

### Decryption

Fetch data/vault.key.age once; unwrap using minimal Rust WASM and import the resulting 32 bytes once into native crypto.subtle as non-extractable AES-GCM decrypt key. Bounded promise pool default min(navigator.hardwareConcurrency \|\| 4, 8), configurable and capped by memory. Use header/AAD specification from page 02 and native gzip decompression with byte limits. Check manifest and session integrity as on page 03. Validate all paths; no arbitrary network fetches from decrypted metadata.

### Rendering

- Dark/light themes, responsive sidebar with title/model search, sort by updated date, selectable session, fork badge linking to visible parent when present.
- Chat bubbles by role; Markdown, code highlighting, KaTeX (trust disabled), collapsible reasoning blocks and tool cards with safely formatted arguments/results. Keep raw JSON export and copy-as-Markdown. Provide loading, malformed-key, bad-tag, stale-manifest and capacity error states.
- Parse structured reasoning_content, tool_calls and sources first; support legacy embedded details type=reasoning / type=tool_calls and think blocks as inert data. Parse without executing markup; preserve raw fallback and avoid double-rendering. No dynamic code execution or rendering live HTML from tools.
- Show collapsible reasoning and tool calls above the reply. Copy and export require a user click. Copy link is available on a conversation opened with a visible capability fragment. Hide key in URL also removes the Copy link button. External hyperlinks must not carry fragments or a referrer. Keep external images inert.

### CSP and sanitization

Use earliest feasible meta tags: no-referrer, robots noindex/nofollow (advisory, not access control), restrictive CSP. Proposed policy (validate browser support):

```txt
default-src 'self'; script-src 'self' 'wasm-unsafe-eval';
style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:;
connect-src 'self'; font-src 'self'; object-src 'none';
base-uri 'none'; form-action 'none'; worker-src 'self';
```

Tighten further where compatible. A meta CSP cannot enforce all response-header-only directives and cannot protect against a malicious server that replaces it. Use DOMPurify strict allowlist for rendered HTML, deny script/iframe/object/embed/form, event handlers, unsafe URI schemes, SVG/MathML unless explicitly tested safe, srcset and active content. Use textContent for raw data. Sanitize final HTML after Markdown/KaTeX/highlighter transforms. Test DOM clobbering, malicious links, CSS/remote resource loads, malformed HTML and XSS payloads in reasoning/tool outputs.

## Trusted local viewer (review addition)

GitHub Pages is convenient but can serve modified executable code. Supply a trusted offline/local viewer based on the same bundled release assets. Recommended implementation: render from the decrypted local sync archive, served only over loopback by the trusted binary; no need to enter the PQ identity into a remotely hosted webpage. Authenticate local access appropriately, isolate local origin, and do not fetch remote UI code. Document how users verify a release and run this mode. This is optional for readers, not an additional key or hosted backend.

## Acceptance

Real-browser interoperability, zero third-party network requests during load/render, no secret in HTTP requests, malicious model output inert, correct session deep links, same key imported once, fork navigation, all exports retain source-provided reasoning and tool results subject to explicit filtering. Test at a non-root Pages path and on desktop/mobile browsers.
