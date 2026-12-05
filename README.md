# VeilShare

Publish a selected Open WebUI conversation branch to an encrypted static archive. A click freezes the selected message and its ancestors. The browser viewer and the native subscriber can both open the same archive. Publishing does not use a text model.

A deployment is one vault for one trusted readership. Share links carry the vault identity in the URL fragment and grant access to the entire vault. Keep the capability link private. See [SECURITY.md](SECURITY.md) before sharing real conversations.

## Build

Use Rust 1.100 or later, Node.js 22.12 or later, and wasm-pack 0.14.

```sh
rustup target add wasm32-unknown-unknown
wasm-pack build crates/veilshare-wasm --target web --release \
  --out-dir ../../web/src/wasm --out-name veilshare_wasm --locked
npm --prefix web ci
npm --prefix web run build
cargo build --locked --release -p veilshare
```

The executable embeds the built viewer. Active vault credentials and state belong outside this checkout.

## Set up one deployment

1. Create a separate public GitHub repository and choose the branch for its Pages site.
2. Create a fine-grained PAT for that repository with Contents read and write. Enable GitHub Pages under the repository's Settings. For a custom domain, also grant Pages read so the publisher can verify the configured site.
3. Initialize the vault and start the local publisher.

   ```sh
   veilshare init --repo OWNER/ARCHIVE --url https://OWNER.github.io/ARCHIVE/
   veilshare install-service
   ```

4. Load [the Action](integrations/openwebui/veilshare_action.py) in Open WebUI and configure its publisher endpoint, local token and authorized publisher IDs. Import the token from the private `$XDG_CONFIG_HOME/veilshare/api-token` file, with `~/.config` as the default XDG config root. For a container, use an owner-only Unix socket directory shared with the container.
5. Click **Share (VeilShare)** under a synthetic assistant message. Copy the capability from the dialog and confirm that the viewer shows the selected branch.

A Git update can finish before the Pages deploy. Prefer a short-lived repo-scoped PAT, and check the repository's Pages deployment state when the viewer is stale. The persistent Linux user service requires a running user manager. To start it before login on systems that support lingering, arrange `loginctl enable-linger` for its owner.

## Sync and open locally

Save the hybrid age identity from the capability in an owner-only file. Pass the public archive address separately to keep the key out of shell history and process arguments.

```sh
veilshare sync --url https://OWNER.github.io/ARCHIVE/ --key-file ~/.config/veilshare/archive.age --out ./archive
veilshare local-viewer --out ./archive
```

Open the loopback URL printed by the viewer. The sync directory contains plaintext JSON and Markdown by default. Keep it out of shared directories and backups with untrusted readers.

## Operations

- `veilshare inspect` checks the private state without outputting credentials. Stop the publishing service briefly to obtain the writer lock.
- `veilshare unpublish SHARE_ID` removes the current manifest entry and ciphertext. It does not revoke copies or Git history.
- `veilshare upgrade-web` is an asset-only update. Stop the service to release the vault writer lock, run the matching new build, and start the service again.
- To disable publishing, turn off the Action then run `systemctl --user disable --now veilshare.service`. Preserve the vault state and scoped credential when maintaining a deployment.

The [specification index](docs/README.md) links to the wire format, data model, recovery procedure and release acceptance.

MIT OR Apache-2.0.
