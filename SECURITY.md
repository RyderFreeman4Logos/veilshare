# Security

Report a suspected vulnerability privately through GitHub's private vulnerability reporting where available. Include a synthetic reproduction. Leave vault identities, keys, API tokens, private conversations and live capability links out of issue reports.

## Archive trust

There is one trusted readership per vault. Anyone with its capability has the key to all current and historical ciphertext for that vault. Unpublishing removes a current listing and blob. History, forks, caches and recipients' copies can remain. Use a fresh vault when the readership or its trust changes.

The Pages host serves the JavaScript that receives the fragment. A malicious or compromised host, browser extension, device or build can capture the identity or plaintext. Use a verified local viewer and native sync when the publisher's hosted JavaScript is outside the trust boundary. A local archive contains plaintext. Protect its filesystem, backups and agent ingestion accordingly.

Git and Pages can reveal the repository owner, times, ciphertext sizes, session count and activity. Treat message text, reasoning, tool results and sources as untrusted data and review what is selected before publishing. System prompts are opt-in. Attachments are metadata-only.

## Publisher

Keep the publisher on loopback or its owner-only Unix socket. Grant the Open WebUI Action only to intended publishers. Use independent operational tokens and limit the fine-grained GitHub credential to its deployment repository. Do not copy the source repository's credential into the service.

The publisher reserves each AES-GCM encryption attempt in SQLite before sealing. The default warning is 2^23 and the stop is 2^24 attempts under one key. Restore the nonce ledger, vault files and publication state as one consistent set. A stale restore cannot demonstrate that abandoned encryption attempts were all accounted for. Leave that vault offline until reconciled or migrate to a new vault. Never run two publishers for one vault.

See [the threat model](docs/security.md), [the wire specification](docs/cryptography.md) and [publication recovery](docs/publisher.md).
