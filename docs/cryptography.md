# 02 · Cryptography & VSH1 wire format

[Specification index](./README.md)

## Immutable design decision

Use exactly one hybrid age post-quantum identity/recipient pair and one uniformly random 32-byte DK per vault deployment. All feed/session ciphertext is directly encrypted with AES-256-GCM under the DK; no per-file or per-session keys or application-level HKDF. The internal derivation and encryption of the age standard itself are not prohibited. Access to the vault is intentionally all-or-nothing.

## Vault initialization and envelope

- Generate the age PQ identity/recipient via the audited upstream Rust age library. Original target age 0.13 with hybrid ML-KEM-768 + X25519 (mlkem768x25519); verify the precise stable API, recipient stanza, WASM support, identity serialization and age-inspect tooling against the installed upstream release. Fail closed; do not silently fall back to classical-only X25519 or invent a custom KEM.
- Generate DK using the OS CSPRNG. Store the identity and publisher credentials locally with owner-only permissions. Prefer loading DK by unwrapping the local copy of the envelope, rather than duplicating plaintext DK on disk. Keep DK in memory, zeroize best-effort.
- Encrypt the small versioned JSON payload using the one hybrid recipient and publish it as data/vault.key.age. The file is immutable during normal publishes and UI upgrades.

```json
{"v":1,"alg":"AES-256-GCM","dk_b64":"<unpadded base64url of 32 bytes>","created_at":"2026-12-05T00:00:00Z"}
```

Validate the version, algorithm, recipient policy and decoded DK length. Reject malformed inputs, wrong identity and unsupported algorithms. Test with the upstream age CLI and inspect utility if supported. Never print the real envelope plaintext or identity in diagnostics.

## VSH1 binary blob

UTF-8 JSON -> gzip (default compression level 9; benchmark cost if necessary) -> AES-256-GCM. Uncompressed flag supported if specified. A fresh OS CSPRNG 96-bit nonce for every encryption invocation. AES tag is 128 bits. Wire format:

| Offset | Length | Meaning |
| --- | --- | --- |
| 0 | 4 | ASCII VSH1 |
| 4 | 1 | format version 0x01 |
| 5 | 1 | compression: 0x01 gzip / 0x00 none |
| 6 | 12 | nonce |
| 18 | variable | ciphertext followed by 16-byte authentication tag |

**Review correction:** authenticate the full serialized 18-byte header and canonical repo path, not just the magic/version and path. Since no v1 release exists, adopt this now as the canonical VSH1 contract.

```txt
header = b"VSH1" || 0x01 || compression_flag || nonce[12]
AAD = header || UTF8(canonical_repo_path)
blob = header || AES_256_GCM_SEAL(DK, nonce, plaintext, AAD)
```

A fixed-size header removes concatenation ambiguity. Paths are exact case-sensitive ASCII repository-relative names, without leading slash, URL percent-encoding, dot segments or platform-specific separators. Allow only data/feed.json.enc or data/sessions/\[0-9a-f\]{32}.enc for data blobs. Never bind AAD to the repository owner's name or public URL; that would prevent migration across accounts. Reject unknown versions, flags, truncated ciphertext, invalid lengths and failed tags. Verify the tag before decompression. Enforce bounded compressed input, decompressed byte count, message count, nesting and string sizes.

## Nonce budget and crash safety

- Random nonce collision approximation for n invocations: n(n-1)/2\^97. NIST SP 800-38D random-IV construction uses a total per-key bound of 2\^32 invocations across all instances. This is an upper bound, not a target or proof of absolute collision freedom.
- Track actual encryption attempts durably in SQLite, including feed, sessions, failed operations and regenerated ciphertext. Reserve each invocation before encryption; skipped reservations are acceptable. Use a conservative configurable warning/stop threshold below the standard bound; document chosen defaults and rationale. Do not reset the counter on restart, config reload or ordinary upgrade.
- Retransmit existing identical ciphertext on transport retry where appropriate; fresh encryption always requires a fresh nonce and reservation. No deterministic nonce based on share ID or revision. Treat restore of stale state or a second writer as unsafe; fail closed if the budget cannot be reconciled and document explicit recovery/new-vault migration.
- The key pair and DK persist across normal updates. Rotation/re-encryption is a manual exceptional migration, not mandatory for normal use; old history remains readable to old key holders.

## Browser and native interoperability

`unwrap_vault_key(identity: string, envelope: bytes) -> bytes[32]` via wasm-bindgen. Use a native Rust equivalent in sync. Import DK once into Web Crypto as non-extractable, decrypt-only AES-GCM CryptoKey, then overwrite accessible raw byte buffers best-effort. Do not claim guaranteed erasure of browser/JS/WASM copies. Pass iv, additionalData and tagLength:128 explicitly. Browser decompression uses DecompressionStream with an enforced output budget.

## Test requirements

- Cross-runtime known-answer vectors with synthetic fixed test key/nonce only. Rust encrypt -> browser Web Crypto decrypt; native Rust decrypt -> equivalent plaintext.
- Real randomized age PQ envelope -> Rust and WASM unwrap same DK; upstream age-inspect or equivalent verified stanza check.
- Wrong key, tampered header/tag, path swap, truncated blob, unsupported flag, oversized gzip and invalid JSON must fail without exposing partial plaintext.
- Test durable nonce reservations, cancellation, retries, process restart and budget exhaustion.
- Document the exact supported formats and test vectors in docs/wire-format.md; no wire format changes after release without versioning.

References: [NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final), [age Rust documentation](https://docs.rs/age/latest/age/), [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API). Recheck current standards and upstream compatibility before implementation.
