# 03 · Data schemas, normalization & snapshot lineage

[Specification index](./README.md)

## Schema rules

Use serde typed models, schema_version:1 and deterministic serialization. Preserve information that is actually present in the selected Open WebUI branch, including reasoning, tool calls/results, source metadata and usage. Never synthesize missing reasoning or invoke an LLM. Preserve raw source content as a fallback after explicit privacy filtering; don't duplicate huge fields unnecessarily. Unknown extensions can be retained in a bounded, documented extension field; schema migration must be explicit.

All share IDs are 128 random bits serialized as 32 lowercase hex characters. The original 16-character examples were inconsistent with 128-bit IDs and are superseded. UTC RFC3339 timestamps for archive metadata; message timestamps normalized/documented as epoch seconds where present.

### FeedManifest example (decrypted)

```json
{
  "schema_version": 1,
  "generated_at": "2026-12-05T06:00:00Z",
  "sessions": [{
    "share_id": "9f8a2c1d7e04a1b2a86d98f2807712cd",
    "title": "Example research conversation",
    "revision": 2,
    "created_at": "2026-12-05T05:10:00Z",
    "updated_at": "2026-12-05T05:58:12Z",
    "turn_count": 10,
    "models": ["example-model"],
    "content_sha256": "<64 hex characters>",
    "blob_path": "data/sessions/9f8a2c1d7e04a1b2a86d98f2807712cd.enc",
    "blob_size_bytes": 18420,
    "forked_from": null,
    "has_reasoning": true,
    "has_tool_calls": true
  }]
}
```

### SessionSnapshot example (decrypted)

```json
{
  "schema_version": 1,
  "share_id": "9f8a2c1d7e04a1b2a86d98f2807712cd",
  "revision": 2,
  "title": "Example research conversation",
  "forked_from": null,
  "exported_at": "2026-12-05T05:58:12Z",
  "source_leaf_message_id": "msg-2",
  "system_prompt": null,
  "messages": [
    {"id":"msg-1","parent_id":null,"role":"user","timestamp":1764914100,"content":"Question","attachments_meta":[]},
    {
      "id":"msg-2","parent_id":"msg-1","role":"assistant",
      "model":"example-model","timestamp":1764914145,"content":"Answer",
      "reasoning":[{"summary":"Thought for 12 seconds","text":"Source-provided reasoning"}],
      "tool_calls":[{"id":"call_1","name":"example_tool","arguments":"{}","result":"Example","status":"done"}],
      "sources":[],
      "usage":{"prompt_tokens":1200,"completion_tokens":850}
    }
  ]
}
```

The schema must distinguish missing fields from empty values where useful. Optional raw content and structured reasoning/tool-call fields need clear precedence and deduplication. Include attachment metadata only in v1, not local file contents; strip email/avatar/internal paths and authentication fields. System prompt opt-in, default false. A share can contain secrets inside ordinary text/tool output; users must inspect it and be warned that the entire audience can read it.

## Canonical content hash

Define a single canonical semantic projection for title, selected messages, source leaf ID, opted-in system prompt and exported semantic fields. Stable JSON ordering, explicit number/string normalization, byte encoding and version. Exclude publication-only fields (share_id, revision, exported_at and generated_at) so an identical re-share is idempotent. Use SHA-256 of the canonical bytes as content_sha256. Rust producer, native sync and browser verifier must compute the same hash. Specify turn_count consistently (recommend exported message count; document if different). Validate manifest entry, path/ID, revision, hash and ciphertext size against retrieved snapshot; do not accept inconsistent CDN responses.

## Local lineage state

```sql
CREATE TABLE shares (
  share_id TEXT PRIMARY KEY,
  chat_id TEXT NOT NULL,
  title TEXT NOT NULL,
  leaf_message_id TEXT NOT NULL,
  ancestor_ids_json TEXT NOT NULL,
  revision INTEGER NOT NULL,
  content_sha256 TEXT NOT NULL,
  forked_from TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_shares_chat_id ON shares(chat_id);
```

This is the original minimum schema. Extend it with stable prefix/message fingerprints, durable pending transactions and nonce budget records. A pure lineage function consumes validated ordered root-to-leaf snapshots and existing active shares; it returns a deterministic decision, leaving ID generation and I/O to callers.

## Decision algorithm

1. Validate the ancestry: one root, each message parent equals the preceding ID, no cycles or duplicates, selected leaf equals last ID. Reject incomplete paths.
2. Explicit force_new bypasses same-link reuse and creates an independent share.
3. Exact match: same chat, same leaf and compatible path. If semantic hash is identical, return unchanged and do not commit. If only title/metadata or legitimate same-leaf content changes, increment revision on same share. If existing ancestry has actually diverged, treat as branch instead of destructive update.
4. Linear continuation: select the deepest active existing share whose previous path is a compatible prefix of new ancestry, including matching prefix fingerprints where messages can be edited in place. Reuse its ID and increment revision. Use deterministic tie-breaking; never update an unrelated branch merely because an ID appears somewhere in its path.
5. Otherwise mint new 128-bit ID and revision 1. New chat ID always starts an independent share, even if cloned. Clicking an earlier ancestor must not truncate an existing descendant share; it can reuse only an already independent exact snapshot.
6. Record optional forked_from from explicit trusted clone metadata or nearest verified common prefix. If uncertain, use null. Lineage is encrypted and informational, not authorization. Never merge or mutate parent shares as a side effect.

The user's explicit sharing event is the only publish trigger. Continuing or editing an unshared chat does not change the archive. A linear explicit re-share updates the published snapshot; an older ciphertext may remain in Git history.

## Required test matrix

- Initial share, duplicate click, title-only edit, same-leaf update, explicit force_new, linear update, several overlapping independent shares, earlier-message click, edit/regenerate sibling, in-place ancestor edit with reused IDs, cloned chat with/without source IDs, missing parent, cycle, duplicate message ID, revoked entry.
- Stable canonical hash across process restart, reordered map keys, and serialization roundtrip.
- Ensure branch snapshots exclude sibling paths and future messages; test using realistic redacted Open WebUI fixtures.
- Tests must show original share remains unchanged when an independent fork is published.
