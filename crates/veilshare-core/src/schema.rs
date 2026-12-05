//! VeilShare v1 feed, snapshot, and local ingestion schemas.

use std::{borrow::Cow, collections::BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub const SCHEMA_VERSION: u8 = 1;
pub const MAX_MESSAGES: usize = 4_096;
pub const MAX_SESSIONS: usize = 10_000;
pub const MAX_PAYLOAD_BYTES: usize = crate::wire::MAX_PLAINTEXT_BYTES;

const MAX_FIELD_BYTES: usize = 2 * 1024 * 1024;
const MAX_TITLE_BYTES: usize = 2_048;
const MAX_ID_BYTES: usize = 256;
const MAX_METADATA_ITEMS: usize = 128;
const MAX_METADATA_DEPTH: usize = 16;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const MAX_TIMESTAMP: i64 = 253_402_300_799;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SchemaError(pub(crate) &'static str);

impl std::fmt::Display for SchemaError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(self.0)
    }
}
impl std::error::Error for SchemaError {}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareRequest {
    pub chat_id: String,
    pub leaf_message_id: String,
    pub ordered_messages: Vec<Message>,
    pub title: String,
    pub system_prompt: Option<String>,
    pub clone_source_chat_id: Option<String>,
    #[serde(default)]
    pub mode: ShareMode,
    #[serde(default)]
    pub force_new: bool,
}

#[derive(Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareMode {
    #[default]
    #[serde(alias = "default")]
    Normal,
    ForceNew,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSnapshot {
    pub schema_version: u8,
    pub share_id: String,
    pub revision: u32,
    pub title: String,
    pub forked_from: Option<String>,
    pub exported_at: String,
    pub source_leaf_message_id: String,
    pub system_prompt: Option<String>,
    pub messages: Vec<Message>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub id: String,
    pub parent_id: Option<String>,
    pub role: Role,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_content: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasoning: Vec<Reasoning>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<Source>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments_meta: Vec<AttachmentMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Usage>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reasoning {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCall {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arguments: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completion_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cached_tokens: Option<u64>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedManifest {
    pub schema_version: u8,
    pub generated_at: String,
    pub sessions: Vec<FeedEntry>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedEntry {
    pub share_id: String,
    pub title: String,
    pub revision: u32,
    pub created_at: String,
    pub updated_at: String,
    pub turn_count: usize,
    pub models: Vec<String>,
    pub content_sha256: String,
    pub blob_path: String,
    pub blob_size_bytes: u64,
    pub forked_from: Option<String>,
    pub has_reasoning: bool,
    pub has_tool_calls: bool,
}

impl ShareRequest {
    pub fn validate(&self) -> Result<(), SchemaError> {
        identifier(&self.chat_id)?;
        if let Some(source_chat) = &self.clone_source_chat_id {
            identifier(source_chat)?;
        }
        validate_content(
            &self.title,
            &self.leaf_message_id,
            self.system_prompt.as_deref(),
            &self.ordered_messages,
        )
    }

    pub fn is_force_new(&self) -> bool {
        self.force_new || self.mode == ShareMode::ForceNew
    }

    pub fn content_sha256(&self) -> Result<String, SchemaError> {
        self.validate()?;
        content_sha256(
            &self.title,
            &self.leaf_message_id,
            self.system_prompt.as_deref(),
            &self.ordered_messages,
        )
    }

    pub fn into_snapshot(
        self,
        share_id: String,
        revision: u32,
        forked_from: Option<String>,
        exported_at: String,
    ) -> SessionSnapshot {
        let mut messages = self.ordered_messages;
        for message in &mut messages {
            message.remove_duplicate_raw();
        }
        SessionSnapshot {
            schema_version: SCHEMA_VERSION,
            share_id,
            revision,
            title: self.title,
            forked_from,
            exported_at,
            source_leaf_message_id: self.leaf_message_id,
            system_prompt: self.system_prompt,
            messages,
        }
    }
}

impl SessionSnapshot {
    pub fn validate(&self) -> Result<(), SchemaError> {
        validate_version(self.schema_version)?;
        validate_publication(&self.share_id, self.revision, self.forked_from.as_deref())?;
        utc_timestamp(&self.exported_at)?;
        if self.messages.iter().any(Message::has_duplicate_raw) {
            return Err(SchemaError("duplicate raw content in published snapshot"));
        }
        validate_content(
            &self.title,
            &self.source_leaf_message_id,
            self.system_prompt.as_deref(),
            &self.messages,
        )
    }

    pub fn content_sha256(&self) -> Result<String, SchemaError> {
        self.validate()?;
        content_sha256(
            &self.title,
            &self.source_leaf_message_id,
            self.system_prompt.as_deref(),
            &self.messages,
        )
    }
}

impl Message {
    pub fn fingerprint(&self) -> Result<String, SchemaError> {
        digest(&self.normalized())
    }

    fn has_duplicate_raw(&self) -> bool {
        self.raw_content.as_deref() == Some(self.content.as_str())
    }

    fn remove_duplicate_raw(&mut self) {
        if self.has_duplicate_raw() {
            self.raw_content = None;
        }
    }

    fn normalized(&self) -> Cow<'_, Self> {
        if self.has_duplicate_raw() {
            let mut message = self.clone();
            message.remove_duplicate_raw();
            Cow::Owned(message)
        } else {
            Cow::Borrowed(self)
        }
    }

    fn validate(&self) -> Result<(), SchemaError> {
        identifier(&self.id)?;
        bounded(&self.content, MAX_FIELD_BYTES)?;
        optional_string(self.raw_content.as_deref(), MAX_FIELD_BYTES)?;
        optional_string(self.model.as_deref(), MAX_ID_BYTES)?;
        if self
            .timestamp
            .is_some_and(|value| !(-62_135_596_800..=MAX_TIMESTAMP).contains(&value))
        {
            return Err(SchemaError("message timestamp is out of range"));
        }
        for length in [
            self.reasoning.len(),
            self.tool_calls.len(),
            self.sources.len(),
            self.attachments_meta.len(),
        ] {
            if length > MAX_METADATA_ITEMS {
                return Err(SchemaError("too many message metadata entries"));
            }
        }
        for reasoning in &self.reasoning {
            optional_string(reasoning.summary.as_deref(), MAX_TITLE_BYTES)?;
            optional_string(reasoning.text.as_deref(), MAX_FIELD_BYTES)?;
            if reasoning.summary.is_none() && reasoning.text.is_none() {
                return Err(SchemaError("reasoning entry is empty"));
            }
        }
        for call in &self.tool_calls {
            identifier(&call.name)?;
            optional_string(call.id.as_deref(), MAX_ID_BYTES)?;
            optional_string(call.status.as_deref(), MAX_ID_BYTES)?;
            for value in [&call.arguments, &call.result].into_iter().flatten() {
                validate_tool_value(value, 0)?;
            }
        }
        for source in &self.sources {
            optional_string(source.id.as_deref(), MAX_ID_BYTES)?;
            optional_string(source.title.as_deref(), MAX_TITLE_BYTES)?;
            optional_string(source.text.as_deref(), MAX_FIELD_BYTES)?;
            if let Some(url) = &source.url {
                bounded(url, 8_192)?;
                let destination = url
                    .strip_prefix("https://")
                    .or_else(|| url.strip_prefix("http://"));
                if destination.is_none_or(str::is_empty)
                    || url.chars().any(char::is_whitespace)
                    || url.chars().any(char::is_control)
                {
                    return Err(SchemaError("source URL must be HTTP or HTTPS"));
                }
            }
        }
        for attachment in &self.attachments_meta {
            optional_string(attachment.id.as_deref(), MAX_ID_BYTES)?;
            optional_string(attachment.mime_type.as_deref(), MAX_ID_BYTES)?;
            optional_string(attachment.name.as_deref(), MAX_TITLE_BYTES)?;
            if attachment
                .name
                .as_deref()
                .is_some_and(|name| name.contains(['/', '\\']))
            {
                return Err(SchemaError("attachment name contains a path separator"));
            }
            safe_size(attachment.size_bytes)?;
        }
        if let Some(usage) = &self.usage {
            for value in [
                usage.prompt_tokens,
                usage.completion_tokens,
                usage.total_tokens,
                usage.reasoning_tokens,
                usage.cached_tokens,
            ] {
                safe_size(value)?;
            }
        }
        Ok(())
    }
}

impl FeedManifest {
    pub fn new(generated_at: String) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            generated_at,
            sessions: Vec::new(),
        }
    }

    pub fn validate(&self) -> Result<(), SchemaError> {
        validate_version(self.schema_version)?;
        let generated = utc_timestamp(&self.generated_at)?;
        if self.sessions.len() > MAX_SESSIONS {
            return Err(SchemaError("too many manifest entries"));
        }
        let mut ids = BTreeSet::new();
        for entry in &self.sessions {
            entry.validate()?;
            if !ids.insert(&entry.share_id) {
                return Err(SchemaError("duplicate manifest share ID"));
            }
            if utc_timestamp(&entry.updated_at)? > generated {
                return Err(SchemaError("manifest predates a session update"));
            }
        }
        Ok(())
    }
}

impl FeedEntry {
    pub fn from_snapshot(
        snapshot: &SessionSnapshot,
        created_at: String,
        blob_size_bytes: u64,
    ) -> Result<Self, SchemaError> {
        let entry = Self {
            share_id: snapshot.share_id.clone(),
            title: snapshot.title.clone(),
            revision: snapshot.revision,
            created_at,
            updated_at: snapshot.exported_at.clone(),
            turn_count: snapshot.messages.len(),
            models: snapshot_models(snapshot),
            content_sha256: snapshot.content_sha256()?,
            blob_path: session_path(&snapshot.share_id)?,
            blob_size_bytes,
            forked_from: snapshot.forked_from.clone(),
            has_reasoning: snapshot
                .messages
                .iter()
                .any(|message| !message.reasoning.is_empty()),
            has_tool_calls: snapshot
                .messages
                .iter()
                .any(|message| !message.tool_calls.is_empty()),
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), SchemaError> {
        validate_publication(&self.share_id, self.revision, self.forked_from.as_deref())?;
        bounded(&self.title, MAX_TITLE_BYTES)?;
        if utc_timestamp(&self.created_at)? > utc_timestamp(&self.updated_at)? {
            return Err(SchemaError("manifest update predates creation"));
        }
        if !(1..=MAX_MESSAGES).contains(&self.turn_count)
            || self.models.len() > self.turn_count
            || self.models.windows(2).any(|models| {
                models[0]
                    .encode_utf16()
                    .cmp(models[1].encode_utf16())
                    .is_ge()
            })
            || !is_lower_hex(&self.content_sha256, 64)
            || self.blob_path != session_path(&self.share_id)?
            || !(34..=crate::wire::MAX_BLOB_BYTES as u64).contains(&self.blob_size_bytes)
        {
            return Err(SchemaError("invalid session manifest entry"));
        }
        for model in &self.models {
            bounded(model, MAX_ID_BYTES)?;
        }
        Ok(())
    }

    pub fn verify_snapshot(
        &self,
        snapshot: &SessionSnapshot,
        ciphertext_size: u64,
    ) -> Result<(), SchemaError> {
        self.validate()?;
        let expected = Self::from_snapshot(snapshot, self.created_at.clone(), ciphertext_size)?;
        if self != &expected {
            return Err(SchemaError("session does not match manifest"));
        }
        Ok(())
    }
}

pub fn valid_share_id(value: &str) -> bool {
    is_lower_hex(value, 32)
}

pub fn session_path(share_id: &str) -> Result<String, SchemaError> {
    if !valid_share_id(share_id) {
        return Err(SchemaError("invalid share ID"));
    }
    Ok(format!("data/sessions/{share_id}.enc"))
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_version(version: u8) -> Result<(), SchemaError> {
    if version != SCHEMA_VERSION {
        return Err(SchemaError("unsupported schema version"));
    }
    Ok(())
}

fn validate_publication(
    share_id: &str,
    revision: u32,
    parent: Option<&str>,
) -> Result<(), SchemaError> {
    if !valid_share_id(share_id)
        || revision == 0
        || parent.is_some_and(|id| !valid_share_id(id) || id == share_id)
    {
        return Err(SchemaError("invalid publication metadata"));
    }
    Ok(())
}

fn bounded(value: &str, limit: usize) -> Result<(), SchemaError> {
    if value.len() > limit {
        return Err(SchemaError("text field exceeds byte limit"));
    }
    Ok(())
}

fn optional_string(value: Option<&str>, limit: usize) -> Result<(), SchemaError> {
    if let Some(value) = value {
        bounded(value, limit)?;
    }
    Ok(())
}

fn identifier(value: &str) -> Result<(), SchemaError> {
    if value.is_empty() || value.len() > MAX_ID_BYTES || value.chars().any(char::is_control) {
        return Err(SchemaError("invalid source identifier"));
    }
    Ok(())
}

fn safe_size(value: Option<u64>) -> Result<(), SchemaError> {
    if value.is_some_and(|number| number > MAX_SAFE_INTEGER) {
        return Err(SchemaError("integer exceeds I-JSON range"));
    }
    Ok(())
}

fn utc_timestamp(value: &str) -> Result<OffsetDateTime, SchemaError> {
    if value.len() > 35 || !value.ends_with('Z') {
        return Err(SchemaError("archive timestamp must use UTC RFC3339"));
    }
    OffsetDateTime::parse(value, &Rfc3339).map_err(|_| SchemaError("invalid archive timestamp"))
}

fn validate_tool_value(value: &Value, depth: usize) -> Result<(), SchemaError> {
    if depth > MAX_METADATA_DEPTH {
        return Err(SchemaError("tool metadata exceeds nesting limit"));
    }
    match value {
        Value::String(value) => bounded(value, MAX_FIELD_BYTES),
        Value::Array(items) if items.len() <= MAX_MESSAGES => {
            for item in items {
                validate_tool_value(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(items) if items.len() <= MAX_MESSAGES => {
            for (name, item) in items {
                bounded(name, MAX_TITLE_BYTES)?;
                validate_tool_value(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Number(number) => {
            if number.as_u64().is_some_and(|n| n > MAX_SAFE_INTEGER)
                || number
                    .as_i64()
                    .is_some_and(|n| n.unsigned_abs() > MAX_SAFE_INTEGER)
            {
                return Err(SchemaError("tool metadata integer exceeds I-JSON range"));
            }
            Ok(())
        }
        Value::Bool(_) | Value::Null => Ok(()),
        _ => Err(SchemaError("tool metadata exceeds item limit")),
    }
}

fn validate_content(
    title: &str,
    leaf: &str,
    system_prompt: Option<&str>,
    messages: &[Message],
) -> Result<(), SchemaError> {
    bounded(title, MAX_TITLE_BYTES)?;
    identifier(leaf)?;
    optional_string(system_prompt, MAX_FIELD_BYTES)?;
    if messages.is_empty() || messages.len() > MAX_MESSAGES {
        return Err(SchemaError("invalid message count"));
    }
    let mut seen = BTreeSet::new();
    let mut previous = None;
    for message in messages {
        message.validate()?;
        if message.parent_id.as_deref() != previous || !seen.insert(&message.id) {
            return Err(SchemaError("messages are not a complete root-to-leaf path"));
        }
        previous = Some(message.id.as_str());
    }
    if previous != Some(leaf) {
        return Err(SchemaError("selected leaf does not match ancestry"));
    }
    Ok(())
}

fn snapshot_models(snapshot: &SessionSnapshot) -> Vec<String> {
    let mut models: Vec<_> = snapshot
        .messages
        .iter()
        .filter_map(|message| message.model.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // Match the viewer's UTF-16 ordering for supplementary Unicode model names.
    models.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    models
}

#[derive(Serialize)]
struct SemanticSnapshot<'a> {
    schema_version: u8,
    title: &'a str,
    source_leaf_message_id: &'a str,
    system_prompt: Option<&'a str>,
    messages: Vec<Cow<'a, Message>>,
}

fn content_sha256(
    title: &str,
    leaf: &str,
    prompt: Option<&str>,
    messages: &[Message],
) -> Result<String, SchemaError> {
    digest(&SemanticSnapshot {
        schema_version: SCHEMA_VERSION,
        title,
        source_leaf_message_id: leaf,
        system_prompt: prompt,
        messages: messages.iter().map(Message::normalized).collect(),
    })
}

fn digest(value: &impl Serialize) -> Result<String, SchemaError> {
    let canonical =
        serde_jcs::to_vec(value).map_err(|_| SchemaError("canonical JSON serialization failed"))?;
    if canonical.len() > MAX_PAYLOAD_BYTES {
        return Err(SchemaError("canonical JSON exceeds byte limit"));
    }
    Ok(hex::encode(Sha256::digest(canonical)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ID: &str = "123456789abcdef0123456789abcdef0";
    const EARLIER: &str = "2026-12-05T05:10:00Z";
    const NOW: &str = "2026-12-05T05:58:12Z";

    fn request() -> ShareRequest {
        serde_json::from_value(json!({
            "chat_id": "synthetic",
            "leaf_message_id": "leaf",
            "title": "Unicode e\u{0301} ➕",
            "ordered_messages": [{
                "id": "leaf",
                "parent_id": null,
                "role": "assistant",
                "content": "answer",
                "raw_content": "answer",
                "tool_calls": [{
                    "name": "example",
                    "arguments": {"10": 1234, "2": 1e-7, "😀": "a", "\u{e000}": "b", "\n": 0}
                }]
            }]
        }))
        .unwrap()
    }

    #[test]
    fn matches_browser_jcs_and_is_stable_across_publish_metadata() {
        // Vector generated by ECMAScript JSON.stringify with UTF-16 key sorting.
        const EXPECTED: &str = "a400b1c593e74dddc0aa6738cd469986955d0b7da851e0baa7684b44e94d85b0";
        let request = request();
        assert_eq!(request.content_sha256().unwrap(), EXPECTED);
        let snapshot = request.into_snapshot(ID.into(), 1, None, EARLIER.into());
        assert!(snapshot.messages[0].raw_content.is_none());
        let mut snapshot: SessionSnapshot =
            serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
        snapshot.revision = 2;
        snapshot.exported_at = NOW.into();
        assert_eq!(snapshot.content_sha256().unwrap(), EXPECTED);
    }

    #[test]
    fn verifies_every_manifest_field_and_ciphertext_size() {
        let mut snapshot = request().into_snapshot(ID.into(), 2, None, NOW.into());
        let entry = FeedEntry::from_snapshot(&snapshot, EARLIER.into(), 1_000).unwrap();
        entry.verify_snapshot(&snapshot, 1_000).unwrap();
        assert!(entry.verify_snapshot(&snapshot, 1_001).is_err());

        snapshot.revision = 1;
        assert!(entry.verify_snapshot(&snapshot, 1_000).is_err());
        snapshot.revision = 2;
        snapshot.messages[0].tool_calls[0].result = Some(json!("Different tool output"));
        assert!(entry.verify_snapshot(&snapshot, 1_000).is_err());
        assert_eq!(entry.turn_count, 1);
        assert!(entry.has_tool_calls);

        let mut manifest = FeedManifest::new(NOW.into());
        manifest.sessions.push(entry.clone());
        manifest.validate().unwrap();
        manifest.sessions.push(entry.clone());
        assert!(manifest.validate().is_err());
        manifest.sessions.pop();
        manifest.sessions[0].blob_path = String::from("data/sessions/../../other.enc");
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn validates_paths_versions_timestamps_and_integer_bounds() {
        assert!(valid_share_id(ID));
        for invalid in ["", "123", "../abcdefghijklmnopq", &ID.to_uppercase()] {
            assert!(!valid_share_id(invalid));
            assert!(session_path(invalid).is_err());
        }

        let mut snapshot = request().into_snapshot(ID.into(), 1, None, NOW.into());
        snapshot.schema_version = 2;
        assert!(snapshot.validate().is_err());
        snapshot.schema_version = 1;
        snapshot.exported_at = "2026-12-05T48:00:00Z".into();
        assert!(snapshot.validate().is_err());

        let mut request = request();
        request.ordered_messages[0].tool_calls[0].arguments =
            Some(json!(9_007_199_254_740_992_u64));
        assert!(request.validate().is_err());
    }

    #[test]
    fn rejects_unknown_source_fields_and_unsafe_attachment_paths() {
        let mut value = serde_json::to_value(request()).unwrap();
        value["ordered_messages"][0]["avatar"] = json!("private");
        assert!(serde_json::from_value::<ShareRequest>(value).is_err());

        let mut request = request();
        request.ordered_messages[0]
            .attachments_meta
            .push(AttachmentMetadata {
                id: None,
                name: Some("/home/private/file".into()),
                mime_type: None,
                size_bytes: None,
            });
        assert!(request.validate().is_err());
    }
}
