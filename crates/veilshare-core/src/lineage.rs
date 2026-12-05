//! Resolve an explicit publication request against the vault's active lineage.

use serde::{Deserialize, Serialize};

use crate::schema::{Message, SchemaError, SessionSnapshot, ShareRequest};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareRecord {
    pub share_id: String,
    pub chat_id: String,
    pub title: String,
    pub leaf_message_id: String,
    pub ancestor_ids: Vec<String>,
    pub ancestor_fingerprints: Vec<String>,
    pub revision: u32,
    pub content_sha256: String,
    pub forked_from: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub revoked: bool,
}

impl ShareRecord {
    pub fn from_snapshot(
        chat_id: String,
        snapshot: &SessionSnapshot,
        created_at: String,
    ) -> Result<Self, SchemaError> {
        let content_sha256 = snapshot.content_sha256()?;
        Ok(Self {
            share_id: snapshot.share_id.clone(),
            chat_id,
            title: snapshot.title.clone(),
            leaf_message_id: snapshot.source_leaf_message_id.clone(),
            ancestor_ids: snapshot
                .messages
                .iter()
                .map(|message| message.id.clone())
                .collect(),
            ancestor_fingerprints: fingerprints(&snapshot.messages)?,
            revision: snapshot.revision,
            content_sha256,
            forked_from: snapshot.forked_from.clone(),
            created_at,
            updated_at: snapshot.exported_at.clone(),
            revoked: false,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Create { forked_from: Option<String> },
    Update { share_id: String, revision: u32 },
    Unchanged { share_id: String, revision: u32 },
}

pub fn decide(request: &ShareRequest, shares: &[ShareRecord]) -> Result<Decision, SchemaError> {
    let content_sha256 = request.content_sha256()?;
    let messages = &request.ordered_messages;
    let fingerprints = fingerprints(messages)?;
    let same_chat = shares
        .iter()
        .filter(|share| !share.revoked && share.chat_id == request.chat_id);
    let matches = same_chat
        .clone()
        .map(|share| (share, matching_prefix(share, messages, &fingerprints)));

    if !request.is_force_new() {
        let exact = matches.clone().filter(|(share, prefix)| {
            share.ancestor_ids.len() == messages.len()
                && share.ancestor_ids.last() == Some(&request.leaf_message_id)
                && share.leaf_message_id == request.leaf_message_id
                && *prefix >= messages.len() - 1
        });
        if let Some((share, _)) = exact.min_by_key(|(share, _)| {
            (
                share.content_sha256 != content_sha256,
                &share.created_at,
                &share.share_id,
            )
        }) {
            if share.content_sha256 == content_sha256 {
                return Ok(Decision::Unchanged {
                    share_id: share.share_id.clone(),
                    revision: share.revision,
                });
            }
            return next_revision(share);
        }

        let linear = matches.clone().filter(|(share, prefix)| {
            *prefix > 0 && *prefix == share.ancestor_ids.len() && *prefix < messages.len()
        });
        if let Some((share, _)) = linear.min_by_key(|(share, prefix)| {
            (
                std::cmp::Reverse(*prefix),
                &share.created_at,
                &share.share_id,
            )
        }) {
            return next_revision(share);
        }
    }

    let nearest = matches
        .filter(|(_, prefix)| *prefix > 0)
        .min_by_key(|(share, prefix)| {
            (
                std::cmp::Reverse(*prefix),
                &share.created_at,
                &share.share_id,
            )
        });
    let forked_from = nearest.map(|(share, _)| &share.share_id).or_else(|| {
        let source = request.clone_source_chat_id.as_ref()?;
        if source == &request.chat_id {
            return None;
        }
        shares
            .iter()
            .filter(|share| !share.revoked && &share.chat_id == source)
            .map(|share| (share, matching_prefix(share, messages, &fingerprints)))
            .filter(|(_, prefix)| *prefix > 0)
            .min_by_key(|(share, prefix)| {
                (
                    std::cmp::Reverse(*prefix),
                    &share.created_at,
                    &share.share_id,
                )
            })
            .map(|(share, _)| &share.share_id)
    });
    Ok(Decision::Create {
        forked_from: forked_from.cloned(),
    })
}

fn matching_prefix(share: &ShareRecord, messages: &[Message], fingerprints: &[String]) -> usize {
    share
        .ancestor_ids
        .iter()
        .zip(&share.ancestor_fingerprints)
        .zip(messages.iter().zip(fingerprints))
        .take_while(|((old_id, old_fingerprint), (message, fingerprint))| {
            *old_id == &message.id && old_fingerprint == fingerprint
        })
        .count()
}

fn fingerprints(messages: &[Message]) -> Result<Vec<String>, SchemaError> {
    messages.iter().map(Message::fingerprint).collect()
}

fn next_revision(share: &ShareRecord) -> Result<Decision, SchemaError> {
    let revision = share
        .revision
        .checked_add(1)
        .ok_or(SchemaError("share revision exhausted"))?;
    Ok(Decision::Update {
        share_id: share.share_id.clone(),
        revision,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::ShareMode;
    use serde_json::json;

    const FIRST: &str = "10000000000000000000000000000000";
    const SECOND: &str = "20000000000000000000000000000000";
    const THIRD: &str = "30000000000000000000000000000000";
    const NOW: &str = "2026-12-05T05:10:00Z";

    fn request(path: &[&str]) -> ShareRequest {
        let messages: Vec<_> = path
            .iter()
            .enumerate()
            .map(|(index, id)| {
                json!({
                    "id": id,
                    "parent_id": index.checked_sub(1).map(|prior| path[prior]),
                    "role": if index % 2 == 0 { "user" } else { "assistant" },
                    "content": format!("Message {id}")
                })
            })
            .collect();
        serde_json::from_value(json!({
            "chat_id": "synthetic-chat",
            "leaf_message_id": path.last(),
            "ordered_messages": messages,
            "title": "Synthetic transcript"
        }))
        .unwrap()
    }

    fn record(request: &ShareRequest, id: &str) -> ShareRecord {
        let snapshot = request
            .clone()
            .into_snapshot(id.into(), 1, None, NOW.into());
        ShareRecord::from_snapshot(request.chat_id.clone(), &snapshot, NOW.into()).unwrap()
    }

    fn create(parent: Option<&str>) -> Decision {
        Decision::Create {
            forked_from: parent.map(str::to_owned),
        }
    }

    fn update(id: &str) -> Decision {
        Decision::Update {
            share_id: id.into(),
            revision: 2,
        }
    }

    #[test]
    fn first_duplicate_title_only_and_same_leaf_changes() {
        let initial = request(&["q", "a"]);
        assert_eq!(decide(&initial, &[]).unwrap(), create(None));
        let shares = [record(&initial, FIRST)];
        assert_eq!(
            decide(&initial, &shares).unwrap(),
            Decision::Unchanged {
                share_id: FIRST.into(),
                revision: 1,
            }
        );
        let mut edited = initial.clone();
        edited.title.push_str(" renamed");
        assert_eq!(decide(&edited, &shares).unwrap(), update(FIRST));
        edited.title = initial.title;
        edited.ordered_messages[1].content.push_str(" corrected");
        assert_eq!(decide(&edited, &shares).unwrap(), update(FIRST));
    }

    #[test]
    fn linear_update_chooses_deepest_exact_and_tie_is_stable() {
        let first = record(&request(&["q", "a"]), FIRST);
        let middle = request(&["q", "a", "q2", "a2"]);
        let extension = request(&["q", "a", "q2", "a2", "q3", "a3"]);
        let winner = record(&middle, SECOND);
        let other = record(&middle, THIRD);
        assert_eq!(
            decide(&extension, &[other, first, winner]).unwrap(),
            update(SECOND)
        );
    }

    #[test]
    fn earlier_or_sibling_never_overwrites_a_descendant() {
        let prefix = request(&["q", "a"]);
        let full = request(&["q", "a", "q2", "a2"]);
        let sibling = request(&["q", "a", "q2", "a2-regenerated"]);
        let records = [record(&full, FIRST)];
        assert_eq!(decide(&prefix, &records).unwrap(), create(Some(FIRST)));
        assert_eq!(decide(&sibling, &records).unwrap(), create(Some(FIRST)));
        assert_eq!(
            decide(&full, &records).unwrap(),
            Decision::Unchanged {
                share_id: FIRST.into(),
                revision: 1,
            }
        );
    }

    #[test]
    fn in_place_ancestor_edit_and_force_new_publish_independently() {
        let initial = request(&["q", "a", "q2", "a2"]);
        let mut edited = initial.clone();
        edited.ordered_messages[1].content.push_str(" edited");
        let shares = [record(&initial, FIRST)];
        assert_eq!(decide(&edited, &shares).unwrap(), create(Some(FIRST)));
        edited.mode = ShareMode::ForceNew;
        assert_eq!(decide(&edited, &shares).unwrap(), create(Some(FIRST)));

        let mut forced = initial;
        forced.force_new = true;
        assert_eq!(decide(&forced, &shares).unwrap(), create(Some(FIRST)));
    }

    #[test]
    fn clones_never_reuse_a_share_and_revoked_shares_are_ignored() {
        let initial = request(&["q", "a"]);
        let mut original = record(&initial, FIRST);
        let mut cloned = initial.clone();
        cloned.chat_id = "clone".into();
        assert_eq!(decide(&cloned, &[original.clone()]).unwrap(), create(None));
        cloned.clone_source_chat_id = Some(initial.chat_id.clone());
        assert_eq!(
            decide(&cloned, &[original.clone()]).unwrap(),
            create(Some(FIRST))
        );
        original.revoked = true;
        assert_eq!(decide(&cloned, &[original.clone()]).unwrap(), create(None));
        assert_eq!(decide(&initial, &[original]).unwrap(), create(None));
    }

    #[test]
    fn rejects_missing_parents_cycles_duplicate_ids_and_wrong_leaf() {
        assert!(decide(&request(&["q", "a", "q"]), &[]).is_err());

        let mut missing = request(&["q", "a"]);
        missing.ordered_messages[1].parent_id = Some("absent".into());
        assert!(decide(&missing, &[]).is_err());

        let mut cycle = request(&["q", "a"]);
        cycle.ordered_messages[0].parent_id = Some("a".into());
        assert!(decide(&cycle, &[]).is_err());

        let mut wrong_leaf = request(&["q", "a"]);
        wrong_leaf.leaf_message_id = "q".into();
        assert!(decide(&wrong_leaf, &[]).is_err());
    }
}
