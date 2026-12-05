//! The vault owns one hybrid age identity and one AES-256 data key.

use std::io::{Read, Write};

use age::secrecy::ExposeSecret;
use age_core::format::{FileKey, Stanza};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use zeroize::Zeroizing;

pub const MAX_ENVELOPE_BYTES: usize = 8192;
const MAX_ENVELOPE_PLAINTEXT: usize = 512;
const MAX_IDENTITY_BYTES: usize = 128;
const PQ_TAG: &str = "mlkem768x25519";
const ALGORITHM: &str = "AES-256-GCM";

pub type DataKey = Zeroizing<[u8; 32]>;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("operating system randomness is unavailable")]
    Randomness,
    #[error("invalid hybrid age identity")]
    Identity,
    #[error("invalid or unreadable vault key envelope")]
    Envelope,
    #[error("invalid canonical archive path")]
    Path,
    #[error("invalid or unsupported VSH1 header")]
    Header,
    #[error("archive byte limit exceeded")]
    Size,
    #[error("archive authentication failed")]
    Authentication,
    #[error("invalid gzip archive data")]
    Compression,
    #[error("invalid archive JSON")]
    Json,
}

pub struct VaultInit {
    pub identity: Zeroizing<String>,
    pub recipient: String,
    pub envelope: Vec<u8>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    v: u8,
    alg: &'a str,
    dk_b64: &'a str,
    created_at: &'a str,
}

fn valid_created_at(s: &str) -> bool {
    OffsetDateTime::parse(s, &Rfc3339).is_ok_and(|time| time.offset() == UtcOffset::UTC)
}

pub fn create_vault(created_at: &str) -> Result<VaultInit, CryptoError> {
    if !valid_created_at(created_at) {
        return Err(CryptoError::Envelope);
    }
    let identity = age::pq::Identity::generate();
    let recipient = identity.to_public();
    let mut key = Zeroizing::new([0; 32]);
    getrandom::fill(key.as_mut()).map_err(|_| CryptoError::Randomness)?;
    let dk_b64 = Zeroizing::new(BASE64_URL_SAFE_NO_PAD.encode(key.as_slice()));
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&Envelope {
            v: 1,
            alg: ALGORITHM,
            dk_b64: &dk_b64,
            created_at,
        })
        .map_err(|_| CryptoError::Envelope)?,
    );

    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .map_err(|_| CryptoError::Envelope)?;
    let mut encrypted = encryptor
        .wrap_output(Vec::new())
        .map_err(|_| CryptoError::Envelope)?;
    encrypted
        .write_all(&plaintext)
        .map_err(|_| CryptoError::Envelope)?;
    Ok(VaultInit {
        identity: Zeroizing::new(identity.to_string().expose_secret().to_owned()),
        recipient: recipient.to_string(),
        envelope: encrypted.finish().map_err(|_| CryptoError::Envelope)?,
    })
}

struct SingleRecipient(age::pq::Identity);

impl age::Identity for SingleRecipient {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        self.0.unwrap_stanza(stanza)
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, age::DecryptError>> {
        // The upstream writer can append a random grease stanza to exercise extensibility.
        match stanzas {
            [pq] if pq.tag == PQ_TAG => self.unwrap_stanza(pq),
            [pq, grease] if pq.tag == PQ_TAG && grease.tag.ends_with("-grease") => {
                self.unwrap_stanza(pq)
            }
            _ => Some(Err(age::DecryptError::InvalidHeader)),
        }
    }
}

pub fn unwrap_vault_key(identity: &str, envelope: &[u8]) -> Result<DataKey, CryptoError> {
    if identity.len() > MAX_IDENTITY_BYTES {
        return Err(CryptoError::Identity);
    }
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(CryptoError::Size);
    }
    let identity = SingleRecipient(
        identity
            .trim()
            .parse::<age::pq::Identity>()
            .map_err(|_| CryptoError::Identity)?,
    );
    let mut plaintext = Zeroizing::new(Vec::new());
    age::Decryptor::new_buffered(envelope)
        .and_then(|decryptor| decryptor.decrypt(std::iter::once(&identity as &dyn age::Identity)))
        .map_err(|_| CryptoError::Envelope)?
        .take(MAX_ENVELOPE_PLAINTEXT as u64 + 1)
        .read_to_end(&mut plaintext)
        .map_err(|_| CryptoError::Envelope)?;
    if plaintext.len() > MAX_ENVELOPE_PLAINTEXT {
        return Err(CryptoError::Size);
    }

    let payload: Envelope<'_> =
        serde_json::from_slice(&plaintext).map_err(|_| CryptoError::Envelope)?;
    if payload.v != 1 || payload.alg != ALGORITHM || !valid_created_at(payload.created_at) {
        return Err(CryptoError::Envelope);
    }
    let mut key = Zeroizing::new([0; 32]);
    let len = BASE64_URL_SAFE_NO_PAD
        .decode_slice(payload.dk_b64, key.as_mut())
        .map_err(|_| CryptoError::Envelope)?;
    if len != key.len() {
        return Err(CryptoError::Envelope);
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-05T00:00:00Z";

    #[test]
    fn hybrid_vault_unwraps_only_with_its_identity() {
        let a = create_vault(NOW).unwrap();
        let b = create_vault(NOW).unwrap();
        assert!(a.identity.starts_with("AGE-SECRET-KEY-PQ-1"));
        assert!(a.recipient.starts_with("age1pq1"));
        let decryptor = age::Decryptor::new_buffered(a.envelope.as_slice()).unwrap();
        assert_eq!(decryptor.has_recipient_stanza_tag(PQ_TAG), Some(true));
        assert!(matches!(
            unwrap_vault_key(&b.identity, &a.envelope),
            Err(CryptoError::Envelope)
        ));
        let key = unwrap_vault_key(&a.identity, &a.envelope).unwrap();
        assert_eq!(
            key.as_slice(),
            unwrap_vault_key(&a.identity, &a.envelope)
                .unwrap()
                .as_slice()
        );
        assert_ne!(
            key.as_slice(),
            unwrap_vault_key(&b.identity, &b.envelope)
                .unwrap()
                .as_slice()
        );
        assert!(matches!(
            unwrap_vault_key(&a.identity, &a.envelope[..a.envelope.len() - 1]),
            Err(CryptoError::Envelope)
        ));
    }

    #[test]
    fn envelope_rejects_multiple_recipients_or_invalid_metadata() {
        let a = age::pq::Identity::generate();
        let b = age::pq::Identity::generate();
        let timestamp = "2026-02-30T00:00:00Z";
        assert!(create_vault(timestamp).is_err());
        let a_recipient = a.to_public();
        let b_recipient = b.to_public();
        let a_identity = a.to_string();
        let plaintext = br#"{"v":1,"alg":"AES-256-GCM","dk_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","created_at":"2026-12-05T00:00:00Z"}"#;
        for count in 1..=2 {
            let recipients = [&a_recipient as &dyn age::Recipient, &b_recipient];
            let mut writer = age::Encryptor::with_recipients(recipients[..count].iter().copied())
                .unwrap()
                .wrap_output(Vec::new())
                .unwrap();
            writer.write_all(plaintext).unwrap();
            let bytes = writer.finish().unwrap();
            let result = unwrap_vault_key(a_identity.expose_secret(), &bytes);
            if count == 1 {
                assert_eq!(result.unwrap().as_slice(), &[0; 32]);
            } else {
                assert!(matches!(result, Err(CryptoError::Envelope)));
            }
        }
    }
}
