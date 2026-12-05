//! VSH1 authenticates the serialized header and canonical repository path.

use std::io::{Read, Write};

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::AeadInOut};
use flate2::{Compression as GzipLevel, bufread::GzDecoder, write::GzEncoder};
use zeroize::Zeroizing;

use crate::crypto::{CryptoError, DataKey};

pub const FEED_PATH: &str = "data/feed.json.enc";
const SESSION_PREFIX: &str = "data/sessions/";
const SESSION_SUFFIX: &str = ".enc";
const HEADER_BYTES: usize = 18;
const TAG_BYTES: usize = 16;
const MAX_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_BLOB_BYTES: usize = HEADER_BYTES + MAX_PAYLOAD_BYTES + TAG_BYTES;
pub const MAX_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 127;
const MAGIC: &[u8; 4] = b"VSH1";
const VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Compression {
    None = 0,
    Gzip = 1,
}

/// A single reserved slot in the vault's durable nonce budget.
#[must_use]
pub struct NonceReservation(());

impl NonceReservation {
    /// The callback must commit one attempt to durable storage before returning success.
    pub fn reserve<E>(persist_attempt: impl FnOnce() -> Result<(), E>) -> Result<Self, E> {
        persist_attempt()?;
        Ok(Self(()))
    }
}

pub fn encrypt_blob(
    key: &DataKey,
    path: &str,
    json: &[u8],
    compression: Compression,
    _reservation: NonceReservation,
) -> Result<Vec<u8>, CryptoError> {
    validate_path(path)?;
    validate_json(json)?;
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::Randomness)?;
    let payload = match compression {
        Compression::None => Zeroizing::new(json.to_vec()),
        Compression::Gzip => {
            let mut encoder = GzEncoder::new(Vec::new(), GzipLevel::best());
            encoder
                .write_all(json)
                .map_err(|_| CryptoError::Compression)?;
            Zeroizing::new(encoder.finish().map_err(|_| CryptoError::Compression)?)
        }
    };
    seal(key, path, payload, compression, nonce)
}

fn seal(
    key: &DataKey,
    path: &str,
    mut payload: Zeroizing<Vec<u8>>,
    compression: Compression,
    nonce: [u8; 12],
) -> Result<Vec<u8>, CryptoError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(CryptoError::Size);
    }
    let mut header = [0; HEADER_BYTES];
    header[..4].copy_from_slice(MAGIC);
    header[4] = VERSION;
    header[5] = compression as u8;
    header[6..].copy_from_slice(&nonce);
    let associated = associated_data(&header, path);
    let cipher = Aes256Gcm::new((&**key).into());
    let tag = cipher
        .encrypt_inout_detached(
            &Nonce::from(nonce),
            &associated,
            payload.as_mut_slice().into(),
        )
        .map_err(|_| CryptoError::Authentication)?;
    let mut result = Vec::with_capacity(HEADER_BYTES + payload.len() + TAG_BYTES);
    result.extend_from_slice(&header);
    result.extend_from_slice(&payload);
    result.extend_from_slice(&tag);
    Ok(result)
}

pub fn decrypt_blob(key: &DataKey, path: &str, blob: &[u8]) -> Result<Vec<u8>, CryptoError> {
    validate_path(path)?;
    if !(HEADER_BYTES + TAG_BYTES..=MAX_BLOB_BYTES).contains(&blob.len()) {
        return Err(CryptoError::Size);
    }
    let (header, body) = blob.split_at(HEADER_BYTES);
    if &header[..4] != MAGIC || header[4] != VERSION {
        return Err(CryptoError::Header);
    }
    let compression = match header[5] {
        0 => Compression::None,
        1 => Compression::Gzip,
        _ => return Err(CryptoError::Header),
    };
    let nonce: &[u8; 12] = header[6..].try_into().expect("fixed VSH1 header");
    let (ciphertext, tag) = body.split_at(body.len() - TAG_BYTES);
    let tag: &[u8; 16] = tag.try_into().expect("fixed AES-GCM tag");
    let associated = associated_data(header, path);
    let cipher = Aes256Gcm::new((&**key).into());
    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    cipher
        .decrypt_inout_detached(
            nonce.into(),
            &associated,
            plaintext.as_mut_slice().into(),
            tag.into(),
        )
        .map_err(|_| CryptoError::Authentication)?;

    if compression == Compression::Gzip {
        let mut decoded = Zeroizing::new(Vec::new());
        let mut decoder = GzDecoder::new(plaintext.as_slice());
        decoder
            .by_ref()
            .take(MAX_PLAINTEXT_BYTES as u64 + 1)
            .read_to_end(&mut decoded)
            .map_err(|_| CryptoError::Compression)?;
        if decoded.len() > MAX_PLAINTEXT_BYTES {
            return Err(CryptoError::Size);
        }
        if !decoder.get_ref().is_empty() {
            return Err(CryptoError::Compression);
        }
        plaintext = decoded;
    }
    validate_json(&plaintext)?;
    Ok(std::mem::take(&mut *plaintext))
}

fn validate_path(path: &str) -> Result<(), CryptoError> {
    if path == FEED_PATH {
        return Ok(());
    }
    let id = path
        .strip_prefix(SESSION_PREFIX)
        .and_then(|name| name.strip_suffix(SESSION_SUFFIX))
        .ok_or(CryptoError::Path)?;
    if id.len() != 32
        || !id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(CryptoError::Path);
    }
    Ok(())
}

fn associated_data(header: &[u8], path: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HEADER_BYTES + path.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(path.as_bytes());
    aad
}

fn validate_json(bytes: &[u8]) -> Result<(), CryptoError> {
    if bytes.len() > MAX_PLAINTEXT_BYTES {
        return Err(CryptoError::Size);
    }
    let json = std::str::from_utf8(bytes).map_err(|_| CryptoError::Json)?;
    // Validate the syntax without materializing a second copy of the whole JSON tree.
    serde_json::from_str::<serde::de::IgnoredAny>(json).map_err(|_| CryptoError::Json)?;
    let mut depth = 0;
    let mut in_string = false;
    let mut escaped = false;
    for byte in json.bytes() {
        match (in_string, escaped, byte) {
            (true, true, _) => escaped = false,
            (true, false, b'\\') => escaped = true,
            (_, false, b'"') => in_string = !in_string,
            (false, _, b'[' | b'{') => {
                depth += 1;
                if depth > MAX_JSON_DEPTH {
                    return Err(CryptoError::Json);
                }
            }
            (false, _, b']' | b'}') => depth -= 1,
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: &[u8] = br#"{"veilshare":"synthetic"}"#;
    const SESSION: &str = "data/sessions/0123456789abcdef0123456789abcdef.enc";

    fn reserved() -> NonceReservation {
        NonceReservation::reserve(|| Ok::<_, std::convert::Infallible>(())).unwrap()
    }

    #[test]
    fn both_compression_modes_roundtrip_with_distinct_nonces() {
        let key = Zeroizing::new([0u8; 32]);
        for compression in [Compression::None, Compression::Gzip] {
            let a = encrypt_blob(&key, FEED_PATH, JSON, compression, reserved()).unwrap();
            let b = encrypt_blob(&key, FEED_PATH, JSON, compression, reserved()).unwrap();
            assert_eq!(decrypt_blob(&key, FEED_PATH, &a).unwrap(), JSON);
            assert_ne!(&a[6..18], &b[6..18]);
        }
        assert!(NonceReservation::reserve(|| Err("exhausted")).is_err());
    }

    #[test]
    fn matches_web_crypto_known_answer() {
        // Node Web Crypto independently sealed the same synthetic key, nonce, header and JSON.
        let hex = concat!(
            "565348310100101112131415161718191a1b",
            "06dcee7320a549dbab076d3f355b1a2ab924266b6fab34939a10d86726046bc0a77531dd777bef2b84",
        );
        let expected: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let key = Zeroizing::new(std::array::from_fn(|i| i as u8));
        let nonce = std::array::from_fn(|i| i as u8 + 16);
        assert_eq!(
            seal(
                &key,
                FEED_PATH,
                Zeroizing::new(JSON.to_vec()),
                Compression::None,
                nonce,
            )
            .unwrap(),
            expected
        );
        assert_eq!(decrypt_blob(&key, FEED_PATH, &expected).unwrap(), JSON);
    }

    #[test]
    fn header_path_key_tag_and_lengths_fail_closed() {
        let key = Zeroizing::new([0u8; 32]);
        let wrong = Zeroizing::new([1u8; 32]);
        let original = encrypt_blob(&key, FEED_PATH, JSON, Compression::Gzip, reserved()).unwrap();
        for (key, path) in [(&wrong, FEED_PATH), (&key, SESSION)] {
            assert!(matches!(
                decrypt_blob(key, path, &original),
                Err(CryptoError::Authentication)
            ));
        }
        for index in [0, 4, 5, 6, original.len() - 1] {
            let mut tampered = original.clone();
            tampered[index] ^= 1;
            assert!(decrypt_blob(&key, FEED_PATH, &tampered).is_err());
        }
        let mut bad_flag = original.clone();
        bad_flag[5] = 2;
        assert!(matches!(
            decrypt_blob(&key, FEED_PATH, &bad_flag),
            Err(CryptoError::Header)
        ));
        for bytes in [&original[..12], &original[..original.len() - 1]] {
            assert!(decrypt_blob(&key, FEED_PATH, bytes).is_err());
        }
        for path in [
            "/data/feed.json.enc",
            "data/./feed.json.enc",
            "data/%66eed.json.enc",
            "data/sessions/ABC.enc",
        ] {
            assert!(matches!(
                decrypt_blob(&key, path, &original),
                Err(CryptoError::Path)
            ));
        }
    }

    #[test]
    fn authenticated_bad_json_and_gzip_bombs_fail_closed() {
        let key = Zeroizing::new([0u8; 32]);
        let invalid = seal(
            &key,
            FEED_PATH,
            Zeroizing::new(b"not JSON".to_vec()),
            Compression::None,
            [0; 12],
        )
        .unwrap();
        assert!(matches!(
            decrypt_blob(&key, FEED_PATH, &invalid),
            Err(CryptoError::Json)
        ));
        let deep = format!("{}0{}", "[".repeat(128), "]".repeat(128));
        assert!(matches!(
            validate_json(deep.as_bytes()),
            Err(CryptoError::Json)
        ));

        let gzip = |chunks: &[&[u8]]| {
            let mut encoder = GzEncoder::new(Vec::new(), GzipLevel::fast());
            for chunk in chunks {
                encoder.write_all(chunk).unwrap();
            }
            encoder.finish().unwrap()
        };
        let multi = [gzip(&[JSON]), gzip(&[JSON])].concat();
        let multi = seal(
            &key,
            FEED_PATH,
            Zeroizing::new(multi),
            Compression::Gzip,
            [1; 12],
        )
        .unwrap();
        assert!(matches!(
            decrypt_blob(&key, FEED_PATH, &multi),
            Err(CryptoError::Compression)
        ));
        let huge = vec![b' '; MAX_PLAINTEXT_BYTES + 1];
        let bomb = seal(
            &key,
            FEED_PATH,
            Zeroizing::new(gzip(&[&huge])),
            Compression::Gzip,
            [2; 12],
        )
        .unwrap();
        assert!(matches!(
            decrypt_blob(&key, FEED_PATH, &bomb),
            Err(CryptoError::Size)
        ));
    }
}
