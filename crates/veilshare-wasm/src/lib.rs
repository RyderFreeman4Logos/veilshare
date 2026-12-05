//! Unwrap one vault key for import into the browser's native AES-GCM.

use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

#[wasm_bindgen]
pub fn unwrap_vault_key(identity: String, envelope: &[u8]) -> Result<Uint8Array, JsValue> {
    let identity = Zeroizing::new(identity);
    let key = veilshare_core::crypto::unwrap_vault_key(&identity, envelope)
        .map_err(|_| JsValue::from_str("Unable to unlock the vault"))?;
    Ok(Uint8Array::from(key.as_slice()))
}
