//! Windows persisted P-256 identities compatible with libdave's NCrypt backend.

use crate::Error;
use std::{
    collections::BTreeMap,
    ptr,
    sync::{Mutex, OnceLock},
};
use zeroize::Zeroizing;

const SILENT: u32 = 0x40;
const PERSIST: u32 = 0x8000_0000;
const AT_SIGNATURE: u32 = 2;
const BAD_KEYSET: u32 = 0x8009_0016;
const PRIVATE_P256_MAGIC: u32 = 0x3253_4345;

#[link(name = "ncrypt")]
unsafe extern "system" {
    fn NCryptOpenStorageProvider(provider: *mut usize, name: *const u16, flags: u32) -> i32;
    fn NCryptOpenKey(
        provider: usize,
        key: *mut usize,
        name: *const u16,
        spec: u32,
        flags: u32,
    ) -> i32;
    fn NCryptCreatePersistedKey(
        provider: usize,
        key: *mut usize,
        algorithm: *const u16,
        name: *const u16,
        spec: u32,
        flags: u32,
    ) -> i32;
    fn NCryptSetProperty(
        object: usize,
        property: *const u16,
        input: *const u8,
        len: u32,
        flags: u32,
    ) -> i32;
    fn NCryptFinalizeKey(key: usize, flags: u32) -> i32;
    fn NCryptExportKey(
        key: usize,
        export_key: usize,
        blob_type: *const u16,
        params: *const (),
        output: *mut u8,
        output_len: u32,
        written: *mut u32,
        flags: u32,
    ) -> i32;
    fn NCryptDeleteKey(key: usize, flags: u32) -> i32;
    fn NCryptFreeObject(object: usize) -> i32;
}

struct Handle(usize);
impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: This wrapper owns a live NCrypt handle exactly once.
            unsafe { NCryptFreeObject(self.0) };
        }
    }
}

#[repr(C)]
struct UiPolicy {
    version: u32,
    flags: u32,
    title: *const u16,
    friendly_name: *const u16,
    description: *const u16,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn key_name(session_id: &str) -> Result<Vec<u16>, Error> {
    if session_id.contains('\0') {
        return Err(Error);
    }
    Ok(wide(&format!("discord-secure-frames-key-{session_id}-2-1")))
}

fn provider() -> Result<Handle, Error> {
    let mut provider = 0;
    let name = wide("Microsoft Software Key Storage Provider");
    // SAFETY: provider is writable and name is a live NUL-terminated UTF-16 string.
    if unsafe { NCryptOpenStorageProvider(&mut provider, name.as_ptr(), 0) } != 0 {
        return Err(Error);
    }
    Ok(Handle(provider))
}

fn create(provider: &Handle, name: Option<&[u16]>) -> Result<Handle, Error> {
    let mut key = 0;
    let algorithm = wide("ECDSA_P256");
    // SAFETY: All pointers are valid for this call; a null name requests an ephemeral key.
    let status = unsafe {
        NCryptCreatePersistedKey(
            provider.0,
            &mut key,
            algorithm.as_ptr(),
            name.map_or(ptr::null(), |s| s.as_ptr()),
            AT_SIGNATURE,
            0,
        )
    };
    if status != 0 {
        return Err(Error);
    }
    let key = Handle(key);
    let flags = SILENT | if name.is_some() { PERSIST } else { 0 };
    let policy = 3u32;
    let export = wide("Export Policy");
    // SAFETY: The property name and four-byte policy remain live for the call.
    if unsafe {
        NCryptSetProperty(
            key.0,
            export.as_ptr(),
            (&policy as *const u32).cast(),
            4,
            flags,
        )
    } != 0
    {
        return Err(Error);
    }
    let ui = UiPolicy {
        version: 1,
        flags: 0,
        title: ptr::null(),
        friendly_name: ptr::null(),
        description: ptr::null(),
    };
    let property = wide("UI Policy");
    // SAFETY: ui matches NCRYPT_UI_POLICY and stays live throughout the call.
    if unsafe {
        NCryptSetProperty(
            key.0,
            property.as_ptr(),
            (&ui as *const UiPolicy).cast(),
            std::mem::size_of::<UiPolicy>() as u32,
            flags,
        )
    } != 0
    {
        return Err(Error);
    }
    // SAFETY: key owns an initialized, not-yet-finalized NCrypt key.
    if unsafe { NCryptFinalizeKey(key.0, SILENT) } != 0 {
        return Err(Error);
    }
    Ok(key)
}

fn export(key: &Handle) -> Result<Zeroizing<[u8; 32]>, Error> {
    let blob_type = wide("PRIVATEBLOB");
    let mut written = 0;
    // SAFETY: A null output queries the required length; written is writable.
    if unsafe {
        NCryptExportKey(
            key.0,
            0,
            blob_type.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            0,
            &mut written,
            SILENT,
        )
    } != 0
    {
        return Err(Error);
    }
    let mut blob = Zeroizing::new(vec![0u8; written as usize]);
    // SAFETY: The output buffer has exactly the queried length and remains live.
    if unsafe {
        NCryptExportKey(
            key.0,
            0,
            blob_type.as_ptr(),
            ptr::null(),
            blob.as_mut_ptr(),
            written,
            &mut written,
            SILENT,
        )
    } != 0
    {
        return Err(Error);
    }
    if written as usize > blob.len()
        || written < 104
        || u32::from_le_bytes(blob[..4].try_into().map_err(|_| Error)?) != PRIVATE_P256_MAGIC
        || u32::from_le_bytes(blob[4..8].try_into().map_err(|_| Error)?) != 32
    {
        return Err(Error);
    }
    let mut secret = Zeroizing::new([0; 32]);
    secret.copy_from_slice(&blob[72..104]);
    // Check the scalar before returning it across the safe boundary.
    crate::P256::from_secret(&secret[..])?;
    Ok(secret)
}

type Cache = Mutex<BTreeMap<String, Zeroizing<[u8; 32]>>>;
fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Load or create the same persisted P-256 key used by libdave for this session ID.
pub fn load_or_create_p256(session_id: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let name = key_name(session_id)?;
    let mut cached = cache().lock().map_err(|_| Error)?;
    if let Some(secret) = cached.get(session_id) {
        return Ok(Zeroizing::new(**secret));
    }
    let provider = provider()?;
    let mut raw_key = 0;
    // SAFETY: name is NUL-terminated and raw_key is writable.
    let status = unsafe {
        NCryptOpenKey(
            provider.0,
            &mut raw_key,
            name.as_ptr(),
            AT_SIGNATURE,
            SILENT,
        )
    };
    let key = if status == 0 {
        Handle(raw_key)
    } else if status as u32 == BAD_KEYSET {
        match create(&provider, Some(&name)) {
            Ok(key) => key,
            Err(_) => {
                // Another process may have finalized the same key after our first lookup.
                let mut existing = 0;
                // SAFETY: the provider and terminated name are live and existing is writable.
                if unsafe {
                    NCryptOpenKey(
                        provider.0,
                        &mut existing,
                        name.as_ptr(),
                        AT_SIGNATURE,
                        SILENT,
                    )
                } != 0
                {
                    return Err(Error);
                }
                Handle(existing)
            }
        }
    } else {
        return Err(Error);
    };
    let secret = export(&key)?;
    cached.insert(session_id.to_owned(), Zeroizing::new(*secret));
    Ok(secret)
}

/// Remove a persisted P-256 key. Returns false if it was not present.
pub fn delete_p256(session_id: &str) -> Result<bool, Error> {
    let name = key_name(session_id)?;
    let mut cached = cache().lock().map_err(|_| Error)?;
    cached.remove(session_id);
    let provider = provider()?;
    let mut raw_key = 0;
    // SAFETY: name is NUL-terminated and raw_key is writable.
    let status = unsafe {
        NCryptOpenKey(
            provider.0,
            &mut raw_key,
            name.as_ptr(),
            AT_SIGNATURE,
            SILENT,
        )
    };
    if status as u32 == BAD_KEYSET {
        return Ok(false);
    }
    if status != 0 {
        return Err(Error);
    }
    let mut key = Handle(raw_key);
    // SAFETY: key owns a valid persisted NCrypt handle; successful deletion frees it.
    if unsafe { NCryptDeleteKey(key.0, SILENT) } != 0 {
        return Err(Error);
    }
    key.0 = 0;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_ncrypt_key_exports_a_valid_p256_identity() {
        let provider = provider().unwrap();
        let key = create(&provider, None).unwrap();
        let first = export(&key).unwrap();
        let second = export(&key).unwrap();
        assert_eq!(*first, *second);
        assert!(crate::P256::from_secret(&first[..]).is_ok());
        assert!(key_name("invalid\0session").is_err());
        assert_eq!(
            key_name("abc").unwrap(),
            wide("discord-secure-frames-key-abc-2-1")
        );
    }
}
