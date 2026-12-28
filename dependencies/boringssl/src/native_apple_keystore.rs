//! The macOS data-protection Keychain namespace used by libdave's Apple backend.
use crate::Error;
use core_foundation::{
    base::{CFType, TCFType},
    boolean::CFBoolean,
    data::CFData,
    dictionary::CFDictionary,
    number::CFNumber,
    string::{CFString, CFStringRef},
};
use security_framework_sys::{
    access_control::kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    base::{SecKeyRef, errSecItemNotFound as ITEM_NOT_FOUND},
    item::*,
    key::{SecKeyCopyExternalRepresentation, SecKeyCreateRandomKey, SecKeyGetTypeID},
    keychain_item::{SecItemCopyMatching, SecItemDelete, SecItemUpdate},
};
use std::{
    collections::BTreeMap,
    ptr,
    sync::{Mutex, OnceLock},
};
use zeroize::Zeroizing;

unsafe extern "C" {
    static kSecAttrApplicationTag: CFStringRef;
    static kSecAttrAccessible: CFStringRef;
}

type Dict = CFDictionary<CFString, CFType>;
type Cache = Mutex<BTreeMap<String, Zeroizing<[u8; 32]>>>;
fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}
// Only immutable Security.framework string constants are supplied by this module.
fn string(key: CFStringRef) -> CFString {
    // SAFETY: Security owns the static CFString. The wrapper takes a retain.
    unsafe { CFString::wrap_under_get_rule(key) }
}
fn configured_group() -> Result<Option<CFString>, Error> {
    #[cfg(apple_access_group_symbol)]
    {
        unsafe extern "C" {
            #[link_name=env!("RSDAVE_ACCESS_GROUP_SYMBOL")]
            static GROUP: CFStringRef;
        }
        // SAFETY: the embedding application supplies the configured CFStringRef.
        let value = unsafe { GROUP };
        if value.is_null() {
            return Err(Error);
        }
        Ok(Some(string(value)))
    }
    #[cfg(not(apple_access_group_symbol))]
    {
        Ok(option_env!("KEYCHAIN_ACCESS_GROUP_ID").map(CFString::new))
    }
}
fn dict(pairs: &[(CFStringRef, CFType)], group: Option<&CFString>) -> Dict {
    let mut items: Vec<_> = pairs.iter().map(|(k, v)| (string(*k), v.clone())).collect();
    if let Some(group) = group {
        // SAFETY: this is an immutable Security.framework string constant.
        items.push((string(unsafe { kSecAttrAccessGroup }), group.as_CFType()));
    }
    CFDictionary::from_CFType_pairs(&items)
}

fn lookup(query: &Dict) -> Result<Option<CFType>, Error> {
    let mut result = ptr::null();
    // SAFETY: query is a live dictionary and result is a writable out-parameter.
    match unsafe { SecItemCopyMatching(query.as_concrete_TypeRef(), &mut result) } {
        0 if !result.is_null() => {
            // SAFETY: a successful Copy gives ownership of the returned CF object.
            Ok(Some(unsafe { CFType::wrap_under_create_rule(result) }))
        }
        ITEM_NOT_FOUND => Ok(None),
        _ => Err(Error),
    }
}

pub fn load_or_create_p256(session: &str) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut cached = cache().lock().map_err(|_| Error)?;
    if let Some(key) = cached.get(session) {
        return Ok(key.clone());
    }
    let id = format!("{session}-2-1");
    let group = configured_group()?;
    let tag = CFData::from_buffer(format!("discord-secure-frames-key-{id}").as_bytes()).as_CFType();
    let label = CFString::new(&format!("Discord Secure Frames Key: {id}")).as_CFType();
    let yes = CFBoolean::true_value().as_CFType();
    let no = CFBoolean::false_value().as_CFType();
    // SAFETY: these constants are immutable CF objects. The dictionaries retain
    // all keys and values. Returned Create/Copy objects are adopted exactly once.
    let data = unsafe {
        let kind = string(kSecAttrKeyTypeECSECPrimeRandom).as_CFType();
        let mut fields = vec![
            (kSecClass, string(kSecClassKey).as_CFType()),
            (kSecAttrKeyType, kind.clone()),
            (kSecAttrApplicationTag, tag.clone()),
            (kSecAttrCanSign, yes.clone()),
            (
                kSecUseAuthenticationUI,
                string(kSecUseAuthenticationUISkip).as_CFType(),
            ),
            (kSecUseDataProtectionKeychain, yes.clone()),
        ];
        let update_query = dict(&fields, group.as_ref());
        fields.push((kSecReturnRef, yes.clone()));
        let query = dict(&fields, group.as_ref());
        let key = if let Some(key) = lookup(&query)? {
            let attrs = dict(
                &[(
                    kSecAttrAccessible,
                    string(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly).as_CFType(),
                )],
                None,
            );
            // The reference treats a failed accessibility update as nonfatal.
            SecItemUpdate(
                update_query.as_concrete_TypeRef(),
                attrs.as_concrete_TypeRef(),
            );
            key
        } else {
            let private = dict(
                &[
                    (kSecAttrIsPermanent, yes.clone()),
                    (kSecAttrLabel, label),
                    (kSecAttrApplicationTag, tag),
                ],
                None,
            );
            let params = dict(
                &[
                    (kSecAttrKeyType, kind),
                    (kSecAttrKeySizeInBits, CFNumber::from(256i32).as_CFType()),
                    (kSecAttrCanEncrypt, no.clone()),
                    (kSecAttrCanDecrypt, no.clone()),
                    (kSecAttrCanWrap, no.clone()),
                    (kSecAttrCanUnwrap, no),
                    (
                        kSecAttrAccessible,
                        string(kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly).as_CFType(),
                    ),
                    (kSecUseDataProtectionKeychain, yes),
                    (kSecPrivateKeyAttrs, private.as_CFType()),
                ],
                group.as_ref(),
            );
            let new_key = SecKeyCreateRandomKey(params.as_concrete_TypeRef(), ptr::null_mut());
            if new_key.is_null() {
                lookup(&query)?.ok_or(Error)?
            } else {
                CFType::wrap_under_create_rule(new_key.cast())
            }
        };
        if key.type_of() != SecKeyGetTypeID() {
            return Err(Error);
        }
        let raw =
            SecKeyCopyExternalRepresentation(key.as_CFTypeRef() as SecKeyRef, ptr::null_mut());
        if raw.is_null() {
            return Err(Error);
        }
        CFData::wrap_under_create_rule(raw)
    };
    let bytes = data.bytes();
    if bytes.len() != 97 || bytes[0] != 4 {
        return Err(Error);
    }
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&bytes[65..]);
    // Security.framework allocates software EC private-key exports with its
    // zeroizing allocator. Release the CFData as soon as the scalar is copied.
    drop(data);
    cached.insert(session.to_owned(), key.clone());
    Ok(key)
}

pub fn delete_p256(session: &str) -> Result<bool, Error> {
    let mut cached = cache().lock().map_err(|_| Error)?;
    cached.remove(session);
    let id = format!("{session}-2-1");
    let group = configured_group()?;
    let tag = CFData::from_buffer(format!("discord-secure-frames-key-{id}").as_bytes()).as_CFType();
    let account = CFString::new(&id).as_CFType();
    let protection = CFBoolean::true_value().as_CFType();
    // SAFETY: native constants and retained dictionary values stay live for each call.
    let results = unsafe {
        let key = dict(
            &[
                (kSecClass, string(kSecClassKey).as_CFType()),
                (kSecAttrApplicationTag, tag),
                (kSecUseDataProtectionKeychain, protection.clone()),
            ],
            group.as_ref(),
        );
        let generic = dict(
            &[
                (kSecClass, string(kSecClassGenericPassword).as_CFType()),
                (
                    kSecAttrService,
                    CFString::new("Discord Secure Frames Key").as_CFType(),
                ),
                (kSecAttrAccount, account),
                (kSecUseDataProtectionKeychain, protection),
            ],
            group.as_ref(),
        );
        [
            SecItemDelete(key.as_concrete_TypeRef()),
            SecItemDelete(generic.as_concrete_TypeRef()),
        ]
    };
    if results.iter().any(|s| !matches!(*s, 0 | ITEM_NOT_FOUND)) {
        return Err(Error);
    }
    Ok(results.contains(&0))
}
