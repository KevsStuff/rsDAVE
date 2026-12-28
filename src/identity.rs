//! Portable signing identities. Applications choose their protected storage.
use crate::session::SessionError;
use base64ct::{Base64UrlUnpadded, Encoding};
use mls_rs::crypto::SignatureSecretKey;
use rsdave_boringssl::P256;
use serde::Deserialize;
use std::{borrow::Cow, collections::BTreeMap, sync::Arc};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use tls_codec::{Serialize, Size, VLByteSlice};
use zeroize::Zeroize;

#[cfg(target_os = "linux")]
#[path = "identity_generic.rs"]
mod generic;

#[cfg(any(
    target_os = "windows",
    target_os = "linux",
    all(target_os = "macos", feature = "apple-keychain")
))]
fn validate_persisted_id(session_id: &str) -> Result<(), SessionError> {
    if session_id.contains('\0') {
        return Err(SessionError::Identity);
    }
    #[cfg(any(target_os = "windows", target_os = "linux"))]
    if session_id.contains(['/', '\\', ':']) || matches!(session_id, "." | "..") {
        return Err(SessionError::Identity);
    }
    Ok(())
}

/// A P-256 signing identity. No `Debug` or implicit cloning exposes its secret.
/// Importing an identity never reuses HPKE init keys or media nonces.
pub struct SigningIdentity(pub(crate) Arc<P256>);

struct Jwk<'a> {
    kty: Cow<'a, str>,
    crv: Cow<'a, str>,
    d: Cow<'a, str>,
}

impl Drop for Jwk<'_> {
    fn drop(&mut self) {
        if let Cow::Owned(d) = &mut self.d {
            d.zeroize();
        }
    }
}

impl SigningIdentity {
    pub fn generate() -> Self {
        Self::try_generate().expect("P-256 key generation")
    }

    /// Generate an identity and report a platform crypto failure to the caller.
    pub fn try_generate() -> Result<Self, SessionError> {
        P256::generate()
            .map(|key| Self(Arc::new(key)))
            .map_err(|_| SessionError::Identity)
    }

    /// Load or create libdave's persisted identity for an authentication session.
    /// File-backed storage requires a filename component. Storage errors are returned.
    /// On Linux, provision a new identity with one backend before starting both
    /// rsDAVE and libdave. Their first-time creation locks are not shared.
    #[cfg(any(
        target_os = "windows",
        target_os = "linux",
        all(target_os = "macos", feature = "apple-keychain")
    ))]
    pub fn load_or_create_persisted(session_id: &str) -> Result<Self, SessionError> {
        validate_persisted_id(session_id)?;
        #[cfg(any(
            target_os = "windows",
            all(target_os = "macos", feature = "apple-keychain")
        ))]
        {
            let secret = rsdave_boringssl::load_or_create_p256(session_id)
                .map_err(|_| SessionError::Identity)?;
            Self::from_bytes(&secret)
        }
        #[cfg(target_os = "linux")]
        {
            generic::load_or_create(session_id)
        }
    }

    /// Delete the platform identity for an authentication session.
    #[cfg(any(
        target_os = "windows",
        target_os = "linux",
        all(target_os = "macos", feature = "apple-keychain")
    ))]
    pub fn delete_persisted(session_id: &str) -> Result<bool, SessionError> {
        validate_persisted_id(session_id)?;
        #[cfg(target_os = "windows")]
        {
            let native = rsdave_boringssl::delete_p256(session_id);
            let Some(base) = std::env::var_os("LOCALAPPDATA") else {
                return native.map_err(|_| SessionError::Identity);
            };
            let path = std::path::PathBuf::from(base)
                .join("Discord Key Storage")
                .join(format!("{session_id}-2-1.key"));
            let generic = match std::fs::remove_file(path) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => return Err(SessionError::Identity),
            };
            Ok(native.map_err(|_| SessionError::Identity)? || generic)
        }
        #[cfg(all(target_os = "macos", feature = "apple-keychain"))]
        {
            rsdave_boringssl::delete_p256(session_id).map_err(|_| SessionError::Identity)
        }
        #[cfg(target_os = "linux")]
        {
            generic::delete(session_id)
        }
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, SessionError> {
        P256::from_secret(bytes)
            .map(|key| Self(Arc::new(key)))
            .map_err(|_| SessionError::Identity)
    }

    /// Import a private P-256 JWK, deriving the public point from its scalar.
    /// Like libdave, this requires an x field but ignores its value and any y field.
    /// Accepts URL/standard Base64 components, with optional padding, like native.
    pub fn from_jwk(jwk: &str) -> Result<Self, SessionError> {
        #[derive(Deserialize)]
        struct Field<'a>(#[serde(borrow)] Cow<'a, str>);
        // The native JSON parser keeps the last occurrence of a field. Borrow raw
        // values so duplicate private scalars are not copied into temporary strings.
        let fields: BTreeMap<String, &serde_json::value::RawValue> =
            serde_json::from_str(jwk.strip_prefix('\u{feff}').unwrap_or(jwk))
                .map_err(|_| SessionError::Identity)?;
        let field = |name: &str| -> Result<Cow<'_, str>, SessionError> {
            let raw = fields.get(name).ok_or(SessionError::Identity)?;
            serde_json::from_str::<Field<'_>>(raw.get())
                .map(|value| value.0)
                .map_err(|_| SessionError::Identity)
        };
        // libdave requires x to exist but derives both coordinates from d.
        // Supplied coordinates are not validated; retain this for compatibility.
        if !fields.contains_key("x") {
            return Err(SessionError::Identity);
        }
        let jwk = Jwk {
            kty: field("kty")?,
            crv: field("crv")?,
            d: field("d")?,
        };
        if jwk.kty != "EC" || jwk.crv != "P-256" {
            return Err(SessionError::Identity);
        }
        let decode = |value: &str| -> Result<zeroize::Zeroizing<[u8; 32]>, SessionError> {
            let decoded = decode_base64(value)?;
            let bytes = decoded.as_slice();
            let prefix_len = bytes.len().saturating_sub(32);
            if bytes[..prefix_len]
                .iter()
                .fold(0u8, |acc, &byte| acc | byte)
                != 0
            {
                return Err(SessionError::Identity);
            }
            let bytes = &bytes[prefix_len..];
            let mut decoded = zeroize::Zeroizing::new([0; 32]);
            decoded[32 - bytes.len()..].copy_from_slice(bytes);
            Ok(decoded)
        };
        let d = decode(&jwk.d)?;
        Self::from_bytes(&d)
    }

    /// Export private key material in libdave's exact JWK field order.
    pub fn to_jwk(&self) -> String {
        self.try_to_jwk().expect("validated P-256 identity")
    }

    pub fn try_to_jwk(&self) -> Result<String, SessionError> {
        let d = self.0.secret().map_err(|_| SessionError::Identity)?;
        let public = self.try_public_key()?;
        let mut encoded_d = zeroize::Zeroizing::new([0; 43]);
        let mut encoded_x = [0; 43];
        let mut encoded_y = [0; 43];
        Ok(format!(
            r#"{{"crv":"P-256","d":"{}","kty":"EC","x":"{}","y":"{}"}}"#,
            Base64UrlUnpadded::encode(d.as_ref(), &mut encoded_d[..]).expect("P-256 scalar"),
            Base64UrlUnpadded::encode(&public[1..33], &mut encoded_x).expect("P-256 x"),
            Base64UrlUnpadded::encode(&public[33..], &mut encoded_y).expect("P-256 y"),
        ))
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.0.public().expect("validated P-256 key")
    }

    /// Prove possession for this authentication session, using libdave's
    /// `DiscordSelfSignature` MLS label and `session_id + ':' + public_key`.
    /// This binds a key to a supplied session string; it is not a trusted-user
    /// certificate or proof that a server assigned that identity.
    pub fn self_signature(&self, session_id: &str) -> Result<Vec<u8>, SessionError> {
        let public = self.try_public_key()?;
        self.0
            .sign(&self_signature_content(session_id, public.as_ref())?)
            .map_err(|_| SessionError::Identity)
    }

    pub fn try_public_key(&self) -> Result<Vec<u8>, SessionError> {
        self.0.public().map_err(|_| SessionError::Identity)
    }

    pub(crate) fn signer(&self) -> Result<SignatureSecretKey, SessionError> {
        Ok(self
            .0
            .secret()
            .map_err(|_| SessionError::Identity)?
            .to_vec()
            .into())
    }

    pub(crate) fn share_for_session(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

pub(crate) fn decode_base64(value: &str) -> Result<zeroize::Zeroizing<Vec<u8>>, SessionError> {
    if value.is_empty() {
        return Err(SessionError::Identity);
    }
    // libdave pads to a four-character boundary, decodes '=' as zero,
    // then removes at most two trailing padding bytes. Nonstandard
    // padding can therefore change the scalar; retain this for parity.
    let added = (4 - value.len() % 4) % 4;
    let trailing = value.bytes().rev().take_while(|&byte| byte == b'=').count();
    let trim = (trailing + added).min(2);
    let decoded_len = value.len().div_ceil(4) * 3;
    let mut decoded = zeroize::Zeroizing::new(Vec::with_capacity(decoded_len));
    let mut valid = Choice::from(1);
    for chunk in value.as_bytes().chunks(4) {
        let mut sextets = zeroize::Zeroizing::new([0u8; 4]);
        for (index, &byte) in chunk.iter().enumerate() {
            let upper = !byte.ct_lt(&b'A') & !b'Z'.ct_lt(&byte);
            let lower = !byte.ct_lt(&b'a') & !b'z'.ct_lt(&byte);
            let digit = !byte.ct_lt(&b'0') & !b'9'.ct_lt(&byte);
            let plus = byte.ct_eq(&b'+') | byte.ct_eq(&b'-');
            let slash = byte.ct_eq(&b'/') | byte.ct_eq(&b'_');
            let padding = byte.ct_eq(&b'=');
            valid &= upper | lower | digit | plus | slash | padding;
            let mut value = u8::conditional_select(&0, &byte.wrapping_sub(b'A'), upper);
            value =
                u8::conditional_select(&value, &byte.wrapping_sub(b'a').wrapping_add(26), lower);
            value =
                u8::conditional_select(&value, &byte.wrapping_sub(b'0').wrapping_add(52), digit);
            value = u8::conditional_select(&value, &62, plus);
            value = u8::conditional_select(&value, &63, slash);
            sextets[index] = value;
        }
        decoded.push(sextets[0] << 2 | sextets[1] >> 4);
        decoded.push(sextets[1] << 4 | sextets[2] >> 2);
        decoded.push(sextets[2] << 6 | sextets[3]);
    }
    if !bool::from(valid) {
        return Err(SessionError::Identity);
    }
    let length = decoded
        .len()
        .checked_sub(trim)
        .ok_or(SessionError::Identity)?;
    decoded.truncate(length);
    Ok(decoded)
}

fn self_signature_content(session_id: &str, public: &[u8]) -> Result<Vec<u8>, SessionError> {
    if !matches!(public, [4, ..] if public.len() == 65)
        && !matches!(public, [2 | 3, ..] if public.len() == 33)
    {
        return Err(SessionError::Identity);
    }
    let content_len = session_id
        .len()
        .checked_add(1 + public.len())
        .ok_or(SessionError::Encoding)?;
    let mut length = [0; 4];
    let length_len = tls_codec::vlen::write_length(&mut &mut length[..], content_len)
        .map_err(|_| SessionError::Encoding)?;
    let label = VLByteSlice(b"MLS 1.0 DiscordSelfSignature");
    let mut encoded = Vec::with_capacity(label.tls_serialized_len() + length_len + content_len);
    label
        .tls_serialize(&mut encoded)
        .map_err(|_| SessionError::Encoding)?;
    encoded.extend_from_slice(&length[..length_len]);
    encoded.extend_from_slice(session_id.as_bytes());
    encoded.push(b':');
    encoded.extend_from_slice(public);
    Ok(encoded)
}

/// Verify a P-256 DER self-signature over the supplied compressed or
/// uncompressed public key bytes, without trusting the claimed user.
pub fn verify_self_signature(
    session_id: &str,
    public: &[u8],
    signature: &[u8],
) -> Result<(), SessionError> {
    if signature.len() > 72 {
        return Err(SessionError::Identity);
    }
    P256::from_public(public)
        .map_err(|_| SessionError::Identity)?
        .verify(signature, &self_signature_content(session_id, public)?)
        .map_err(|_| SessionError::Identity)
}

#[cfg(test)]
#[path = "../tests/unit/identity.rs"]
mod tests;
