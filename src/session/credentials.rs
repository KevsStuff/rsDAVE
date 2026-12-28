//! Credential encodings used by the pinned MLS++ external sender.
use crate::identity::decode_base64;
use mls_rs_codec::{MlsDecode, VarInt};
use mls_rs_core::identity::Credential;
use serde_json::Value;

const USER_INFO: u16 = 0xfe00;
const MULTI: u16 = 0xff00;

pub(super) fn valid(credential: &Credential) -> bool {
    match credential {
        Credential::Basic(_) => true,
        Credential::X509(chain) => rsdave_boringssl::validate_x509_chain(chain).is_ok(),
        Credential::Custom(c) => match *c.credential_type {
            USER_INFO => userinfo(&c.data).is_some(),
            MULTI => multi(&c.data).is_some(),
            _ => false,
        },
        _ => false,
    }
}

fn vector<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u32::from(VarInt::mls_decode(input).ok()?) as usize;
    let (value, rest) = input.split_at_checked(n)?;
    *input = rest;
    Some(value)
}

fn multi(data: &[u8]) -> Option<()> {
    // Each cursor borrows the original input. Native configuration decodes
    // bindings without verifying signatures against a member identity.
    let mut pending = vec![data];
    while let Some(cursor) = pending.last_mut() {
        if cursor.is_empty() {
            pending.pop();
            continue;
        }
        let _suite = u16::mls_decode(cursor).ok()?;
        let kind = u16::mls_decode(cursor).ok()?;
        let body = vector(cursor)?;
        let _public_key = vector(cursor)?;
        let _signature = vector(cursor)?;
        match kind {
            1 => {}
            2 => {
                let mut rest = body;
                let mut certs = Vec::new();
                while !rest.is_empty() {
                    certs.push(vector(&mut rest)?);
                }
                rsdave_boringssl::validate_x509_chain(&certs).ok()?;
            }
            USER_INFO => userinfo(body)?,
            MULTI => pending.push(body),
            _ => return None,
        }
    }
    Some(())
}

fn json(segment: &str) -> Option<Value> {
    let decoded = decode_base64(segment).ok()?;
    serde_json::from_slice(decoded.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&decoded)).ok()
}
fn fields(value: &Value, names: &[&str], predicate: fn(&Value) -> bool) -> bool {
    names
        .iter()
        .all(|name| value.get(*name).is_none_or(predicate))
}

fn userinfo(jwt: &[u8]) -> Option<()> {
    let jwt = std::str::from_utf8(jwt).ok()?;
    let (header, tail) = jwt.split_once('.')?;
    let (payload, signature) = tail.rsplit_once('.')?;
    let header = json(header)?;
    let payload = json(payload)?;
    let sig = decode_base64(signature).ok()?;
    match header.get("alg")?.as_str()? {
        "ES256" | "ES384" | "ES512"
            if !sig.is_empty() && sig.len() <= 250 && sig.len().is_multiple_of(2) => {}
        "Ed25519" | "Ed448" | "RS256" | "RS384" | "RS512" => {}
        _ => return None,
    }
    if !fields(&header, &["kid"], Value::is_string)
        || !payload.get("iss")?.is_string()
        || !payload.get("nbf")?.is_number()
        || !payload.get("exp")?.is_number()
    {
        return None;
    }
    let vc = payload.get("vc")?;
    if vc.get("@context")?.as_array()?.as_slice() != ["https://www.w3.org/2018/credentials/v1"]
        || vc.get("type")?.as_array()?.as_slice() != ["VerifiableCredential", "UserInfoCredential"]
    {
        return None;
    }
    let subject = vc.get("credentialSubject")?;
    if !fields(
        subject,
        &[
            "sub",
            "name",
            "given_name",
            "family_name",
            "middle_name",
            "nickname",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "email",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "phone_number",
        ],
        Value::is_string,
    ) || !fields(
        subject,
        &["email_verified", "phone_number_verified"],
        Value::is_boolean,
    ) || !fields(subject, &["updated_at"], Value::is_number)
    {
        return None;
    }
    if let Some(address) = subject.get("address")
        && !fields(
            address,
            &[
                "formatted",
                "street_address",
                "locality",
                "region",
                "postal_code",
                "country",
            ],
            Value::is_string,
        )
    {
        return None;
    }
    let key = json(subject.get("id")?.as_str()?.strip_prefix("did:jwk:")?)?;
    if !fields(&key, &["kid"], Value::is_string) {
        return None;
    }
    let x = decode_base64(key.get("x")?.as_str()?).ok()?;
    let y = match key.get("y") {
        Some(y) => {
            let y = y.as_str()?;
            if y.is_empty() {
                None
            } else {
                Some(decode_base64(y).ok()?)
            }
        }
        None => None,
    };
    match (key.get("kty")?.as_str()?, key.get("crv")?.as_str()?) {
        ("OKP", "Ed25519") if x.len() == 32 => Some(()),
        ("OKP", "Ed448") if x.len() == 57 => Some(()),
        ("EC", curve @ ("P-256" | "P-384")) => {
            let width: usize = if curve == "P-256" { 32 } else { 48 };
            let mut point = vec![0; 1 + 2 * width];
            point[0] = 4;
            for (component, out) in [
                x.as_slice(),
                y.as_deref().map(Vec::as_slice).unwrap_or_default(),
            ]
            .into_iter()
            .zip(point[1..].chunks_mut(width))
            {
                let start = component
                    .iter()
                    .position(|&n| n != 0)
                    .unwrap_or(component.len());
                let significant = &component[start..];
                let offset = width.checked_sub(significant.len())?;
                out[offset..].copy_from_slice(significant);
            }
            if width == 32 {
                rsdave_boringssl::P256::from_public(&point).ok().map(drop)
            } else {
                rsdave_boringssl::validate_p384_public(&point).ok()
            }
        }
        _ => None,
    }
}
