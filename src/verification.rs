//! Public verification helpers matching libdave's JS utilities.
use base64ct::{Base64, Encoding};
use std::fmt::{self, Write};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerificationError {
    UnsupportedVersion,
    EmptyKey,
    InvalidGroupSize,
    InvalidLength,
    Scrypt,
}

impl fmt::Display for VerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for VerificationError {}

/// Format the first `desired_length` bytes as fixed-width decimal groups.
/// Each group consumes `group_size` big-endian bytes, modulo 10^group_size.
/// Groups are concatenated without separators. Group size must be 1..=8, matching native JS.
pub fn generate_displayable_code(
    data: &[u8],
    desired_length: usize,
    group_size: usize,
) -> Result<String, VerificationError> {
    if !(1..=8).contains(&group_size) {
        return Err(VerificationError::InvalidGroupSize);
    }
    if desired_length > data.len() || !desired_length.is_multiple_of(group_size) {
        return Err(VerificationError::InvalidLength);
    }
    let modulus = 10u64.pow(group_size as u32);
    let mut output = String::with_capacity(desired_length);
    for group in data[..desired_length].chunks_exact(group_size) {
        let value = group
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte))
            % modulus;
        write!(output, "{value:0group_size$}").unwrap();
    }
    Ok(output)
}

/// Version-zero fingerprint bytes: BE16 version, raw key, BE64 user ID.
/// Like the JS helper, this accepts any nonempty key bytes, not just P-256 points.
pub fn generate_key_fingerprint(
    version: u16,
    key: &[u8],
    user_id: u64,
) -> Result<Vec<u8>, VerificationError> {
    if version != 0 {
        return Err(VerificationError::UnsupportedVersion);
    }
    if key.is_empty() {
        return Err(VerificationError::EmptyKey);
    }
    let mut output = Vec::with_capacity(10 + key.len());
    output.extend_from_slice(&version.to_be_bytes());
    output.extend_from_slice(key);
    output.extend_from_slice(&user_id.to_be_bytes());
    Ok(output)
}

/// Version-zero pairwise fingerprint for arbitrary nonempty raw public keys.
/// Uses native scrypt parameters; runs synchronously using about 16 MiB.
pub fn generate_pairwise_fingerprint(
    version: u16,
    key_a: &[u8],
    user_a: u64,
    key_b: &[u8],
    user_b: u64,
) -> Result<[u8; 64], VerificationError> {
    if version != 0 {
        return Err(VerificationError::UnsupportedVersion);
    }
    if key_a.is_empty() || key_b.is_empty() {
        return Err(VerificationError::EmptyKey);
    }
    pairwise_from_keys(version, key_a, user_a, key_b, user_b)
}

/// Compute libdave's pairwise fingerprint for the supplied version and public keys.
/// This synchronous scrypt operation uses approximately 16 MiB.
pub fn pairwise_from_keys(
    version: u16,
    key_a: &[u8],
    user_a: u64,
    key_b: &[u8],
    user_b: u64,
) -> Result<[u8; 64], VerificationError> {
    let user_a = user_a.to_be_bytes();
    let user_b = user_b.to_be_bytes();
    // The common version prefix cannot affect the fingerprint ordering.
    let order = key_a.iter().chain(&user_a).cmp(key_b.iter().chain(&user_b));
    let mut fingerprints = [(key_a, user_a), (key_b, user_b)];
    if order.is_gt() {
        fingerprints.swap(0, 1);
    }
    let mut password = Vec::with_capacity(20 + key_a.len() + key_b.len());
    for (key, user) in fingerprints {
        password.extend_from_slice(&version.to_be_bytes());
        password.extend_from_slice(key);
        password.extend_from_slice(&user);
    }
    let salt = [
        0x24, 0xca, 0xb1, 0x7a, 0x7a, 0xf8, 0xec, 0x2b, 0x82, 0xb4, 0x12, 0xb9, 0x2d, 0xab, 0x19,
        0x2e,
    ];
    let mut output = [0; 64];
    rsdave_boringssl::scrypt(&password, &salt, 14, 8, 2, &mut output)
        .map_err(|_| VerificationError::Scrypt)?;
    Ok(output)
}

/// Standard padded Base64, matching libdave's serializeKey (not Base64url/JWK).
pub fn serialize_key(data: &[u8]) -> String {
    Base64::encode_string(data)
}
