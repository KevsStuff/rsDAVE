use crate::Error;

#[path = "custom_ec.rs"]
pub(super) mod custom_ec;
#[path = "ed448_compat.rs"]
pub(super) mod ed448_compat;
#[path = "x509_ber.rs"]
mod x509_ber;

// Reject noncanonical Edwards encodings before invoking RustCrypto's decoder.
#[cfg(feature = "x509")]
fn canonical_ed448_point(point: &[u8]) -> bool {
    const PRIME: [u8; 56] = {
        let mut p = [0xff; 56];
        p[28] = 0xfe;
        p
    };
    point.len() == 57
        && point[56] & 0x7f == 0
        && point[..56].iter().rev().cmp(PRIME.iter().rev()).is_lt()
}

#[cfg(all(test, feature = "x509"))]
mod ed448_encoding_tests {
    use super::canonical_ed448_point;

    #[test]
    fn ed448_rejects_reserved_bits_and_coordinates_outside_field() {
        let mut point = [0xff; 57];
        point[28] = 0xfe;
        point[56] = 0;
        assert!(!canonical_ed448_point(&point)); // y = p
        point[0] -= 1;
        assert!(canonical_ed448_point(&point)); // y = p - 1
        point[56] = 0x80;
        assert!(canonical_ed448_point(&point)); // sign bit
        point[56] |= 1;
        assert!(!canonical_ed448_point(&point));
        assert!(!canonical_ed448_point(&point[..56]));
    }
}

/// Parse an ordered X.509 chain and verify each certificate with its parent.
/// The final certificate is not required to be self-signed or trusted.
#[cfg(feature = "x509")]
pub fn validate_x509_chain(chain: &[impl AsRef<[u8]>]) -> Result<(), Error> {
    struct SignedFields<'a> {
        ed448_signature: bool,
        signature_nid: u32,
        algorithms_match: bool,
        signed: &'a [u8],
        signature: Option<&'a [u8]>,
    }

    if chain.is_empty() {
        return Err(Error);
    }
    let mut child: Option<SignedFields> = None;
    for bytes in chain {
        let bytes = bytes.as_ref();
        let fields = x509_ber::validate_fields(bytes).map_err(|_| Error)?;
        let key = x509_ber::certificate_key::Key::parse(&fields.public_key)?;
        if fields.signature_nid == 0 && !fields.ed448_signature {
            return Err(Error);
        }
        if let Some(child) = child {
            if !child.algorithms_match {
                return Err(Error);
            }
            let signature = child.signature.filter(|s| !s.is_empty()).ok_or(Error)?;
            key.verify(
                child.signature_nid,
                child.ed448_signature,
                signature,
                child.signed,
            )?;
        }
        child = Some(SignedFields {
            ed448_signature: fields.ed448_signature,
            signature_nid: fields.signature_nid,
            algorithms_match: fields.algorithms_match,
            signed: fields.signed,
            signature: fields.signature,
        });
    }
    Ok(())
}

/// Validate an encoded P-384 public point using the pinned provider.
#[cfg(feature = "x509")]
pub fn validate_p384_public(point: &[u8]) -> Result<(), Error> {
    x509_ber::certificate_key::validate_p384(point)
}
