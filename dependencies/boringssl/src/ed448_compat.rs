//! Ed448 verification for libdave-compatible mixed-order public points.
use crate::Error;
use ed448_goldilocks::{
    CompressedEdwardsY, EdwardsPoint, EdwardsScalar, WideEdwardsScalarBytes,
    elliptic_curve::group::Group,
    shake::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    },
};

pub(crate) fn verify(public: &[u8; 57], signature: &[u8], message: &[u8]) -> Result<(), Error> {
    let signature = ed448_goldilocks::Signature::from_slice(signature).map_err(|_| Error)?;
    let s_bytes = signature.s_bytes();
    if s_bytes[56] != 0 {
        return Err(Error);
    }
    let s = EdwardsScalar::from_canonical_bytes(s_bytes.into())
        .into_option()
        .ok_or(Error)?;
    // This constructor requires a prime-order point and rejects the identity.
    if let Ok(key) = ed448_goldilocks::VerifyingKey::from_bytes(public)
        && key.verify_raw(&signature, message).is_ok()
    {
        return Ok(());
    }

    // libdave accepts mixed-order points with the cofactored Ed448 equation.
    let decode = |encoded: &[u8; 57]| -> Result<EdwardsPoint, Error> {
        let affine = CompressedEdwardsY::from(*encoded)
            .decompress_unchecked()
            .into_option()
            .ok_or(Error)?;
        if !bool::from(affine.is_on_curve()) || affine.compress().to_bytes() != *encoded {
            return Err(Error);
        }
        Ok(affine.to_edwards())
    };
    let public_point = decode(public)?;
    // Reject every pure torsion issuer key. Otherwise the cofactor removes
    // the issuer from the verification equation and permits forgeries.
    if bool::from(public_point.double().double().is_identity()) {
        return Err(Error);
    }
    let r = decode(signature.r_bytes())?;
    // libdave rejects identity and order-two signature points.
    if bool::from(r.double().is_identity()) {
        return Err(Error);
    }
    let mut hash = Shake256::default();
    hash.update(b"SigEd448");
    hash.update(&[0, 0]);
    hash.update(signature.r_bytes());
    hash.update(public);
    hash.update(message);
    let mut wide = WideEdwardsScalarBytes::default();
    hash.finalize_xof().read(&mut wide);
    let challenge = EdwardsScalar::from_bytes_mod_order_wide(&wide);
    let left = (EdwardsPoint::GENERATOR * s).double().double();
    let right = (r + public_point * challenge).double().double();
    if left == right { Ok(()) } else { Err(Error) }
}
