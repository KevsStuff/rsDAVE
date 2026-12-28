//! BoringSSL verification for the fixed non-native curves used by libdave.
use crate::{Error, ffi::*};
use std::ptr::{self, NonNull};

#[derive(Clone, Copy)]
pub(crate) enum Curve {
    Secp256k1,
    BrainpoolP256r1,
    BrainpoolP256t1,
    BrainpoolP384r1,
    BrainpoolP384t1,
}
impl Curve {
    fn parameters(self) -> &'static [u8] {
        match self {
            Self::Secp256k1 => include_bytes!("ec_parameters/secp256k1.der"),
            Self::BrainpoolP256r1 => include_bytes!("ec_parameters/brainpoolP256r1.der"),
            Self::BrainpoolP256t1 => include_bytes!("ec_parameters/brainpoolP256t1.der"),
            Self::BrainpoolP384r1 => include_bytes!("ec_parameters/brainpoolP384r1.der"),
            Self::BrainpoolP384t1 => include_bytes!("ec_parameters/brainpoolP384t1.der"),
        }
    }
}

// This decoder reads only the checked-in, trusted parameter files above; inputs
// from certificates select a Curve but are never used as domain parameters.
fn field<'a>(input: &mut &'a [u8], tag: u8) -> Result<&'a [u8], Error> {
    let (&actual, rest) = input.split_first().ok_or(Error)?;
    if actual != tag {
        return Err(Error);
    }
    let (&first, mut rest) = rest.split_first().ok_or(Error)?;
    let len = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > std::mem::size_of::<usize>() || count > rest.len() {
            return Err(Error);
        }
        let (length, remaining) = rest.split_at(count);
        rest = remaining;
        length
            .iter()
            .try_fold(0usize, |n, b| {
                n.checked_mul(256)?.checked_add(usize::from(*b))
            })
            .ok_or(Error)?
    };
    let value = rest.get(..len).ok_or(Error)?;
    *input = rest.get(len..).ok_or(Error)?;
    Ok(value)
}

struct Big(NonNull<BIGNUM>);
impl Big {
    fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        // SAFETY: bytes is live for its exact length; null requests a new owned BIGNUM.
        NonNull::new(unsafe { BN_bin2bn(bytes.as_ptr(), bytes.len(), ptr::null_mut()) })
            .map(Self)
            .ok_or(Error)
    }
}
impl Drop for Big {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns one BIGNUM.
        unsafe { BN_free(self.0.as_ptr()) };
    }
}
struct Group(NonNull<EC_GROUP>);
impl Drop for Group {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns one group reference.
        unsafe { EC_GROUP_free(self.0.as_ptr()) };
    }
}
struct Point(NonNull<EC_POINT>);
impl Drop for Point {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns one EC_POINT.
        unsafe { EC_POINT_free(self.0.as_ptr()) };
    }
}
pub(crate) struct Key(NonNull<EC_KEY>);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns one EC_KEY.
        unsafe { EC_KEY_free(self.0.as_ptr()) };
    }
}
impl Group {
    fn new(curve: Curve) -> Result<Self, Error> {
        let mut encoded = curve.parameters();
        let mut sequence = field(&mut encoded, 0x30)?;
        if !encoded.is_empty() || field(&mut sequence, 0x02)? != [1] {
            return Err(Error);
        }
        let mut prime_field = field(&mut sequence, 0x30)?;
        if field(&mut prime_field, 0x06)? != [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x01, 0x01] {
            return Err(Error);
        }
        let prime = Big::from_bytes(field(&mut prime_field, 0x02)?)?;
        if !prime_field.is_empty() {
            return Err(Error);
        }
        let mut curve_params = field(&mut sequence, 0x30)?;
        let a = Big::from_bytes(field(&mut curve_params, 0x04)?)?;
        let b = Big::from_bytes(field(&mut curve_params, 0x04)?)?;
        if !curve_params.is_empty() {
            return Err(Error);
        }
        let generator = field(&mut sequence, 0x04)?;
        if generator.first() != Some(&4) || generator.len() < 3 || generator.len() % 2 != 1 {
            return Err(Error);
        }
        let length = (generator.len() - 1) / 2;
        let x = Big::from_bytes(&generator[1..1 + length])?;
        let y = Big::from_bytes(&generator[1 + length..])?;
        let order = Big::from_bytes(field(&mut sequence, 0x02)?)?;
        if field(&mut sequence, 0x02)? != [1] || !sequence.is_empty() {
            return Err(Error);
        }
        // SAFETY: The values come exclusively from the fixed checked-in trusted curve files.
        let group = Group(
            NonNull::new(unsafe {
                EC_GROUP_new_curve_GFp(
                    prime.0.as_ptr(),
                    a.0.as_ptr(),
                    b.0.as_ptr(),
                    ptr::null_mut(),
                )
            })
            .ok_or(Error)?,
        );
        // SAFETY: group remains live while its newly allocated generator is constructed.
        let point = Point(NonNull::new(unsafe { EC_POINT_new(group.0.as_ptr()) }).ok_or(Error)?);
        // SAFETY: All pointers refer to live objects; generator and order match the trusted group.
        let valid_group = unsafe {
            EC_POINT_set_affine_coordinates_GFp(
                group.0.as_ptr(),
                point.0.as_ptr(),
                x.0.as_ptr(),
                y.0.as_ptr(),
                ptr::null_mut(),
            ) == 1
                && EC_GROUP_set_generator(
                    group.0.as_ptr(),
                    point.0.as_ptr(),
                    order.0.as_ptr(),
                    BN_value_one(),
                ) == 1
        };
        if !valid_group {
            return Err(Error);
        }
        Ok(group)
    }
}

impl Key {
    pub(crate) fn new(curve: Curve, public: &[u8]) -> Result<Self, Error> {
        thread_local! {
            static GROUPS: std::cell::RefCell<[Option<Group>;5]> = const {std::cell::RefCell::new([const {None};5])};
        }
        GROUPS.with(|groups| {
            let mut groups = groups.borrow_mut();
            let slot = &mut groups[curve as usize];
            if slot.is_none() {
                *slot = Some(Group::new(curve)?);
            }
            Self::from_group(slot.as_ref().ok_or(Error)?, public)
        })
    }

    fn from_group(group: &Group, public: &[u8]) -> Result<Self, Error> {
        // SAFETY: EC_KEY_new returns a new owned key.
        let key = Self(NonNull::new(unsafe { EC_KEY_new() }).ok_or(Error)?);
        // SAFETY: The key takes a group reference; public is a live bounded SEC1 point.
        let valid_key = unsafe {
            EC_KEY_set_group(key.0.as_ptr(), group.0.as_ptr()) == 1
                && EC_KEY_oct2key(
                    key.0.as_ptr(),
                    public.as_ptr(),
                    public.len(),
                    ptr::null_mut(),
                ) == 1
                && EC_KEY_check_key(key.0.as_ptr()) == 1
        };
        if !valid_key {
            return Err(Error);
        }
        Ok(key)
    }
    pub(crate) fn verify(&self, hash: &[u8], signature: &[u8]) -> Result<(), Error> {
        // SAFETY: The key owns a live, fully initialized curve group.
        let max_len = unsafe { ECDSA_size(self.0.as_ptr()) };
        if max_len == 0 || signature.len() > max_len {
            return Err(Error);
        }
        // SAFETY: The key and both exact-length slices remain live for the verification.
        if unsafe {
            ECDSA_verify(
                0,
                hash.as_ptr(),
                hash.len(),
                signature.as_ptr(),
                signature.len(),
                self.0.as_ptr(),
            )
        } == 1
        {
            Ok(())
        } else {
            Err(Error)
        }
    }
}
