//! Checked parsing of explicit EC parameter cofactors.

use super::Node;

// Coefficients are unsigned octet strings; OpenSSL reduces them modulo the
// trusted field prime when constructing an explicit curve.
fn coefficient_matches(actual: &[u8], trusted: &[u8], prime: &[u8]) -> bool {
    if actual
        .iter()
        .skip_while(|&&byte| byte == 0)
        .eq(trusted.iter().skip_while(|&&byte| byte == 0))
    {
        return true;
    }
    use crate::ffi::*;
    use std::ptr::{self, NonNull};
    struct Number(NonNull<BIGNUM>);
    impl Drop for Number {
        fn drop(&mut self) {
            // SAFETY: The wrapper owns the BIGNUM.
            unsafe { BN_free(self.0.as_ptr()) };
        }
    }
    struct Context(NonNull<BN_CTX>);
    impl Drop for Context {
        fn drop(&mut self) {
            // SAFETY: The wrapper owns the BN_CTX.
            unsafe { BN_CTX_free(self.0.as_ptr()) };
        }
    }
    let make = |bytes: &[u8]| {
        // SAFETY: bytes is readable for its exact length; null requests a new BIGNUM.
        NonNull::new(unsafe { BN_bin2bn(bytes.as_ptr(), bytes.len(), ptr::null_mut()) }).map(Number)
    };
    let (Some(actual), Some(trusted), Some(prime)) = (make(actual), make(trusted), make(prime))
    else {
        return false;
    };
    // SAFETY: Both functions return newly owned objects or null.
    let (Some(result), Some(ctx)) = (
        NonNull::new(unsafe { BN_new() }).map(Number),
        NonNull::new(unsafe { BN_CTX_new() }).map(Context),
    ) else {
        return false;
    };
    // SAFETY: All BIGNUMs and the context are live and result is exclusively owned.
    unsafe {
        BN_nnmod(
            result.0.as_ptr(),
            actual.0.as_ptr(),
            prime.0.as_ptr(),
            ctx.0.as_ptr(),
        ) == 1
            && BN_cmp(result.0.as_ptr(), trusted.0.as_ptr()) == 0
    }
}

/// Match the trusted curve without rewriting its BER representation.
pub(super) fn matches(encoded: &[u8], actual: &[Node], expected: &[u8], trusted: &[Node]) -> bool {
    fn fields<'a>(input: &'a [u8], nodes: &[Node], index: usize, tag: u8) -> Option<&'a [u8]> {
        let node = nodes.get(index)?;
        (input.get(node.tag.clone()) == Some(&[tag])).then(|| &input[node.content.clone()])
    }
    fn children(nodes: &[Node], index: usize) -> Option<&[usize]> {
        nodes.get(index)?.children.as_deref()
    }
    let Some(a) = children(actual, 0) else {
        return false;
    };
    let Some(b) = children(trusted, 0) else {
        return false;
    };
    if !(5..=6).contains(&a.len()) || b.len() != 6 {
        return false;
    }
    let Some(version) = fields(encoded, actual, a[0], 2) else {
        return false;
    };
    if version.is_empty()
        || version.len() > 8
        || (version.len() > 1
            && ((version[0] == 0 && version[1] & 0x80 == 0)
                || (version[0] == 0xff && version[1] & 0x80 != 0)))
    {
        return false;
    }
    if a.len() == 6 {
        let Some(cofactor) = fields(encoded, actual, a[5], 2) else {
            return false;
        };
        if cofactor.is_empty()
            || cofactor[0] & 0x80 != 0
            || (cofactor.len() > 1 && cofactor[0] == 0 && cofactor[1] & 0x80 == 0)
        {
            return false;
        }
    }
    if fields(expected, trusted, b[0], 2) != Some(&[1])
        || fields(expected, trusted, b[5], 2) != Some(&[1])
    {
        return false;
    }
    if encoded.get(actual[a[1]].tag.clone()) != Some(&[0x30])
        || expected.get(trusted[b[1]].tag.clone()) != Some(&[0x30])
    {
        return false;
    }
    let (Some(af), Some(bf)) = (children(actual, a[1]), children(trusted, b[1])) else {
        return false;
    };
    if af.len() != 2 || bf.len() != 2 {
        return false;
    }
    let prime_oid = Some(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 1, 1][..]);
    if fields(encoded, actual, af[0], 6) != prime_oid
        || fields(expected, trusted, bf[0], 6) != prime_oid
    {
        return false;
    }
    let Some(prime) = fields(expected, trusted, bf[1], 2) else {
        return false;
    };
    if fields(encoded, actual, af[1], 2) != Some(prime) {
        return false;
    }
    if encoded.get(actual[a[2]].tag.clone()) != Some(&[0x30])
        || expected.get(trusted[b[2]].tag.clone()) != Some(&[0x30])
    {
        return false;
    }
    let (Some(ac), Some(bc)) = (children(actual, a[2]), children(trusted, b[2])) else {
        return false;
    };
    if !(2..=3).contains(&ac.len()) || !(2..=3).contains(&bc.len()) {
        return false;
    }
    for index in 0..2 {
        let (Some(left), Some(right)) = (
            fields(encoded, actual, ac[index], 4),
            fields(expected, trusted, bc[index], 4),
        ) else {
            return false;
        };
        if !coefficient_matches(left, right, prime) {
            return false;
        }
    }
    for (input, nodes, curve) in [(encoded, actual, ac), (expected, trusted, bc)] {
        if curve.len() == 3 {
            let Some(seed) = fields(input, nodes, curve[2], 3) else {
                return false;
            };
            if seed.len() < 2 || seed[0] > 7 {
                return false;
            }
        }
    }
    let (Some(generator), Some(reference)) = (
        fields(encoded, actual, a[3], 4),
        fields(expected, trusted, b[3], 4),
    ) else {
        return false;
    };
    let equal = if generator == reference {
        true
    } else if reference.first() == Some(&4) && reference.len() > 1 && reference.len() % 2 == 1 {
        let width = (reference.len() - 1) / 2;
        let parity = reference[reference.len() - 1] & 1;
        (generator.len() == width + 1
            && generator[0] == 2 | parity
            && generator[1..] == reference[1..1 + width])
            || (generator.len() == reference.len()
                && generator[0] == 6 | parity
                && generator[1..] == reference[1..])
    } else {
        false
    };
    equal && fields(encoded, actual, a[4], 2) == fields(expected, trusted, b[4], 2)
}
