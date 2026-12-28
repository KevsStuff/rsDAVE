//! Bounded Rust BER reader for X.509 certificate fields and signed bytes.

use std::ops::Range;

struct Node {
    tag: Range<usize>,
    content: Range<usize>,
    end: usize,
    children: Option<Vec<usize>>,
    name: bool,
}

struct Frame {
    node: usize,
    end: Option<usize>,
    limit: usize,
}

// Visit primitive chunks in wire order without recursing on untrusted BER.
fn string_chunks<'a>(
    input: &'a [u8],
    nodes: &[Node],
    index: usize,
    primitive_tag: u8,
    mut visit: impl FnMut(&'a [u8]) -> Result<(), ()>,
) -> Result<(), ()> {
    let mut pending = vec![index];
    while let Some(index) = pending.pop() {
        let node = &nodes[index];
        let tag = &input[node.tag.clone()];
        if tag == [primitive_tag] {
            visit(&input[node.content.clone()])?;
        } else if tag == [primitive_tag | 0x20] {
            pending.extend(node.children.as_ref().ok_or(())?.iter().rev().copied());
        } else {
            return Err(());
        }
    }
    Ok(())
}

fn valid_oid(oid: &[u8]) -> bool {
    oid.last().is_some_and(|byte| byte & 0x80 == 0)
        && !oid
            .iter()
            .enumerate()
            .any(|(index, &byte)| byte == 0x80 && (index == 0 || oid[index - 1] & 0x80 == 0))
}

fn parse_tree(input: &[u8], certificate: bool) -> Result<(Vec<Node>, usize), ()> {
    let mut nodes: Vec<Node> = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut pos = 0usize;
    let mut tbs_has_version = false;

    loop {
        if let Some(frame) = stack.last() {
            let finished = if let Some(end) = frame.end {
                if pos > end {
                    return Err(());
                }
                pos == end
            } else {
                pos.checked_add(2)
                    .filter(|&end| end <= frame.limit)
                    .is_some_and(|end| input[pos..end] == [0, 0])
            };
            if finished {
                let frame = stack.pop().ok_or(())?;
                let content_end = pos;
                if frame.end.is_none() {
                    pos += 2;
                }
                nodes[frame.node].content.end = content_end;
                nodes[frame.node].end = pos;
                continue;
            }
            if pos >= frame.limit {
                return Err(());
            }
        } else if !nodes.is_empty() {
            break;
        }

        let limit = stack
            .last()
            .map_or(input.len(), |frame| frame.end.unwrap_or(frame.limit));
        let start = pos;
        let first = *input.get(pos).filter(|_| pos < limit).ok_or(())?;
        pos += 1;
        if first & 0x1f == 0x1f {
            loop {
                let byte = *input.get(pos).filter(|_| pos < limit).ok_or(())?;
                pos += 1;
                if byte & 0x80 == 0 {
                    break;
                }
            }
        }
        let tag_end = pos;
        let first_len = *input.get(pos).filter(|_| pos < limit).ok_or(())?;
        pos += 1;
        let length = if first_len < 0x80 {
            Some(first_len as usize)
        } else if first_len == 0x80 {
            None
        } else {
            let n = (first_len & 0x7f) as usize;
            if n == 0 || n > std::mem::size_of::<usize>() {
                return Err(());
            }
            let end = pos.checked_add(n).filter(|&end| end <= limit).ok_or(())?;
            let mut len = 0usize;
            for &byte in &input[pos..end] {
                len = len
                    .checked_mul(256)
                    .and_then(|n| n.checked_add(byte as usize))
                    .ok_or(())?;
            }
            pos = end;
            Some(len)
        };

        let parent = stack.last().map(|frame| frame.node);
        let child_index = parent
            .and_then(|p| nodes[p].children.as_ref().map(Vec::len))
            .unwrap_or(0);
        if certificate && parent == Some(1) && child_index == 0 {
            tbs_has_version = first == 0xa0;
        }
        let is_name = certificate
            && parent == Some(1)
            && (child_index == 2 + usize::from(tbs_has_version)
                || child_index == 4 + usize::from(tbs_has_version));
        // OpenSSL accepts a primitive SET tag in an issuer or subject name.
        let force_constructed = first == 0x11 && parent.is_some_and(|p| nodes[p].name);
        // OpenSSL treats the X.400 GeneralName payload as opaque.
        let opaque_x400 = !certificate && parent == Some(0) && first == 0xa3;
        let constructed = (first & 0x20 != 0 || force_constructed) && !opaque_x400;
        if length.is_none() && !constructed {
            return Err(());
        }
        let end = length
            .map(|n| pos.checked_add(n).filter(|&end| end <= limit).ok_or(()))
            .transpose()?;
        if first == 0 && length == Some(0) {
            return Err(());
        }
        let index = nodes.len();
        nodes.push(Node {
            tag: start..tag_end,
            content: pos..end.unwrap_or(pos),
            end: end.unwrap_or(pos),
            children: constructed.then(Vec::new),
            name: is_name,
        });
        if let Some(parent) = parent {
            nodes[parent].children.as_mut().ok_or(())?.push(index);
        }
        if constructed {
            stack.push(Frame {
                node: index,
                end,
                limit,
            });
        } else {
            pos = end.ok_or(())?;
        }
    }

    let root = nodes.first().ok_or(())?;
    if input.get(root.tag.clone()) != Some(&[0x30][..]) {
        return Err(());
    }
    if !certificate {
        return Ok((nodes, 0));
    }
    let signed = *root
        .children
        .as_ref()
        .and_then(|children| children.first())
        .ok_or(())?;
    if input.get(nodes[signed].tag.clone()) != Some(&[0x30][..]) {
        return Err(());
    }
    Ok((nodes, signed))
}

fn parse_nodes(input: &[u8]) -> Result<(Vec<Node>, usize), ()> {
    parse_tree(input, true)
}

#[path = "certificate_key.rs"]
pub(crate) mod certificate_key;
#[path = "certificate_names.rs"]
mod certificate_names;
#[path = "certificate_san.rs"]
mod certificate_san;
#[path = "certificate_structure.rs"]
mod certificate_structure;
#[path = "explicit_ec.rs"]
mod explicit_ec;

pub(crate) struct PublicKeyInfo<'a> {
    pub algorithm: &'a [u8],
    pub parameters: Option<&'a [u8]>,
    pub bytes: &'a [u8],
}

pub(crate) struct CertificateFields<'a> {
    pub signed: &'a [u8],
    pub public_key: PublicKeyInfo<'a>,
    pub signature: Option<&'a [u8]>,
    pub signature_nid: u32,
    pub ed448_signature: bool,
    pub algorithms_match: bool,
}

pub(crate) fn validate_fields(input: &[u8]) -> Result<CertificateFields<'_>, ()> {
    use crate::ffi::*;
    let (nodes, signed) = parse_nodes(input)?;
    certificate_structure::validate(input, &nodes, signed)?;
    certificate_names::validate(input, &nodes, signed)?;
    certificate_san::validate(input, &nodes, signed)?;
    let root = nodes[0].children.as_ref().ok_or(())?;
    let outer_algorithm = *root.get(1).ok_or(())?;
    let tbs = nodes[signed].children.as_ref().ok_or(())?;
    let version = tbs
        .first()
        .is_some_and(|&i| input[nodes[i].tag.start] == 0xa0);
    let inner_algorithm = *tbs.get(1 + usize::from(version)).ok_or(())?;
    let algorithm = &nodes[outer_algorithm];
    if input.get(algorithm.tag.clone()) != Some(&[0x30]) {
        return Err(());
    }
    let parts = algorithm.children.as_ref().ok_or(())?;
    let oid = nodes.get(*parts.first().ok_or(())?).ok_or(())?;
    if input.get(oid.tag.clone()) != Some(&[6]) {
        return Err(());
    }
    let oid = &input[oid.content.clone()];
    if !valid_oid(oid) {
        return Err(());
    }
    let (signature_nid, ed448_signature) = match oid {
        [0x2b, 0x65, 0x70] => (NID_ED25519, false),
        [0x2b, 0x65, 0x71] => (0, true),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2] => (NID_ecdsa_with_SHA256, false),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3] => (NID_ecdsa_with_SHA384, false),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 4] => (NID_ecdsa_with_SHA512, false),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 5] => (NID_sha1WithRSAEncryption, false),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 11] => (NID_sha256WithRSAEncryption, false),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 12] => (NID_sha384WithRSAEncryption, false),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 13] => (NID_sha512WithRSAEncryption, false),
        _ => (0, false),
    };
    let mut algorithms_match = true;
    let inner = &nodes[inner_algorithm];
    let mut pending = Vec::new();
    if input[algorithm.tag.start..algorithm.end] != input[inner.tag.start..inner.end] {
        pending.push((outer_algorithm, inner_algorithm));
    }
    while let Some((left, right)) = pending.pop() {
        let (left, right) = (&nodes[left], &nodes[right]);
        if input[left.tag.clone()] != input[right.tag.clone()] {
            algorithms_match = false;
            break;
        }
        match (&left.children, &right.children) {
            (Some(a), Some(b)) if a.len() == b.len() => {
                pending.extend(a.iter().copied().zip(b.iter().copied()))
            }
            (None, None) if input[left.content.clone()] == input[right.content.clone()] => (),
            _ => {
                algorithms_match = false;
                break;
            }
        }
    }
    let spki = *tbs.get(5 + usize::from(version)).ok_or(())?;
    if input.get(nodes[spki].tag.clone()) != Some(&[0x30]) {
        return Err(());
    }
    let spki = nodes[spki].children.as_ref().ok_or(())?;
    if spki.len() != 2 {
        return Err(());
    }
    let key_algorithm = &nodes[spki[0]];
    if input.get(key_algorithm.tag.clone()) != Some(&[0x30]) {
        return Err(());
    }
    let key_parts = key_algorithm.children.as_ref().ok_or(())?;
    if key_parts.is_empty() || key_parts.len() > 2 {
        return Err(());
    }
    let key_oid = &nodes[key_parts[0]];
    if input.get(key_oid.tag.clone()) != Some(&[6]) || !valid_oid(&input[key_oid.content.clone()]) {
        return Err(());
    }
    let key_bits = &nodes[spki[1]];
    if input.get(key_bits.tag.clone()) != Some(&[3]) {
        return Err(());
    }
    let (&unused, public_bytes) = input[key_bits.content.clone()].split_first().ok_or(())?;
    if unused != 0 {
        return Err(());
    }
    let public_key = PublicKeyInfo {
        algorithm: &input[key_oid.content.clone()],
        parameters: key_parts
            .get(1)
            .map(|&i| &input[nodes[i].tag.start..nodes[i].end]),
        bytes: public_bytes,
    };
    // Structure validation requires a primitive signature BIT STRING.
    let signature_bits = &input[nodes[root[2]].content.clone()];
    let signature = (signature_bits[0] == 0).then_some(&signature_bits[1..]);
    Ok(CertificateFields {
        signed: &input[nodes[signed].tag.start..nodes[signed].end],
        public_key,
        signature,
        signature_nid,
        ed448_signature,
        algorithms_match,
    })
}

#[cfg(test)]
mod tests {
    use super::parse_nodes;

    fn signed_tbs(input: &[u8]) -> Option<&[u8]> {
        let (nodes, signed) = parse_nodes(input).ok()?;
        Some(&input[nodes[signed].tag.start..nodes[signed].end])
    }

    #[test]
    fn signed_tbs_preserves_encoding_and_checks_bounds() {
        let certificate = [0x30, 0x81, 8, 0x30, 0x81, 3, 2, 1, 0, 5, 0];
        assert_eq!(signed_tbs(&certificate), Some(&certificate[3..9]));
        for end in 0..certificate.len() {
            assert!(signed_tbs(&certificate[..end]).is_none(), "length {end}");
        }
        assert!(signed_tbs(&[0x30, 0x80, 0, 0]).is_none());
        let indefinite = [0x30, 0x80, 0x30, 0x80, 0x02, 1, 7, 0, 0, 5, 0, 0, 0];
        assert_eq!(signed_tbs(&indefinite), Some(&indefinite[2..9]));
        assert!(signed_tbs(&indefinite[..indefinite.len() - 1]).is_none());
        assert!(signed_tbs(&[0x30, 3, 0x30, 2, 0]).is_none());
    }
}
