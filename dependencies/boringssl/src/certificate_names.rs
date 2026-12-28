use super::{Node, valid_oid};

/// Validate issuer and subject name values directly from the BER tree.
pub(super) fn validate(input: &[u8], nodes: &[Node], signed: usize) -> Result<(), ()> {
    let fields = nodes[signed].children.as_ref().ok_or(())?;
    let version = fields
        .first()
        .is_some_and(|&index| input[nodes[index].tag.start] == 0xa0);
    for field in [2 + usize::from(version), 4 + usize::from(version)] {
        let name = nodes.get(*fields.get(field).ok_or(())?).ok_or(())?;
        if input.get(name.tag.clone()) != Some(&[0x30]) {
            return Err(());
        }
        for &set in name.children.as_ref().ok_or(())? {
            let set = &nodes[set];
            if !matches!(input.get(set.tag.clone()), Some([0x31] | [0x11])) {
                return Err(());
            }
            for &entry in set.children.as_ref().ok_or(())? {
                let entry = &nodes[entry];
                if input.get(entry.tag.clone()) != Some(&[0x30]) {
                    return Err(());
                }
                let fields = entry.children.as_ref().ok_or(())?;
                if fields.len() != 2
                    || input.get(nodes[fields[0]].tag.clone()) != Some(&[6])
                    || nodes[fields[0]].content.is_empty()
                {
                    return Err(());
                }
                let oid = &input[nodes[fields[0]].content.clone()];
                if !valid_oid(oid) {
                    return Err(());
                }
                let value = &nodes[fields[1]];
                let tag = input.get(value.tag.clone()).ok_or(())?;
                let name_bytes = &input[value.content.clone()];
                if tag.len() != 1
                    || !matches!(
                        tag[0],
                        7 | 8 | 9 | 11 | 12 | 13 | 14 | 15 | 18 | 19 | 20 | 22 | 28 | 29 | 30
                    )
                    || (tag[0] == 12 && std::str::from_utf8(name_bytes).is_err())
                    || (tag[0] == 28 && !value.content.len().is_multiple_of(4))
                    || (tag[0] == 30
                        && (!value.content.len().is_multiple_of(2)
                            || name_bytes.as_chunks::<2>().0.iter().any(|pair| {
                                (0xd800..=0xdfff).contains(&u16::from_be_bytes([pair[0], pair[1]]))
                            })))
                    || name_bytes.contains(&0)
                {
                    return Err(());
                }
            }
        }
    }
    Ok(())
}
