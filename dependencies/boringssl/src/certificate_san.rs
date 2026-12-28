use super::{Node, parse_tree, string_chunks};
use std::borrow::Cow;

// Match libdave's treatment of absent, duplicated, or undecodable SAN extensions.
pub(super) fn validate(input: &[u8], nodes: &[Node], signed: usize) -> Result<(), ()> {
    let fields = nodes[signed].children.as_ref().ok_or(())?;
    let mut found = None;
    for &field in fields {
        if input.get(nodes[field].tag.clone()) != Some(&[0xa3]) {
            continue;
        }
        let Some(wrapper) = nodes[field].children.as_ref() else {
            continue;
        };
        let Some(&sequence) = wrapper.first() else {
            continue;
        };
        let Some(extensions) = nodes[sequence].children.as_ref() else {
            continue;
        };
        for &extension in extensions {
            let Some(parts) = nodes[extension].children.as_ref() else {
                continue;
            };
            let Some(&oid) = parts.first() else { continue };
            if input.get(nodes[oid].tag.clone()) != Some(&[6])
                || input.get(nodes[oid].content.clone()) != Some(&[0x55, 0x1d, 0x11])
            {
                continue;
            }
            if found.is_some() {
                return Ok(());
            }
            let Some(&value) = parts.last() else { continue };
            found = Some(if input[nodes[value].tag.clone()] == [4] {
                Cow::Borrowed(&input[nodes[value].content.clone()])
            } else {
                let mut bytes = Vec::new();
                string_chunks(input, nodes, value, 4, |chunk| {
                    bytes.extend_from_slice(chunk);
                    Ok(())
                })?;
                Cow::Owned(bytes)
            });
        }
    }
    let Some(encoded) = found else { return Ok(()) };
    let Ok((names, _)) = parse_tree(&encoded, false) else {
        return Ok(());
    };
    let Some(entries) = names[0].children.as_ref() else {
        return Ok(());
    };
    // OpenSSL treats an undecodable SAN extension as absent.
    for &entry in entries {
        let Some(tag) = encoded.get(names[entry].tag.clone()) else {
            return Ok(());
        };
        if tag.len() != 1
            || !matches!(
                tag[0],
                0xa0 | 0x81 | 0x82 | 0xa3 | 0xa4 | 0xa5 | 0x86 | 0x87 | 0x88
            )
        {
            return Ok(());
        }
        let children = names[entry].children.as_deref().unwrap_or(&[]);
        let node_tag = |index: usize| encoded[names[index].tag.start];
        let shape_valid = match tag[0] {
            0xa0 => {
                children.len() == 2
                    && node_tag(children[0]) == 6
                    && node_tag(children[1]) == 0xa0
                    && names[children[1]]
                        .children
                        .as_ref()
                        .is_some_and(|items| items.len() == 1)
            }
            0xa4 => {
                children.len() == 1
                    && node_tag(children[0]) == 0x30
                    && names[children[0]].children.as_ref().is_some_and(|sets| {
                        sets.iter().all(|&set| {
                            node_tag(set) == 0x31
                                && names[set].children.as_ref().is_some_and(|attrs| {
                                    attrs.iter().all(|&attr| {
                                        node_tag(attr) == 0x30
                                            && names[attr].children.as_ref().is_some_and(|parts| {
                                                parts.len() == 2 && node_tag(parts[0]) == 6
                                            })
                                    })
                                })
                        })
                    })
            }
            0xa5 => {
                matches!(children, [last] if node_tag(*last) == 0xa1)
                    || matches!(children, [first, last] if node_tag(*first) == 0xa0 && node_tag(*last) == 0xa1)
            }
            _ => true,
        };
        if !shape_valid {
            return Ok(());
        }
    }
    for &entry in entries {
        let tag = encoded[names[entry].tag.start];
        if matches!(tag, 0x81 | 0x82) && encoded[names[entry].content.clone()].contains(&0) {
            return Err(());
        }
    }
    Ok(())
}
