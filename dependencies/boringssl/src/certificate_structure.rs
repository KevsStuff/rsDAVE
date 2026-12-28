use super::{Node, string_chunks, valid_oid};

fn valid_time(tag: u8, value: &[u8]) -> bool {
    let year_digits = match tag {
        23 => 2,
        24 => 4,
        _ => return false,
    };
    let Some(zone_at) = value.iter().position(|&b| matches!(b, b'Z' | b'+' | b'-')) else {
        return false;
    };
    let zone = &value[zone_at..];
    if zone != b"Z" {
        if zone.len() != 5
            || !matches!(zone[0], b'+' | b'-')
            || !zone[1..].iter().all(u8::is_ascii_digit)
        {
            return false;
        }
        let hours = (zone[1] - b'0') * 10 + zone[2] - b'0';
        let minutes = (zone[3] - b'0') * 10 + zone[4] - b'0';
        if hours > 12 || minutes > 59 {
            return false;
        }
    }
    let mut time = &value[..zone_at];
    if let Some(dot) = time.iter().position(|&b| b == b'.' || b == b',') {
        if tag != 24
            || dot != year_digits + 10
            || time[dot] != b'.'
            || time.len() == dot + 1
            || !time[dot + 1..].iter().all(u8::is_ascii_digit)
        {
            return false;
        }
        time = &time[..dot];
    }
    if ![year_digits + 8, year_digits + 10].contains(&time.len())
        || !time.iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let number = |at: usize, len: usize| -> u32 {
        time[at..at + len]
            .iter()
            .fold(0u32, |n, &b| n * 10 + u32::from(b - b'0'))
    };
    let mut year = number(0, year_digits);
    if year_digits == 2 {
        year += if year >= 50 { 1900 } else { 2000 };
    }
    let month = number(year_digits, 2);
    let day = number(year_digits + 2, 2);
    let hour = number(year_digits + 4, 2);
    let minute = number(year_digits + 6, 2);
    let second = if time.len() == year_digits + 10 {
        number(year_digits + 8, 2)
    } else {
        0
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day >= 1 && day <= days && hour <= 23 && minute <= 59 && second <= 59
}

pub(super) fn validate(input: &[u8], nodes: &[Node], signed: usize) -> Result<(), ()> {
    let root = nodes[0].children.as_ref().ok_or(())?;
    if root.len() != 3 || input.get(nodes[root[2]].tag.clone()) != Some(&[3]) {
        return Err(());
    }
    let signature_bits = &input[nodes[root[2]].content.clone()];
    if signature_bits.first().is_none_or(|&unused| unused > 7) {
        return Err(());
    }
    let fields = nodes[signed].children.as_ref().ok_or(())?;
    let has_version = fields
        .first()
        .is_some_and(|&i| input[nodes[i].tag.start] == 0xa0);
    let offset = usize::from(has_version);
    if fields.len() < offset + 6 {
        return Err(());
    }
    let tag = |index: usize| input.get(nodes[index].tag.clone());
    if has_version {
        let children = nodes[fields[0]].children.as_ref().ok_or(())?;
        if children.len() != 1 || tag(children[0]) != Some(&[2]) {
            return Err(());
        }
        let version = &input[nodes[children[0]].content.clone()];
        if version.is_empty()
            || (version.len() > 1
                && ((version[0] == 0 && version[1] & 0x80 == 0)
                    || (version[0] == 0xff && version[1] & 0x80 != 0)))
        {
            return Err(());
        }
    }
    let serial = &nodes[fields[offset]];
    let integer = input.get(serial.content.clone()).ok_or(())?;
    if tag(fields[offset]) != Some(&[2])
        || integer.is_empty()
        || (integer.len() > 1
            && ((integer[0] == 0 && integer[1] & 0x80 == 0)
                || (integer[0] == 0xff && integer[1] & 0x80 != 0)))
    {
        return Err(());
    }
    for &index in &[fields[offset + 1], root[1]] {
        if tag(index) != Some(&[0x30]) {
            return Err(());
        }
        let algorithm = nodes[index].children.as_ref().ok_or(())?;
        if algorithm.is_empty()
            || algorithm.len() > 2
            || tag(algorithm[0]) != Some(&[6])
            || !valid_oid(&input[nodes[algorithm[0]].content.clone()])
        {
            return Err(());
        }
    }
    let validity = &nodes[fields[offset + 3]];
    if input.get(validity.tag.clone()) != Some(&[0x30]) {
        return Err(());
    }
    let times = validity.children.as_ref().ok_or(())?;
    if times.len() != 2
        || times.iter().any(|&i| {
            nodes[i].tag.len() != 1
                || !valid_time(input[nodes[i].tag.start], &input[nodes[i].content.clone()])
        })
    {
        return Err(());
    }
    let mut previous = 0;
    for &field in &fields[offset + 6..] {
        let Some(&field_tag) = input.get(nodes[field].tag.start) else {
            return Err(());
        };
        let order = match field_tag {
            0x81 | 0xa1 => 1,
            0x82 | 0xa2 => 2,
            0xa3 => 3,
            _ => return Err(()),
        };
        if order <= previous {
            return Err(());
        }
        previous = order;
        if order < 3 {
            let check_bits = |bytes: &[u8]| {
                bytes
                    .first()
                    .filter(|&&unused| unused <= 7)
                    .map(|_| ())
                    .ok_or(())
            };
            if field_tag & 0x20 == 0 {
                check_bits(&input[nodes[field].content.clone()])?;
            } else {
                let mut found_bits = false;
                for &chunk in nodes[field].children.as_ref().ok_or(())? {
                    string_chunks(input, nodes, chunk, 3, |bytes| {
                        found_bits = true;
                        check_bits(bytes)
                    })?;
                }
                if !found_bits {
                    return Err(());
                }
            }
        } else {
            let wrapper = nodes[field].children.as_ref().ok_or(())?;
            if wrapper.len() != 1 || input.get(nodes[wrapper[0]].tag.clone()) != Some(&[0x30]) {
                return Err(());
            }
            for &entry in nodes[wrapper[0]].children.as_ref().ok_or(())? {
                if input.get(nodes[entry].tag.clone()) != Some(&[0x30]) {
                    return Err(());
                }
                let parts = nodes[entry].children.as_ref().ok_or(())?;
                if !(2..=3).contains(&parts.len())
                    || tag(parts[0]) != Some(&[6])
                    || !valid_oid(&input[nodes[parts[0]].content.clone()])
                    || (parts.len() == 3
                        && (tag(parts[1]) != Some(&[1]) || nodes[parts[1]].content.len() != 1))
                {
                    return Err(());
                }
                let octets = *parts.last().ok_or(())?;
                if tag(octets) != Some(&[4]) {
                    string_chunks(input, nodes, octets, 4, |_| Ok(()))?;
                }
            }
        }
    }
    Ok(())
}
