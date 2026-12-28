use crate::Error;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Range {
    pub offset: usize,
    pub size: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct Parsed<'a, 'r> {
    pub nonce: u32,
    pub aad_len: usize,
    pub contiguous: bool,
    pub body: &'a [u8],
    pub tag: &'a [u8],
    pub ranges: &'r [Range],
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ParseError {
    NotEncrypted,
    InvalidFrame,
}

pub(crate) fn nonce(value: u32) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[8..].copy_from_slice(&value.to_le_bytes());
    nonce
}

pub(crate) fn clear_prefix(ranges: &[Range]) -> Option<usize> {
    let mut prefix = 0;
    for range in ranges {
        if range.size == 0 {
            continue;
        }
        if range.offset != prefix {
            return None;
        }
        prefix += range.size;
    }
    Some(prefix)
}

#[inline]
pub(crate) fn write_leb(output: &mut Vec<u8>, mut value: u64) {
    if value < 128 {
        output.push(value as u8);
        return;
    }
    if value < 16384 {
        output.extend_from_slice(&[value as u8 | 0x80, (value >> 7) as u8]);
        return;
    }
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        output.push(byte | if value == 0 { 0 } else { 0x80 });
        if value == 0 {
            break;
        }
    }
}

pub(crate) fn leb_bytes(mut value: u64) -> ([u8; 10], usize) {
    let mut bytes = [0; 10];
    let mut length = 0;
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        bytes[length] = byte | if value == 0 { 0 } else { 0x80 };
        length += 1;
        if value == 0 {
            return (bytes, length);
        }
    }
}

#[inline]
pub(crate) fn read_leb(input: &mut &[u8]) -> Result<u64, Error> {
    // Most clear-range offsets and sizes fit in one or two bytes.
    match *input {
        [first, rest @ ..] if *first < 128 => {
            *input = rest;
            return Ok(u64::from(*first));
        }
        [first, second, rest @ ..] if *second < 128 => {
            *input = rest;
            return Ok(u64::from(first & 0x7f) | (u64::from(*second) << 7));
        }
        _ => {}
    }
    read_long_leb(input)
}

fn read_long_leb(input: &mut &[u8]) -> Result<u64, Error> {
    let mut value = 0u64;
    for index in 0..10 {
        let (&byte, rest) = input.split_first().ok_or(Error::InvalidFrame)?;
        *input = rest;
        if index == 9 && byte > 1 {
            return Err(Error::InvalidFrame);
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(Error::InvalidFrame)
}

// One byte for the supplemental length, two marker bytes, and an eight-byte tag.
const MAX_METADATA: usize = u8::MAX as usize - 11;
// At least one nonce byte and two LEB128 fields per range.
pub(crate) const MAX_RANGES: usize = (MAX_METADATA - 1) / 2;

#[inline]
fn footer_size(nonce: u32, ranges: &[Range]) -> Result<usize, Error> {
    if ranges.len() > MAX_RANGES {
        return Err(Error::FrameTooLarge);
    }
    let leb_length = |value: u64| (64 - value.leading_zeros()).max(1).div_ceil(7) as usize;
    let metadata_size = ranges
        .iter()
        .try_fold(leb_length(u64::from(nonce)), |size, range| {
            size.checked_add(leb_length(range.offset as u64))?
                .checked_add(leb_length(range.size as u64))
        })
        .filter(|&size| size <= MAX_METADATA)
        .ok_or(Error::FrameTooLarge)?;
    Ok(11 + metadata_size)
}

// Called after allocating the nonce, including on H26x retries where its
// encoded length can grow. The footer size already includes the AEAD tag.
#[inline]
pub(crate) fn reserve_frame(
    output: &mut Vec<u8>,
    capacity: usize,
    body_len: usize,
    nonce: u32,
    ranges: &[Range],
) -> Result<usize, Error> {
    let footer = footer_size(nonce, ranges)?;
    let size = body_len
        .checked_add(footer)
        .filter(|&size| size <= capacity)
        .ok_or(Error::FrameTooLarge)?;
    output.clear();
    output.try_reserve(size).map_err(|_| Error::FrameTooLarge)?;
    Ok(footer)
}

#[cfg(test)]
pub(crate) fn finish(frame: &mut Vec<u8>, nonce: u32, ranges: &[Range]) -> Result<(), Error> {
    let supplemental = footer_size(nonce, ranges)?;
    frame
        .try_reserve(supplemental - 8)
        .map_err(|_| Error::FrameTooLarge)?;
    append_footer(frame, nonce, ranges, supplemental);
    Ok(())
}

pub(crate) fn append_footer(
    frame: &mut Vec<u8>,
    nonce: u32,
    ranges: &[Range],
    supplemental: usize,
) {
    write_leb(frame, u64::from(nonce));
    for range in ranges {
        write_leb(frame, range.offset as u64);
        write_leb(frame, range.size as u64);
    }
    frame.extend_from_slice(&[supplemental as u8, 0xfa, 0xfa]);
}

pub(crate) fn parse_into<'a, 'r>(
    frame: &'a [u8],
    ranges: &'r mut Vec<Range>,
) -> Result<Parsed<'a, 'r>, ParseError> {
    ranges.clear();
    if frame.len() < 11 {
        dave_warn!("Encrypted frame is too small to contain min supplemental bytes");
        return Err(ParseError::NotEncrypted);
    }
    if !frame.ends_with(&[0xfa, 0xfa]) {
        return Err(ParseError::NotEncrypted);
    }
    let supplemental = usize::from(frame[frame.len() - 3]);
    if supplemental > frame.len() {
        dave_warn!("Encrypted frame is too small to contain supplemental bytes");
        return Err(ParseError::NotEncrypted);
    }
    if supplemental < 11 {
        dave_warn!("Supplemental bytes size is too small to contain supplemental bytes");
        return Err(ParseError::NotEncrypted);
    }
    let body_end = frame.len() - supplemental;
    let mut metadata = &frame[body_end + 8..frame.len() - 3];
    let nonce = read_leb(&mut metadata).map_err(|_| {
        dave_warn!("Failed to read truncated nonce");
        ParseError::NotEncrypted
    })? as u32;
    // Borrow common clear prefixes directly, without allocating range storage.
    let prefix: &[Range] = match metadata {
        [0, 1] if body_end >= 1 => &[Range { offset: 0, size: 1 }],
        [0, 10] if body_end >= 10 => &[Range {
            offset: 0,
            size: 10,
        }],
        _ => &[],
    };
    if let [range] = prefix {
        return Ok(Parsed {
            nonce,
            aad_len: range.size,
            contiguous: true,
            body: &frame[..body_end],
            tag: &frame[body_end..body_end + 8],
            ranges: prefix,
        });
    }
    // Native finishes decoding before diagnosing overlapping ranges. Keep its
    // error precedence while decoding each byte just once.
    while !metadata.is_empty() {
        let mut field = || {
            read_leb(&mut metadata)
                .ok()
                .and_then(|v| usize::try_from(v).ok())
        };
        let (Some(offset), Some(size)) = (field(), field()) else {
            ranges.clear();
            dave_warn!("Failed to deserialize unencrypted ranges");
            dave_warn!("Failed to read unencrypted ranges");
            return Err(ParseError::NotEncrypted);
        };
        ranges.push(Range { offset, size });
    }
    let mut aad_len = 0;
    let mut contiguous = true;
    for (i, range) in ranges.iter().enumerate() {
        let limit = ranges.get(i + 1).map_or(frame.len(), |next| next.offset);
        if range
            .offset
            .checked_add(range.size)
            .is_none_or(|end| end > limit)
        {
            dave_warn!(
                "Unencrypted range may overlap or be out of order: current offset: {}, current size: {}, maximum end: {}, frame size: {}",
                range.offset,
                range.size,
                limit,
                frame.len()
            );
            dave_warn!("Invalid unencrypted ranges");
            return Err(ParseError::NotEncrypted);
        }
        // Checked, nonoverlapping ranges bound the sum by the current end.
        // Empty ranges contribute no bytes, even when separated by a gap.
        contiguous &= range.size == 0 || range.offset == aad_len;
        aad_len += range.size;
    }
    // Ordered ranges must end inside the media payload. Reject these frames
    // outright so a newly invalid encrypted frame cannot enter passthrough.
    if ranges
        .last()
        .is_some_and(|range| range.offset + range.size > body_end)
    {
        dave_warn!("Unencrypted range extends beyond the media payload");
        return Err(ParseError::InvalidFrame);
    }
    Ok(Parsed {
        nonce,
        aad_len,
        contiguous,
        body: &frame[..body_end],
        tag: &frame[body_end..body_end + 8],
        ranges,
    })
}

#[cfg(test)]
pub(crate) fn split_into(
    body: &[u8],
    ranges: &[Range],
    authenticated: &mut Vec<u8>,
    encrypted: &mut Vec<u8>,
) {
    gather_aad(
        body,
        ranges,
        ranges.iter().map(|r| r.size).sum(),
        authenticated,
    )
    .unwrap();
    gather_ciphertext(body, ranges, encrypted);
}

pub(crate) fn gather_aad(
    body: &[u8],
    ranges: &[Range],
    aad_len: usize,
    output: &mut Vec<u8>,
) -> Result<(), Error> {
    output.clear();
    output
        .try_reserve(aad_len)
        .map_err(|_| Error::FrameTooLarge)?;
    for range in ranges {
        output.extend_from_slice(&body[range.offset..range.offset + range.size]);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn gather_ciphertext(body: &[u8], ranges: &[Range], output: &mut Vec<u8>) {
    gather_ciphertext_with_prefix(body, ranges, 0, output);
}

fn leading_clear_range(ranges: &[Range]) -> (usize, &[Range]) {
    match ranges.split_first() {
        Some((first, rest)) if first.offset == 0 => (first.size, rest),
        _ => (0, ranges),
    }
}

pub(crate) fn ciphertext_slices<'a>(
    body: &'a [u8],
    ranges: &'a [Range],
) -> impl Iterator<Item = &'a [u8]> {
    let (mut at, ranges) = leading_clear_range(ranges);
    let tail = ranges.last().map_or(at, |range| range.offset + range.size);
    ranges
        .iter()
        .map(move |range| {
            let start = at;
            at = range.offset + range.size;
            &body[start..range.offset]
        })
        .chain(std::iter::once(&body[tail..]))
}

#[cfg(test)]
pub(crate) fn gather_ciphertext_with_prefix(
    body: &[u8],
    ranges: &[Range],
    prefix: usize,
    output: &mut Vec<u8>,
) {
    output.clear();
    // The receive output must also accommodate the clear ranges after decryption.
    output.reserve(body.len());
    output.resize(prefix, 0);
    let mut at = 0;
    for range in ranges {
        output.extend_from_slice(&body[at..range.offset]);
        at = range.offset + range.size;
    }
    output.extend_from_slice(&body[at..]);
}

#[cfg(test)]
pub(crate) fn interleave_in_place(
    output: &mut Vec<u8>,
    authenticated: &[u8],
    ranges: &[Range],
    encrypted_len: usize,
) {
    let mut source_end = encrypted_len;
    let mut destination_end = encrypted_len + authenticated.len();
    let mut authenticated_end = authenticated.len();
    output.resize(destination_end, 0);
    // Move right from the end so overlapping ciphertext/plaintext is preserved.
    for range in ranges.iter().rev() {
        let after = range.offset + range.size;
        let count = destination_end - after;
        output.copy_within(source_end - count..source_end, after);
        source_end -= count;
        authenticated_end -= range.size;
        output[range.offset..after]
            .copy_from_slice(&authenticated[authenticated_end..authenticated_end + range.size]);
        destination_end = range.offset;
    }
    debug_assert_eq!(source_end, destination_end);
    debug_assert_eq!(authenticated_end, 0);
}

pub(crate) fn interleave_from_tail(output: &mut [u8], authenticated: &[u8], ranges: &[Range]) {
    let mut source = authenticated.len();
    // Callers place the authenticated bytes at the front, so a leading clear range
    // already occupies its final position.
    let (mut destination, ranges) = leading_clear_range(ranges);
    let mut authenticated_at = destination;
    // The clear-byte gap is already ahead of the decrypted payload. Move only
    // spans before clear ranges; the final (usually largest) tail stays put.
    for range in ranges {
        let count = range.offset - destination;
        output.copy_within(source..source + count, destination);
        source += count;
        let end = range.offset + range.size;
        output[range.offset..end]
            .copy_from_slice(&authenticated[authenticated_at..authenticated_at + range.size]);
        authenticated_at += range.size;
        destination = end;
    }
    debug_assert_eq!(source, destination);
    debug_assert_eq!(authenticated_at, authenticated.len());
}

#[cfg(test)]
#[path = "../tests/unit/wire.rs"]
mod tests;
