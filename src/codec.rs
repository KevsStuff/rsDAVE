// Codec preparation follows pinned libdave codec_utils.cpp/frame_processors.cpp.
// See THIRD_PARTY.md for provenance and retained notices.
use crate::{
    Error,
    wire::{self, Range},
};
use memchr::memmem::Finder;
use std::sync::LazyLock;

static NAL_START: LazyLock<Finder<'static>> = LazyLock::new(|| Finder::new(&[0, 0, 1]));

/// Codec of a complete encoded media payload (without RTP payload descriptors).
/// H264/H265 use Annex-B NAL units; AV1 uses an OBU stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Codec {
    Unknown,
    Opus,
    Vp8,
    Vp9,
    H264,
    H265,
    Av1,
}

#[derive(Default)]
pub(crate) struct Prepared {
    encrypted: Vec<Range>,
    pub aad: Vec<u8>,
    pub ranges: Vec<Range>,
    length: usize,
    small_frames: u16,
}

impl Prepared {
    pub fn reset(&mut self) {
        self.aad.clear();
        self.encrypted.clear();
        self.ranges.clear();
        self.length = 0;
    }
    pub fn release_oversized(&mut self) {
        // Reclaim only after a sustained small-frame run, avoiding allocation churn.
        const RETAIN_BYTES: usize = 1024 * 1024;
        const SMALL_BYTES: usize = 64 * 1024;
        let size = std::mem::size_of::<Range>();
        if self.aad.len() >= SMALL_BYTES
            || self.encrypted.len() >= SMALL_BYTES / size
            || self.ranges.len() >= SMALL_BYTES / size
        {
            self.small_frames = 0;
            return;
        }
        self.small_frames = self.small_frames.saturating_add(1);
        if self.small_frames < 256 {
            return;
        }
        if self.aad.capacity() > RETAIN_BYTES {
            self.aad = Vec::new();
        }
        for ranges in [&mut self.encrypted, &mut self.ranges] {
            if ranges.capacity() > RETAIN_BYTES / size {
                *ranges = Vec::new();
            }
        }
    }

    fn clear(&mut self, bytes: &[u8]) {
        // Keep one excess range so footer sizing rejects the frame after nonce
        // allocation. Continue parsing without accumulating more scratch, since
        // a later codec error requires full-frame encryption instead.
        if bytes.is_empty() || self.ranges.len() > wire::MAX_RANGES {
            return;
        }
        let offset = self.length;
        if let Some(last) = self
            .ranges
            .last_mut()
            .filter(|range| range.offset + range.size == offset)
        {
            last.size += bytes.len();
        } else {
            self.ranges.push(Range {
                offset,
                size: bytes.len(),
            });
        }
        self.aad.extend_from_slice(bytes);
        self.length += bytes.len();
    }
    fn encrypted(&mut self, offset: usize, size: usize) {
        if size == 0 || self.ranges.len() > wire::MAX_RANGES {
            return;
        }
        if let Some(last) = self
            .encrypted
            .last_mut()
            .filter(|range| range.offset + range.size == offset)
        {
            last.size += size;
        } else {
            self.encrypted.push(Range { offset, size });
        }
        self.length += size;
    }

    pub fn len(&self) -> usize {
        self.length
    }

    #[cfg(test)]
    pub fn gather(&self, frame: &[u8], output: &mut Vec<u8>) {
        output.clear();
        self.append_encrypted(frame, output);
    }

    pub fn payloads<'a>(&'a self, frame: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        self.encrypted
            .iter()
            .map(move |range| &frame[range.offset..range.offset + range.size])
    }

    #[cfg(test)]
    fn append_encrypted(&self, frame: &[u8], output: &mut Vec<u8>) {
        // Reserve the complete normalized packet before writing any plaintext.
        output.reserve(self.length.saturating_sub(output.len()));
        for range in &self.encrypted {
            output.extend_from_slice(&frame[range.offset..range.offset + range.size]);
        }
    }

    pub fn validate_ciphertext(&self, codec: Codec, frame: &[u8]) -> bool {
        if !matches!(codec, Codec::H264 | Codec::H265) {
            return true;
        }
        let mut start = 0;
        for range in &self.ranges {
            if start != range.offset {
                let left = start.saturating_sub(2);
                let right = (range.offset + 2).min(frame.len());
                if find_nal(&frame[left..right], 0).is_some() {
                    return false;
                }
            }
            start = range.offset + range.size;
        }
        find_nal(&frame[start.saturating_sub(2)..], 0).is_none()
    }
}

// A returned offset lets the caller borrow a contiguous encrypted payload.
pub(crate) fn prepare(
    codec: Codec,
    frame: &[u8],
    out: &mut Prepared,
) -> Result<Option<usize>, Error> {
    out.reset();
    match codec {
        Codec::Unknown | Codec::Opus | Codec::Vp9 => return Ok(Some(0)),
        Codec::Vp8 => {
            let Some(&first) = frame.first() else {
                #[cfg(feature = "log")]
                dave_warn!("VP8 frame is empty");
                return Ok(Some(0));
            };
            let size = if first & 1 == 0 { 10 } else { 1 };
            if frame.len() < size {
                #[cfg(feature = "log")]
                dave_warn!("VP8 frame is too small to contain its payload header");
                return Ok(Some(0));
            }
            out.clear(&frame[..size]);
            return Ok(Some(size));
        }
        Codec::H264 | Codec::H265 => {
            if h26x(codec, frame, out).is_err() {
                out.reset();
                return Ok(Some(0));
            }
        }
        // libdave resets partially processed AV1 and encrypts the complete
        // original payload on parse failure. This fallback exposes no plaintext.
        Codec::Av1 => {
            if av1(frame, out).is_err() {
                out.reset();
                return Ok(Some(0));
            }
        }
    }
    Ok(match out.encrypted.as_slice() {
        [] => Some(frame.len()),
        [range] if range.offset + range.size == frame.len() => Some(range.offset),
        _ => None,
    })
}

// Match libdave's scanner: a start code must be followed by at least one byte.
fn find_nal(frame: &[u8], from: usize) -> Option<(usize, usize)> {
    let end = frame.len().checked_sub(1)?;
    let at = from + NAL_START.find(frame.get(from..end)?)?;
    Some((at + 3, 3 + usize::from(at > from && frame[at - 1] == 0)))
}

fn h26x(codec: Codec, frame: &[u8], out: &mut Prepared) -> Result<(), Error> {
    let minimum = if codec == Codec::H264 { 4 } else { 5 };
    if frame.len() < minimum {
        #[cfg(feature = "log")]
        dave_warn!("H26X frame is too small to contain a NAL unit");
        return Err(Error::InvalidCodecFrame);
    }
    let Some(mut current) = find_nal(frame, 0) else {
        #[cfg(feature = "log")]
        dave_warn!("H26X frame does not contain a NAL unit");
        return Err(Error::InvalidCodecFrame);
    };
    if frame[..current.0 - current.1].iter().any(|&byte| byte != 0) {
        #[cfg(feature = "log")]
        dave_warn!("H26X frame does not start with an Annex B start code");
        return Err(Error::InvalidCodecFrame);
    }
    loop {
        let (nal, _) = current;
        let next = find_nal(frame, nal);
        let end = next.map_or(frame.len(), |(start, size)| start - size);
        let unit = &frame[nal..end];
        if unit.len() < minimum - 3 {
            #[cfg(feature = "log")]
            dave_warn!("Malformed H26X frame: NAL unit header is truncated");
            return Err(Error::InvalidCodecFrame);
        }
        let clear = match codec {
            Codec::H264 => {
                if matches!(frame[nal] & 0x1f, 1 | 5) {
                    1 + pps_bytes(&unit[1..])?
                } else {
                    unit.len()
                }
            }
            Codec::H265 => {
                if unit.is_empty() {
                    return Err(Error::InvalidCodecFrame);
                }
                if (unit[0] & 0x7e) >> 1 < 32 {
                    2
                } else {
                    unit.len()
                }
            }
            _ => return Err(Error::InvalidCodec),
        };
        if clear > unit.len() {
            return Err(Error::InvalidCodecFrame);
        }
        out.clear(&[0, 0, 0, 1]);
        out.clear(&unit[..clear]);
        out.encrypted(nal + clear, unit.len() - clear);
        if let Some(next) = next {
            current = next;
        } else {
            break;
        }
    }
    Ok(())
}

fn pps_bytes(payload: &[u8]) -> Result<usize, Error> {
    let mut bit = 0usize;
    let mut zeros = 0;
    let mut values = 0;
    while bit / 8 < payload.len() && values < 3 {
        let byte = bit / 8;
        if bit.is_multiple_of(8)
            && byte >= 2
            && payload[byte] == 3
            && payload[byte - 2..byte] == [0, 0]
        {
            bit += 8;
            continue;
        }
        if payload[byte] & (1 << (7 - bit % 8)) == 0 {
            zeros += 1;
            bit += 1;
            if zeros >= 32 {
                #[cfg(feature = "log")]
                dave_warn!("Unexpectedly large exponential golomb encoded value");
                return Err(Error::InvalidCodecFrame);
            }
        } else {
            values += 1;
            bit += 1 + zeros;
            zeros = 0;
        }
    }
    // libdave deliberately covers one more byte at exact bit boundaries.
    let size = bit / 8 + 1;
    if size > u16::MAX as usize {
        #[cfg(feature = "log")]
        dave_warn!("BytesCoveringH264PPS result cannot fit in UnencryptedFrameHeaderSize");
        return Err(Error::InvalidCodecFrame);
    }
    if size > payload.len() {
        #[cfg(feature = "log")]
        dave_warn!("Malformed H264 frame: PPS ID overflows NAL unit");
        return Err(Error::InvalidCodecFrame);
    }
    Ok(size)
}

fn av1(frame: &[u8], out: &mut Prepared) -> Result<(), Error> {
    let mut at = 0;
    while at < frame.len() {
        let start = at;
        let header = frame[at];
        at += 1;
        let extension = header & 4 != 0;
        let has_size = header & 2 != 0;
        let kind = (header & 0x78) >> 3;
        if extension {
            at += 1;
        }
        if at >= frame.len() {
            #[cfg(feature = "log")]
            dave_warn!("Malformed AV1 frame: header overflows frame");
            return Err(Error::InvalidCodecFrame);
        }
        let size = if has_size {
            let mut rest = &frame[at..];
            let value = usize::try_from(wire::read_leb(&mut rest).inspect_err(|_| {
                #[cfg(feature = "log")]
                dave_warn!("Malformed AV1 frame: invalid LEB128 size");
            })?)
            .map_err(|_| Error::InvalidCodecFrame)?;
            at = frame.len() - rest.len();
            value
        } else {
            frame.len() - at
        };
        let end = at
            .checked_add(size)
            .filter(|&end| end <= frame.len())
            .ok_or(Error::InvalidCodecFrame)
            .inspect_err(|_| {
                #[cfg(feature = "log")]
                dave_warn!("Malformed AV1 frame: payload overflows frame");
            })?;
        if !matches!(kind, 2 | 8 | 15) {
            let omit_size = has_size && end == frame.len();
            out.clear(&[if omit_size { header & !2 } else { header }]);
            if extension {
                out.clear(&frame[start + 1..start + 2]);
            }
            if has_size && !omit_size {
                let (encoded, length) = wire::leb_bytes(size as u64);
                out.clear(&encoded[..length]);
            }
            out.encrypted(at, end - at);
        }
        at = end;
    }
    Ok(())
}

#[cfg(test)]
use crate::reference;

#[cfg(test)]
#[path = "../tests/unit/codec.rs"]
mod tests;
