//! Fresh synthetic codec-structure samples, not copied bitstreams or fixtures.
use rsdave::Codec;

pub struct Sample {
    pub codec: Codec,
    pub name: &'static str,
    pub source: Vec<u8>,
    pub normalized: Vec<u8>,
}

pub fn samples() -> Vec<Sample> {
    let mut samples = vec![
        Sample {
            codec: Codec::Vp8,
            name: "vp8",
            source: vec![1, 0x23, 0x45, 0x67, 0x89],
            normalized: vec![1, 0x23, 0x45, 0x67, 0x89],
        },
        Sample {
            codec: Codec::Vp8,
            name: "vp8",
            source: vec![0x10, 0, 0, 0x9d, 1, 0x2a, 16, 0, 16, 0, 0x22, 0x33],
            normalized: vec![0x10, 0, 0, 0x9d, 1, 0x2a, 16, 0, 16, 0, 0x22, 0x33],
        },
        Sample {
            codec: Codec::Vp8,
            name: "vp8",
            source: vec![1],
            normalized: vec![1],
        },
        Sample {
            codec: Codec::Vp9,
            name: "vp9",
            source: vec![0x82, 0x49, 0x83, 0x42, 0, 0x19],
            normalized: vec![0x82, 0x49, 0x83, 0x42, 0, 0x19],
        },
        Sample {
            codec: Codec::Vp9,
            name: "vp9",
            source: Vec::new(),
            normalized: Vec::new(),
        },
        Sample {
            codec: Codec::H264,
            name: "h264",
            source: vec![
                0, 0, 1, 0x67, 0x42, 0x1f, 0, 0, 1, 0x65, 0xe0, 0xab, 0xcd, 0, 0, 0, 1, 0x61, 0xe0,
                0x12, 0x34,
            ],
            normalized: vec![
                0, 0, 0, 1, 0x67, 0x42, 0x1f, 0, 0, 0, 1, 0x65, 0xe0, 0xab, 0xcd, 0, 0, 0, 1, 0x61,
                0xe0, 0x12, 0x34,
            ],
        },
        Sample {
            codec: Codec::H264,
            name: "h264",
            source: vec![0, 0, 0, 1, 0x68, 0xaa, 0xbb],
            normalized: vec![0, 0, 0, 1, 0x68, 0xaa, 0xbb],
        },
        Sample {
            codec: Codec::H265,
            name: "h265",
            source: vec![
                0, 0, 1, 0x40, 1, 0xaa, 0xbb, 0, 0, 1, 2, 1, 0x11, 0x22, 0, 0, 0, 1, 4, 1, 0x33,
                0x44,
            ],
            normalized: vec![
                0, 0, 0, 1, 0x40, 1, 0xaa, 0xbb, 0, 0, 0, 1, 2, 1, 0x11, 0x22, 0, 0, 0, 1, 4, 1,
                0x33, 0x44,
            ],
        },
        Sample {
            codec: Codec::H265,
            name: "h265",
            source: vec![0, 0, 0, 1, 0x40, 1, 0xaa, 0xbb],
            normalized: vec![0, 0, 0, 1, 0x40, 1, 0xaa, 0xbb],
        },
        Sample {
            codec: Codec::Av1,
            name: "av1",
            source: vec![0x0e, 0x20, 0x83, 0, 0xaa, 0xbb, 0xcc, 0x32, 2, 0x11, 0x22],
            normalized: vec![0x0e, 0x20, 3, 0xaa, 0xbb, 0xcc, 0x30, 0x11, 0x22],
        },
        Sample {
            codec: Codec::Av1,
            name: "av1",
            source: vec![
                0x12, 0, 0x0a, 3, 0xaa, 0xbb, 0xcc, 0x42, 2, 0x55, 0x66, 0x7a, 1, 0xff, 0x32, 2,
                0x77, 0x88,
            ],
            normalized: vec![0x0a, 3, 0xaa, 0xbb, 0xcc, 0x30, 0x77, 0x88],
        },
        Sample {
            codec: Codec::Av1,
            name: "av1",
            source: vec![0x0a, 2, 0xaa, 0xbb],
            normalized: vec![0x08, 0xaa, 0xbb],
        },
        Sample {
            codec: Codec::Av1,
            name: "av1",
            source: vec![0x32, 0x80, 0],
            normalized: vec![0x30],
        },
        Sample {
            codec: Codec::Av1,
            name: "av1",
            source: vec![0x12, 0, 0x7a, 0],
            normalized: Vec::new(),
        },
        Sample {
            codec: Codec::Av1,
            name: "av1",
            source: vec![0x30, 0x11, 0x22],
            normalized: vec![0x30, 0x11, 0x22],
        },
    ];
    // Independently synthesized UE/RBSP headers for [511,1,2] and
    // [(1<<23)-1,0,0], followed by unrelated payload bytes.
    for pps in [vec![0, 0x40, 9, 0x80], vec![0, 0, 3, 1, 0, 0, 3, 1, 0x80]] {
        let mut source = vec![0, 0, 0, 1, 0x61];
        source.extend(pps);
        source.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        samples.push(Sample {
            codec: Codec::H264,
            name: "h264",
            normalized: source.clone(),
            source,
        });
    }
    // These malformed AV1 structures exercise libdave's safe full-frame fallback.
    for source in [
        vec![0x36],
        vec![0x0e, 0],
        vec![0x32, 9, 1],
        vec![
            0x32, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
        ],
    ] {
        samples.push(Sample {
            codec: Codec::Av1,
            name: "av1",
            normalized: source.clone(),
            source,
        });
    }
    samples
}

pub fn retry_input(codec: Codec, exhaust: bool) -> Vec<u8> {
    let mut frame = match codec {
        Codec::H264 => vec![0, 0, 0, 1, 0x61, 0xe0],
        Codec::H265 => vec![0, 0, 0, 1, 2, 1],
        _ => unreachable!(),
    };
    if exhaust {
        // Independent .NET AES-GCM oracle: ten nonce-specific collisions at
        // 32-byte strides; see THIRD_PARTY.md. No plaintext start code occurs.
        let patches = [
            [0xdb, 0xde, 2],
            [0xc2, 0x97, 0x73],
            [0x97, 0x95, 0x91],
            [0xe0, 0xc6, 0x34],
            [0x66, 0x4a, 0xd1],
            [0xc0, 0x8c, 0x8e],
            [0xac, 0xea, 0x69],
            [0xea, 0x89, 0x4f],
            [0x3d, 0x8e, 0x68],
            [0x84, 0xe8, 0x6d],
        ];
        frame.resize(326, 0);
        for (i, patch) in patches.iter().enumerate() {
            frame[6 + i * 32..9 + i * 32].copy_from_slice(patch);
        }
    } else {
        frame.extend_from_slice(&[
            0xdb, 0xde, 2, 0xe3, 0xa4, 0x17, 0x85, 0x45, 0x58, 0x6c, 7, 0xb7, 0x73, 0x51, 0xd8,
            0x57, 0xbd, 0x0d, 0xdd, 0x7a, 0x97, 0x15, 0x70, 0x45,
        ]);
    }
    frame
}

pub fn boundary_input(codec: Codec) -> Vec<u8> {
    let (mut frame, first) = match codec {
        Codec::H264 => (vec![0, 0, 0, 1, 0x61, 0xe0], 0x6f),
        Codec::H265 => (vec![0, 0, 0, 1, 2, 1], 0x1c),
        _ => unreachable!(),
    };
    let mut payload = [0; 24];
    payload[0] = first;
    payload[22..].copy_from_slice(&[0x70, 0x45]);
    frame.extend_from_slice(&payload);
    frame
}
