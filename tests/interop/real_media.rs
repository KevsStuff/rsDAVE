//! Real encoder/decoder and upstream WebRTC transport checks (DAVE Appendix A for AV1).
//! Run setup-media-tools.ps1 and build-reference.ps1, then explicitly --ignored.
use rsdave::{Codec, Receiver, Sender};
use rsdave_boringssl::sha256;
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};
#[path = "../support/bridge.rs"]
mod bridge;
use bridge::Bridge;

const WIDTH: usize = 128;
const HEIGHT: usize = 96;
const FRAMES: usize = 6;
struct Clip {
    codec: Codec,
    name: &'static str,
    frames: Vec<Vec<u8>>,
    keys: Vec<bool>,
    ivf: Option<Vec<u8>>,
    path: PathBuf,
}
fn tool(name: &str) -> PathBuf {
    std::env::var_os(format!("RSDAVE_{}", name.to_ascii_uppercase()))
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
                "dependencies/tools/media-2026-12/ffmpeg-9.1-full_build/bin/{name}.exe"
            ))
        })
}
fn run(program: &Path, args: &[&str]) -> Vec<u8> {
    let output = Command::new(program)
        .args(args)
        .output()
        .expect("install pinned media tools first");
    assert!(
        output.status.success(),
        "{} failed: {}",
        program.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}
fn generate(root: &Path, codec: Codec, name: &'static str) -> Clip {
    let encoder = match codec {
        Codec::Vp8 => "libvpx",
        Codec::Vp9 => "libvpx-vp9",
        Codec::H264 => "libx264",
        Codec::H265 => "libx265",
        Codec::Av1 => "libaom-av1",
        _ => unreachable!(),
    };
    let format = match codec {
        Codec::H264 => "h264",
        Codec::H265 => "hevc",
        _ => "ivf",
    };
    let path = root.join(format!("original-{name}.{format}"));
    let mut args = vec![
        "-v",
        "error",
        "-y",
        "-f",
        "lavfi",
        "-i",
        "testsrc2=size=128x96:rate=6",
        "-frames:v",
        "6",
        "-an",
        "-pix_fmt",
        "yuv420p",
        "-c:v",
        encoder,
        "-threads",
        "1",
        "-g",
        "3",
    ];
    match codec {
        Codec::Vp8 => args.extend(["-deadline", "realtime", "-cpu-used", "8", "-b:v", "300k"]),
        Codec::Vp9 => args.extend([
            "-deadline",
            "realtime",
            "-cpu-used",
            "8",
            "-b:v",
            "300k",
            "-lag-in-frames",
            "0",
            "-auto-alt-ref",
            "0",
        ]),
        Codec::H264 => args.extend([
            "-preset",
            "ultrafast",
            "-tune",
            "zerolatency",
            "-x264-params",
            "repeat-headers=1:aud=1:ref=1:bframes=0:scenecut=0",
        ]),
        Codec::H265 => args.extend([
            "-preset",
            "ultrafast",
            "-x265-params",
            "repeat-headers=1:aud=1:ref=1:bframes=0:scenecut=0:log-level=error:pools=none",
        ]),
        Codec::Av1 => args.extend([
            "-usage",
            "realtime",
            "-cpu-used",
            "8",
            "-lag-in-frames",
            "0",
            "-crf",
            "32",
        ]),
        _ => unreachable!(),
    }
    args.extend(["-f", format, path.to_str().unwrap()]);
    run(&tool("ffmpeg"), &args);
    let encoded = fs::read(&path).unwrap();
    let packets: Value = serde_json::from_slice(&run(
        &tool("ffprobe"),
        &[
            "-v",
            "error",
            "-show_packets",
            "-show_entries",
            "packet=pos,size,flags",
            "-of",
            "json",
            path.to_str().unwrap(),
        ],
    ))
    .unwrap();
    let packets = packets["packets"].as_array().unwrap();
    assert_eq!(packets.len(), FRAMES, "encoder packet count for {name}");
    let keys = packets
        .iter()
        .map(|packet| packet["flags"].as_str().unwrap().contains('K'))
        .collect();
    let mut frames = Vec::new();
    let ivf = if format == "ivf" {
        assert_eq!(&encoded[..4], b"DKIF");
        let mut at = 32;
        while at < encoded.len() {
            let size = u32::from_le_bytes(encoded[at..at + 4].try_into().unwrap()) as usize;
            at += 12;
            frames.push(encoded[at..at + size].to_vec());
            at += size;
        }
        Some(encoded[..32].to_vec())
    } else {
        for packet in packets {
            let at = packet["pos"].as_str().unwrap().parse::<usize>().unwrap();
            let size = packet["size"].as_str().unwrap().parse::<usize>().unwrap();
            frames.push(encoded[at..at + size].to_vec());
        }
        None
    };
    assert_eq!(frames.len(), FRAMES);
    Clip {
        codec,
        name,
        frames,
        keys,
        ivf,
        path,
    }
}
fn write_clip(path: &Path, clip: &Clip, frames: &[Vec<u8>]) {
    let mut bytes = clip.ivf.clone().unwrap_or_default();
    for (index, frame) in frames.iter().enumerate() {
        if clip.ivf.is_some() {
            bytes.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            bytes.extend_from_slice(&(index as u64).to_le_bytes());
        }
        bytes.extend_from_slice(frame);
    }
    fs::write(path, bytes).unwrap();
}
fn decoded_hashes(path: &Path) -> Vec<Vec<u8>> {
    let decoded = run(
        &tool("ffmpeg"),
        &[
            "-v",
            "error",
            "-i",
            path.to_str().unwrap(),
            "-an",
            "-pix_fmt",
            "yuv420p",
            "-f",
            "rawvideo",
            "pipe:1",
        ],
    );
    let frame_size = WIDTH * HEIGHT * 3 / 2;
    assert_eq!(
        decoded.len(),
        frame_size * FRAMES,
        "decoded frame count for {}",
        path.display()
    );
    decoded
        .chunks_exact(frame_size)
        .map(|frame| sha256(frame).as_ref().to_vec())
        .collect()
}
fn transport(webrtc: &mut Bridge, clip: &Clip, frames: &[Vec<u8>], mtu: usize) -> Value {
    webrtc
        .call(json!({"codec":clip.name,"frames":frames,"keys":clip.keys,"mtu":mtu,"dave_av1":true}))
}
fn bytes(value: &Value, key: &str) -> Vec<u8> {
    serde_json::from_value(value[key].clone()).unwrap()
}
fn frames(value: &Value) -> Vec<Vec<u8>> {
    serde_json::from_value(value["frames"].clone()).unwrap()
}
fn fixed(reference: &mut Bridge) {
    reference.call(json!({"op":"init","slot":"cpp","user":22}));
    reference.call(json!({"op":"fixed_media","slot":"cpp","secret":(0u8..16).collect::<Vec<_>>(),"known":[11,22]}));
}

fn reference_trailing_discard_negatives(root: &Path, webrtc: &mut Bridge, reference: &mut Bridge) {
    let mut report = Vec::new();
    for (name, suffix) in [
        ("temporal-delimiter", [0x12, 0]),
        ("tile-list", [0x42, 0]),
        ("padding", [0x7a, 0]),
    ] {
        // Keep the ciphertext accepted by stock WebRTC stable across encoder upgrades.
        let mut source = include_bytes!("../vectors/av1-trailing-discard-keyframe.obu").to_vec();
        source.extend_from_slice(&suffix);
        let sender = Sender::new();
        sender.prepare(std::array::from_fn(|i| i as u8)).unwrap();
        sender.execute().unwrap();
        let rust = sender.encrypt_video(Codec::Av1, &source).unwrap();
        fixed(reference);
        let cpp = bytes(
            &reference.call(json!({"op":"encrypt","slot":"cpp","codec":"av1","bytes":source})),
            "bytes",
        );
        assert_eq!(
            rust, cpp,
            "Rust preserves pinned libdave's raw trailing-OBU behavior"
        );
        let (role, encrypted) = ("cpp", cpp);
        let now = Instant::now();
        let mut receiver = Receiver::new();
        receiver
            .install(
                std::array::from_fn(|i| i as u8),
                now,
                Duration::from_secs(10),
            )
            .unwrap();
        assert!(
            receiver.decrypt_video(&encrypted, now).is_ok(),
            "canonical pre-WebRTC ciphertext remains valid"
        );
        let transported =
            webrtc.call(json!({"codec":"av1","frames":[encrypted],"keys":[true],"mtu":192}));
        let assembled = frames(&transported).remove(0);
        assert_ne!(assembled, encrypted);
        assert!(
            !assembled.ends_with(&[0xfa, 0xfa]),
            "this pinned sample loses the DAVE trailer"
        );
        assert!(receiver.decrypt_video(&assembled, now).is_err());
        assert_eq!(
            reference.request(
                &json!({"op":"decrypt","slot":"cpp","user":11,"bytes":assembled,"video":true})
            )["ok"],
            false
        );
        report.push(json!({"suffix":name,"sender":role,"encrypted_length":encrypted.len(),"assembled":assembled,"upstream_accepted":true,"reference_decrypt_rejected":true}));
    }
    fs::write(
        root.join("av1-trailing-discard.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "requires real FFmpeg encoders/decoders and actual upstream WebRTC + libdave bridges"]
fn real_encoded_video_crosses_upstream_webrtc_and_decodes_identically() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("target/real-media/{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let mut webrtc = Bridge::new("webrtc");
    let mut reference = Bridge::new("reference");
    reference.call(json!({"op":"authority","group":1234567890u64}));
    let mut report = Vec::new();
    for (codec, name, suffix, scenario) in [
        (Codec::Vp8, "vp8", &[][..], "vp8"),
        (Codec::Vp9, "vp9", &[][..], "vp9"),
        (Codec::H264, "h264", &[][..], "h264"),
        (Codec::H265, "h265", &[][..], "h265"),
        (Codec::Av1, "av1", &[][..], "av1"),
        (Codec::Av1, "av1", &[0x12, 0][..], "av1-trailing-td"),
        (Codec::Av1, "av1", &[0x42, 0][..], "av1-trailing-tile-list"),
        (Codec::Av1, "av1", &[0x7a, 0][..], "av1-trailing-padding"),
        (
            Codec::Av1,
            "av1",
            &[0x12, 0, 0x42, 0, 0x7a, 0, 0x12, 0][..],
            "av1-trailing-combination",
        ),
    ] {
        let mut clip = generate(&root, codec, name);
        if codec == Codec::Av1 && suffix.is_empty() {
            reference_trailing_discard_negatives(&root, &mut webrtc, &mut reference);
        }
        // The caller removes the synthetic tails before either encryptor;
        // raw tail behavior is compared separately above.
        let reference_frames = clip.frames.clone();
        for frame in &mut clip.frames {
            frame.extend_from_slice(suffix);
        }
        assert!(clip.keys.contains(&true) && clip.keys.contains(&false));
        let original_hashes = decoded_hashes(&clip.path);
        let mut fragmented = false;
        let mut aggregated = false;
        for mtu in [192, 1200, 8192] {
            eprintln!("real media {scenario}/{mtu}");
            let baseline =
                webrtc.call(json!({"codec":name,"frames":clip.frames,"keys":clip.keys,"mtu":mtu}));
            let baseline_frames = frames(&baseline);
            let baseline_path = root.join(format!(
                "{scenario}-{mtu}-baseline.{}",
                if clip.ivf.is_some() { "ivf" } else { name }
            ));
            write_clip(&baseline_path, &clip, &baseline_frames);
            assert_eq!(
                decoded_hashes(&baseline_path),
                original_hashes,
                "normalized decoder baseline {name}/{mtu}"
            );
            fixed(&mut reference);
            let sender = Sender::new();
            sender.prepare(std::array::from_fn(|i| i as u8)).unwrap();
            sender.execute().unwrap();
            let rust_encrypted: Vec<_> = reference_frames
                .iter()
                .map(|frame| sender.encrypt_video(clip.codec, frame).unwrap())
                .collect();
            let rust_transport = transport(&mut webrtc, &clip, &rust_encrypted, mtu);
            let rust_reassembled = frames(&rust_transport);
            fs::write(
                root.join(format!("{scenario}-{mtu}-rust-reassembled.json")),
                serde_json::to_vec(&rust_transport).unwrap(),
            )
            .unwrap();
            if codec == Codec::Av1 {
                let stock = webrtc
                    .call(json!({"codec":name,"frames":rust_encrypted,"keys":clip.keys,"mtu":mtu}));
                for frame in frames(&stock) {
                    assert_eq!(reference.request(&json!({"op":"decrypt","slot":"cpp","user":11,"bytes":frame,"video":true}))["ok"], false,
                        "stock WebRTC AV1 normalization must fail strict libdave authentication");
                }
            }
            assert_eq!(
                rust_reassembled, rust_encrypted,
                "DAVE transport must preserve authenticated ciphertext for {name}"
            );
            let mut cpp_plain = Vec::new();
            for frame in &rust_reassembled {
                cpp_plain.push(bytes(
                    &reference.call(
                        json!({"op":"decrypt","slot":"cpp","user":11,"bytes":frame,"video":true}),
                    ),
                    "bytes",
                ));
            }
            let cpp_path = root.join(format!(
                "{scenario}-{mtu}-rust-to-cpp.{}",
                if clip.ivf.is_some() { "ivf" } else { name }
            ));
            write_clip(&cpp_path, &clip, &cpp_plain);
            assert_eq!(
                decoded_hashes(&cpp_path),
                original_hashes,
                "Rust->WebRTC->libdave->decoder {name}/{mtu}"
            );
            let cpp_encrypted: Vec<_> = reference_frames
                .iter()
                .map(|frame| {
                    bytes(
                        &reference
                            .call(json!({"op":"encrypt","slot":"cpp","codec":name,"bytes":frame})),
                        "bytes",
                    )
                })
                .collect();
            assert_eq!(
                rust_encrypted, cpp_encrypted,
                "equivalent sanitized input ciphertext {scenario}/{mtu}"
            );
            let cpp_transport = transport(&mut webrtc, &clip, &cpp_encrypted, mtu);
            fs::write(
                root.join(format!("{scenario}-{mtu}-cpp-reassembled.json")),
                serde_json::to_vec(&cpp_transport).unwrap(),
            )
            .unwrap();
            let now = Instant::now();
            let mut receiver = Receiver::new();
            receiver
                .install(
                    std::array::from_fn(|i| i as u8),
                    now,
                    Duration::from_secs(10),
                )
                .unwrap();
            let cpp_reassembled = frames(&cpp_transport);
            if codec == Codec::Av1 {
                let stock = webrtc
                    .call(json!({"codec":name,"frames":cpp_encrypted,"keys":clip.keys,"mtu":mtu}));
                for frame in frames(&stock) {
                    assert!(
                        receiver.decrypt_video(&frame, now).is_err(),
                        "stock WebRTC AV1 normalization must fail strict Rust authentication"
                    );
                }
            }
            assert_eq!(
                cpp_reassembled, cpp_encrypted,
                "DAVE transport must preserve authenticated ciphertext for {name}"
            );
            let rust_plain: Vec<_> = cpp_reassembled
                .iter()
                .map(|frame| receiver.decrypt_video(frame, now).unwrap())
                .collect();
            let rust_path = root.join(format!(
                "{scenario}-{mtu}-cpp-to-rust.{}",
                if clip.ivf.is_some() { "ivf" } else { name }
            ));
            write_clip(&rust_path, &clip, &rust_plain);
            assert_eq!(
                decoded_hashes(&rust_path),
                original_hashes,
                "libdave->WebRTC->Rust->decoder {name}/{mtu}"
            );
            for header in rust_transport["payload_headers"].as_array().unwrap() {
                let header = header.as_u64().unwrap();
                match codec {
                    Codec::H264 => {
                        fragmented |= header & 31 == 28;
                        aggregated |= header & 31 == 24;
                    }
                    Codec::H265 => {
                        fragmented |= (header >> 1) & 63 == 49;
                        aggregated |= (header >> 1) & 63 == 48;
                    }
                    _ => {
                        fragmented |= rust_transport["packet_counts"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|count| count.as_u64().unwrap() > 1)
                    }
                }
            }
            report.push(json!({"codec":name,"scenario":scenario,"appended_tail":suffix,"mtu":mtu,"frames":FRAMES,"keys":clip.keys,"decoded_sha256":original_hashes,"rust_packet_counts":rust_transport["packet_counts"],"cpp_packet_counts":cpp_transport["packet_counts"],"payload_headers":rust_transport["payload_headers"],"raw_av1_rejections_per_role":if codec == Codec::Av1 { FRAMES } else { 0 }}));
            fs::write(
                root.join("report.json"),
                serde_json::to_vec_pretty(&report).unwrap(),
            )
            .unwrap();
        }
        assert!(
            fragmented,
            "actual upstream fragmentation must be exercised for {name}"
        );
        if matches!(codec, Codec::H264 | Codec::H265) {
            assert!(
                aggregated,
                "actual upstream aggregation must be exercised for {name}"
            );
        }
    }
    fs::write(
        root.join("report.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "requires real FFmpeg encoders/decoders and actual upstream WebRTC + libdave bridges"]
fn packet_loss_and_frame_reordering_preserve_authentication_and_replay() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("target/media-delivery/{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let mut webrtc = Bridge::new("webrtc");
    let mut reference = Bridge::new("reference");
    reference.call(json!({"op":"authority","group":1234567890u64}));
    let mut report = Vec::new();
    for (codec, name) in [
        (Codec::Vp8, "vp8"),
        (Codec::Vp9, "vp9"),
        (Codec::H264, "h264"),
        (Codec::H265, "h265"),
        (Codec::Av1, "av1"),
    ] {
        let clip = generate(&root, codec, name);
        let original_hashes = decoded_hashes(&clip.path);
        fixed(&mut reference);
        let sender = Sender::new();
        sender.prepare(std::array::from_fn(|i| i as u8)).unwrap();
        sender.execute().unwrap();
        let rust_encrypted: Vec<_> = clip
            .frames
            .iter()
            .map(|frame| sender.encrypt_video(codec, frame).unwrap())
            .collect();
        let cpp_encrypted: Vec<_> = clip
            .frames
            .iter()
            .map(|frame| {
                bytes(
                    &reference
                        .call(json!({"op":"encrypt","slot":"cpp","codec":name,"bytes":frame})),
                    "bytes",
                )
            })
            .collect();
        assert_eq!(rust_encrypted, cpp_encrypted);
        let rust_transport = transport(&mut webrtc, &clip, &rust_encrypted, 192);
        let cpp_transport = transport(&mut webrtc, &clip, &cpp_encrypted, 192);
        let mut reassembled = frames(&cpp_transport);
        assert_eq!(frames(&rust_transport), reassembled);
        let mut packet_reordering = Vec::new();
        for (packet_order, sequence_start, duplicate_packets) in [
            ("ordered", 1, false),
            ("reverse", 1, false),
            ("pairs", 1, true),
            ("reverse", 65530, true),
        ] {
            for (role, encrypted) in [("rust", &rust_encrypted), ("cpp", &cpp_encrypted)] {
                let buffered = webrtc.call(json!({"codec":name,"frames":encrypted,"keys":clip.keys,"mtu":192,"dave_av1":true,"packet_buffer":true,"packet_order":packet_order,"sequence_start":sequence_start,"duplicate_packets":duplicate_packets}));
                assert_eq!(
                    frames(&buffered),
                    reassembled,
                    "buffered ciphertext {name}/{role}/{packet_order}"
                );
                let sequences: Vec<Vec<i64>> =
                    serde_json::from_value(buffered["packet_delivery_sequences"].clone()).unwrap();
                assert_eq!(sequences.len(), FRAMES);
                let mut next_sequence = sequence_start;
                for (index, delivered) in sequences.iter().enumerate() {
                    let count = rust_transport["packet_counts"][index].as_i64().unwrap();
                    let mut expected: Vec<_> = (next_sequence..next_sequence + count).collect();
                    next_sequence += count;
                    match packet_order {
                        "reverse" => expected.reverse(),
                        "pairs" => {
                            for pair in expected.as_chunks_mut::<2>().0 {
                                pair.swap(0, 1);
                            }
                        }
                        _ => (),
                    }
                    if duplicate_packets {
                        expected = expected
                            .into_iter()
                            .flat_map(|sequence| [sequence, sequence])
                            .collect();
                    }
                    assert_eq!(
                        *delivered, expected,
                        "actual packet arrival order {name}/{role}/{packet_order}/{index}"
                    );
                }
                packet_reordering.push(
                    json!({"sender":role,"order":packet_order,"sequence_start":sequence_start,"duplicate_packets":duplicate_packets,"delivery_sequences":sequences}),
                );
                reassembled = frames(&buffered);
            }
        }
        let packet_count = rust_transport["packet_counts"][0].as_u64().unwrap();
        assert!(packet_count > 2);
        let mut recovery_results = Vec::new();
        for recovery in ["rtx", "ulpfec", "flexfec"] {
            for (role, encrypted) in [("rust", &rust_encrypted), ("cpp", &cpp_encrypted)] {
                let recovered = webrtc.call(json!({"codec":name,"frames":encrypted,"keys":clip.keys,"mtu":192,"dave_av1":true,"packet_buffer":true,"drop_packet":1,"recovery":recovery,"sequence_start":65530}));
                assert_eq!(
                    frames(&recovered),
                    reassembled,
                    "recovered ciphertext {name}/{role}/{recovery}"
                );
                assert_eq!(recovered["recovery"].as_array().unwrap().len(), FRAMES);
                recovery_results
                    .push(json!({"sender":role,"mode":recovery,"frames":recovered["recovery"]}));
                reassembled = frames(&recovered);
            }
        }
        let canonical = reassembled.clone();
        assert_eq!(canonical, rust_encrypted);

        let now = Instant::now();
        let mut receiver = Receiver::new();
        receiver
            .install(
                std::array::from_fn(|i| i as u8),
                now,
                Duration::from_secs(10),
            )
            .unwrap();
        fixed(&mut reference);
        let receive = |receiver: &mut Receiver, frame: &[u8]| receiver.decrypt_video(frame, now);
        let mut losses = Vec::new();
        for drop_packet in [0, packet_count / 2, packet_count - 1] {
            for recovery in ["rtx", "ulpfec", "flexfec"] {
                let request = json!({"codec":name,"frames":[rust_encrypted[0]],"keys":[clip.keys[0]],"mtu":192,"drop_packet":drop_packet,"dave_av1":true,"packet_buffer":true,"recovery":recovery,"sequence_start":65530});
                let recovered = webrtc.call(request.clone());
                assert_eq!(frames(&recovered), vec![reassembled[0].clone()]);
                let mut unavailable = request;
                unavailable["supply_repair"] = false.into();
                let failure = webrtc.request(&unavailable);
                assert_eq!(failure["ok"], false);
                assert_eq!(
                    failure["error"],
                    if recovery == "rtx" {
                        "upstream RTX did not recover dropped packet"
                    } else {
                        "upstream FEC did not recover dropped packet"
                    }
                );
                recovery_results.push(json!({"sender":"equal-ciphertext","mode":recovery,"drop_packet":drop_packet,"repair":recovered["recovery"],"missing_repair":failure}));
            }
            let loss = webrtc.request(&json!({"codec":name,"frames":[rust_encrypted[0]],"keys":[clip.keys[0]],"mtu":192,"drop_packet":drop_packet,"dave_av1":true}));
            let buffered_loss = webrtc.request(&json!({"codec":name,"frames":[rust_encrypted[0]],"keys":[clip.keys[0]],"mtu":192,"drop_packet":drop_packet,"dave_av1":true,"packet_buffer":true}));
            assert_eq!(buffered_loss["ok"], false);
            assert_eq!(
                buffered_loss["error"],
                "upstream packet buffer did not release a complete frame"
            );
            let mut native_decryption_attempted = false;
            if loss["ok"] == true {
                let damaged = frames(&loss["result"]);
                assert_eq!(damaged.len(), 1);
                assert_ne!(damaged[0], reassembled[0]);
                assert!(
                    receive(&mut receiver, &damaged[0]).is_err(),
                    "packet loss accepted for {name}/{drop_packet}"
                );
                native_decryption_attempted = true;
                assert_eq!(reference.request(&json!({"op":"decrypt","slot":"cpp","user":11,"bytes":damaged[0],"video":true}))["ok"], false);
            } else {
                assert!(matches!(
                    loss["error"].as_str(),
                    Some(
                        "upstream packet buffer did not release a complete frame"
                            | "upstream frame assembly failed"
                    )
                ));
            }
            losses.push(json!({"drop_packet":drop_packet,"transport":loss,"buffered_transport":buffered_loss,"native_decryption_attempted":native_decryption_attempted}));
        }
        let mut tampered = reassembled[3].clone();
        let middle = tampered.len() / 2;
        tampered[middle] ^= 1;
        assert!(receive(&mut receiver, &tampered).is_err());
        assert_eq!(
            reference.request(
                &json!({"op":"decrypt","slot":"cpp","user":11,"bytes":tampered,"video":true})
            )["ok"],
            false
        );

        // Frame 2 is withheld until after frame 5; valid late delivery must work
        // after damaged frames, and every successful delivery must reject replay.
        let order = [3, 1, 5, 0, 2, 4];
        let mut plaintext = vec![Vec::new(); FRAMES];
        for index in order {
            let frame = &canonical[index];
            plaintext[index] = receive(&mut receiver, &reassembled[index]).unwrap();
            let native = bytes(
                &reference.call(
                    json!({"op":"decrypt","slot":"cpp","user":11,"bytes":frame,"video":true}),
                ),
                "bytes",
            );
            assert_eq!(
                plaintext[index], native,
                "reordered plaintext {name}/{index}"
            );
            assert!(receive(&mut receiver, &reassembled[index]).is_err());
            assert_eq!(
                reference.request(
                    &json!({"op":"decrypt","slot":"cpp","user":11,"bytes":frame,"video":true})
                )["ok"],
                false
            );
        }
        let path = root.join(format!(
            "recovered-{name}.{}",
            if clip.ivf.is_some() { "ivf" } else { name }
        ));
        write_clip(&path, &clip, &plaintext);
        assert_eq!(
            decoded_hashes(&path),
            original_hashes,
            "recovered decode {name}"
        );
        report.push(json!({"codec":name,"mtu":192,"packet_counts":rust_transport["packet_counts"],"packet_reordering":packet_reordering,"recovery":recovery_results,"losses":losses,"frame_delivery_order":order,"duplicate_rejections_per_role":FRAMES,"decoded_sha256":original_hashes}));
        fs::write(
            root.join("report.json"),
            serde_json::to_vec_pretty(&report).unwrap(),
        )
        .unwrap();
    }
}
