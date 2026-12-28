//! Test-only JSON-lines bridge for browser media interoperability.
use rsdave::{Codec, Receiver, Sender};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead},
    time::{Duration, Instant},
};

fn main() {
    let sender = Sender::new();
    sender.prepare(std::array::from_fn(|i| i as u8)).unwrap();
    sender.execute().unwrap();
    let mut receiver = Receiver::new();
    let mut normalization = Receiver::new();
    let now = Instant::now();
    for receiver in [&mut receiver, &mut normalization] {
        receiver
            .install(
                std::array::from_fn(|i| i as u8),
                now,
                Duration::from_secs(10),
            )
            .unwrap();
    }
    // JSON responses own their bytes; these buffers can serve the next request.
    let mut encrypted = Vec::new();
    let mut plaintext = Vec::new();
    let mut input = Vec::<u8>::new();
    let mut stdin = io::stdin().lock();
    let mut line = String::new();
    loop {
        line.clear();
        let read = stdin.read_line(&mut line);
        if matches!(read, Ok(0)) {
            break;
        }
        if line.ends_with('\n') {
            line.pop();
            if line.ends_with('\r') {
                line.pop();
            }
        }
        let result = (|| -> Result<Value, Box<dyn std::error::Error>> {
            read?;
            let request: Value = serde_json::from_str(&line)?;
            Vec::<u8>::deserialize_in_place(&request["bytes"], &mut input)?;
            let codec = match request["codec"].as_str() {
                Some("vp8") => Codec::Vp8,
                Some("vp9") => Codec::Vp9,
                Some("h264") => Codec::H264,
                Some("h265") => Codec::H265,
                Some("av1") => Codec::Av1,
                _ => return Err("unsupported codec".into()),
            };
            Ok(match request["op"].as_str() {
                Some("encrypt") => {
                    sender.encrypt_video_into(codec, &input, &mut encrypted)?;
                    normalization.decrypt_video_into(&encrypted, Instant::now(), &mut plaintext)?;
                    json!({"bytes":encrypted,"normalized":plaintext})
                }
                Some("decrypt") => {
                    let canonical = &input;
                    let plain =
                        receiver.decrypt_video_into(canonical, Instant::now(), &mut plaintext);
                    match plain {
                        Ok(()) => json!({"bytes":plaintext,"canonical":canonical}),
                        Err(error) => json!({"rejected":error.to_string(),"canonical":canonical}),
                    }
                }
                _ => return Err("unsupported operation".into()),
            })
        })();
        match result {
            Ok(result) => println!("{}", json!({"ok":true,"result":result})),
            Err(error) => println!("{}", json!({"ok":false,"error":error.to_string()})),
        }
    }
}
