use super::*;
use std::{
    io::{BufRead, BufReader},
    process::Stdio,
};
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn encoded(value: &Value) -> Result<String> {
    Ok(hex(&serde_json::from_value::<Vec<u8>>(value.clone())?))
}
pub fn generate(args: &[String]) -> Result<()> {
    let reference = option(args, "--reference").unwrap_or("dependencies/libdave");
    let pin = git(&["-C", reference, "rev-parse", "HEAD"])?;
    ensure!(
        pin.trim() == "b5463c443df74db75a713c775b09a847621e6d62"
            && pin == git(&["rev-parse", "HEAD:dependencies/libdave"])?,
        "wrong reference"
    );
    let bridge = option(args, "--bridge")
        .unwrap_or("target/libdave-1.3-bridge/Release/rsdave_reference_bridge.exe");
    let mut child = Command::new(bridge)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut call = |request: Value| -> Result<Value> {
        serde_json::to_writer(&mut input, &request)?;
        writeln!(input)?;
        input.flush()?;
        let mut line = String::new();
        output.read_line(&mut line)?;
        let mut result: Value = serde_json::from_str(&line)?;
        ensure!(result["ok"] == true, "bridge rejected {}", request["op"]);
        Ok(result["result"].take())
    };
    let aad_lengths = [0, 1, 15, 16, 17, 63, 257];
    let mut matrix = Vec::new();
    for seed in [0u8, 91, 255] {
        let key = (0..16).map(|i| seed.wrapping_add(i)).collect::<Vec<_>>();
        for length in [0, 1, 15, 16, 17, 63, 64, 65, 255, 4096, 65536] {
            let plain = (0..length).map(|i| (i * 137) as u8).collect::<Vec<_>>();
            for counter in [0u32, 1, 1 << 24, u32::MAX] {
                let mut nonce = vec![0; 8];
                nonce.extend(counter.to_le_bytes());
                let mut tags = Vec::new();
                let mut ciphertext = None;
                for size in aad_lengths {
                    let result = call(
                        json!({"op":"aes_gcm8","key":key,"nonce":nonce,"aad":vec![seed;size],"bytes":plain}),
                    )?;
                    let bytes = encoded(&result["bytes"])?;
                    ensure!(
                        ciphertext.as_ref().is_none_or(|v| v == &bytes),
                        "ciphertext mismatch"
                    );
                    ciphertext = Some(bytes);
                    tags.push(encoded(&result["tag"])?);
                }
                matrix.push(json!({"seed":seed,"length":length,"counter":counter,"ciphertext":ciphertext,"tags":tags}));
            }
        }
    }
    let mut nist = Vec::new();
    for (length, ciphertext, tag) in [
        (0, "", "58e2fccefa7e3061"),
        (16, "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bd"),
    ] {
        let result = call(
            json!({"op":"aes_gcm8","key":vec![0;16],"nonce":vec![0;12],"aad":[],"bytes":vec![0;length]}),
        )?;
        ensure!(
            encoded(&result["bytes"])? == ciphertext && encoded(&result["tag"])? == tag,
            "NIST mismatch"
        );
        nist.push(json!({"key":"00".repeat(16),"nonce":"00".repeat(12),"aad":"","plaintext":"00".repeat(length),"ciphertext":ciphertext,"tag":tag}));
    }
    let mut identities = Vec::new();
    for scalar in [1, 2, 255] {
        let mut private = [0u8; 32];
        private[31] = scalar;
        let result = call(json!({"op":"identity_scalar","bytes":private}))?;
        identities.push(json!({"private":hex(&private),"jwk":result["jwk"],"public":encoded(&result["public"])?}));
    }
    call(json!({"op":"authority","group":1234567890}))?;
    let known = [0, u64::MAX];
    for (i, slot) in ["a", "b"].iter().enumerate() {
        call(json!({"op":"init","slot":slot,"user":known[i],"jwk":identities[i]["jwk"]}))?;
    }
    let package = call(json!({"op":"kp","slot":"b"}))?;
    let proposal = call(json!({"op":"add","epoch":0,"bytes":package["bytes"]}))?;
    let bundle =
        call(json!({"op":"proposals","slot":"a","bytes":proposal["bytes"],"known":known}))?;
    call(json!({"op":"commit","slot":"a","bytes":bundle["commit"]}))?;
    call(json!({"op":"welcome","slot":"b","bytes":bundle["welcome"],"known":known}))?;
    let mut pairwise = Vec::new();
    for version in [0, 1, 65535] {
        let result =
            call(json!({"op":"fingerprint","slot":"a","user":known[1],"version":version}))?;
        ensure!(
            result
                == call(json!({"op":"fingerprint","slot":"b","user":known[0],"version":version}))?,
            "fingerprint mismatch"
        );
        pairwise.push(json!({"version":version,"user_a":known[0],"user_b":known[1],"key_a":identities[0]["public"],"key_b":identities[1]["public"],"expected":encoded(&result["bytes"])?}));
    }
    drop(input);
    ensure!(child.wait()?.success(), "reference bridge error");
    let mut vectors = Vec::new();
    for (password, salt, log_n, r, p) in [
        ("", "", 4, 1, 1),
        ("password", "NaCl", 10, 8, 16),
        ("pleaseletmein", "SodiumChloride", 14, 8, 1),
    ] {
        let mut expected = [0; 64];
        scrypt::scrypt(
            password.as_bytes(),
            salt.as_bytes(),
            &scrypt::Params::new(log_n, r, p)?,
            &mut expected,
        )?;
        vectors.push(json!({"password":hex(password.as_bytes()),"salt":hex(salt.as_bytes()),"log_n":log_n,"r":r,"p":p,"expected":hex(&expected)}));
    }
    let previous = read("tests/vectors/crypto.json")?;
    ensure!(previous["scrypt"] == json!(vectors), "RFC 7914 mismatch");
    let result = json!({"libdave_revision":pin.trim(),"aad_lengths":aad_lengths,"aes_matrix":matrix,"nist":nist,"identities":identities,"pairwise":pairwise,"scrypt":vectors});
    let path = option(args, "--output").unwrap_or("tests/vectors/crypto.json");
    fs::write(path, serde_json::to_string(&result)? + "\n")?;
    Ok(())
}
