//! Test-only MLS/browser bridge. Never returns private identities or exporter secrets.
use rsdave::{Codec, Receiver, Sender, session::Session};
use rsdave_boringssl::sha256;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, BufRead},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[path = "../../../support/mls.rs"]
mod mls;

struct Participant {
    session: Session,
    user: u64,
    media_user: u64,
    shadow: Sender,
    normalization: Receiver,
    // Commands are serial; JSON responses own their bytes before the next command.
    encrypted: Vec<u8>,
    plaintext: Vec<u8>,
    input: Vec<u8>,
}

fn number(request: &Value, field: &str) -> Result<u64> {
    request[field]
        .as_u64()
        .ok_or_else(|| format!("missing integer: {field}").into())
}
fn bytes(request: &Value) -> Result<Vec<u8>> {
    Ok(Vec::<u8>::deserialize(&request["bytes"])?)
}
fn known(request: &Value) -> Result<BTreeSet<u64>> {
    Ok(BTreeSet::<u64>::deserialize(&request["known"])?)
}
fn codec(request: &Value) -> Result<Codec> {
    Ok(match request["codec"].as_str().unwrap_or("opus") {
        "opus" => Codec::Opus,
        "vp8" => Codec::Vp8,
        "vp9" => Codec::Vp9,
        "h264" => Codec::H264,
        "h265" => Codec::H265,
        "av1" => Codec::Av1,
        _ => return Err("unsupported codec".into()),
    })
}

fn command(participants: &mut BTreeMap<String, Participant>, request: Value) -> Result<Value> {
    let op = request["op"].as_str().ok_or("missing operation")?;
    if op == "local_pair" {
        let group = 1234567890;
        let authority = mls::Authority::new(group);
        let external = authority.package();
        for (slot, user) in [("rust", 11), ("peer", 22)] {
            command(
                participants,
                json!({"op":"init","slot":slot,"group":group,"user":user,"bytes":external}),
            )?;
        }
        let package = command(participants, json!({"op":"kp","slot":"peer"}))?;
        let package = Vec::<u8>::deserialize(&package["bytes"])?;
        let proposal = [vec![0], mls::vector(&authority.add(0, &package))].concat();
        let bundle = command(
            participants,
            json!({"op":"proposals","bytes":proposal,"known":[11,22]}),
        )?;
        command(
            participants,
            json!({"op":"commit","bytes":bundle["commit"],"known":[11,22]}),
        )?;
        command(
            participants,
            json!({"op":"welcome","slot":"peer","bytes":bundle["welcome"],"known":[11,22]}),
        )?;
        let authenticator = command(participants, json!({"op":"auth"}))?;
        assert_eq!(
            authenticator,
            command(participants, json!({"op":"auth","slot":"peer"}))?
        );
        participants.remove("peer");
        command(
            participants,
            json!({"op":"media_prepare","transition":1,"sender_user":11,"grace":10}),
        )?;
        command(participants, json!({"op":"media_execute","transition":1}))?;
        return Ok(json!({"epoch":1,"roster":[11,22],"verified":true}));
    }
    let slot = request["slot"].as_str().unwrap_or("rust");
    if op == "init" {
        let user = number(&request, "user")?;
        let mut session = Session::new(number(&request, "group")?, user)?;
        session.set_external_sender(&bytes(&request)?)?;
        participants.insert(
            slot.into(),
            Participant {
                session,
                user,
                media_user: user,
                shadow: Sender::new(),
                normalization: Receiver::new(),
                encrypted: Vec::new(),
                plaintext: Vec::new(),
                input: Vec::new(),
            },
        );
        return Ok(json!({}));
    }
    let participant = participants.get_mut(slot).ok_or("unknown participant")?;
    let session = &mut participant.session;
    let now = Instant::now();
    Ok(match op {
        "kp" => json!({"bytes":session.key_package()?}),
        "proposals" => {
            let bundle = session.process_proposals(&bytes(&request)?, &known(&request)?)?;
            match bundle {
                Some(bundle) => json!({"commit":bundle.commit,"welcome":bundle.welcome}),
                None => json!({"commit":null,"welcome":null}),
            }
        }
        "commit" => {
            let outcome = session.process_commit(&bytes(&request)?, &known(&request)?)?;
            match outcome {
                rsdave::session::CommitOutcome::Applied { epoch, roster, .. } => {
                    json!({"epoch":epoch,"roster":roster.keys().collect::<Vec<_>>()})
                }
                _ => return Err("expected applied commit".into()),
            }
        }
        "welcome" => {
            let roster = session.process_welcome(&bytes(&request)?, &known(&request)?)?;
            json!({"roster":roster.keys().collect::<Vec<_>>()})
        }
        "auth" => {
            json!({"bytes":session.epoch_authenticator()?,"roster":session.roster()?.keys().collect::<Vec<_>>()})
        }
        "hashes" => {
            let secret = session.media_secret(number(&request, "user")?)?;
            json!({"domain":sha256(&secret).as_ref().to_vec()})
        }
        "media_prepare" => {
            let transition = u16::try_from(number(&request, "transition")?)?;
            let user = number(&request, "sender_user")?;
            if participant.media_user != user && participant.media_user != participant.user {
                return Err("changing shadow sender identity is unsupported".into());
            }
            let grace = Duration::from_secs(request["grace"].as_u64().unwrap_or(10));
            session.prepare_media(transition, now, grace)?;
            let secret = session.media_secret(user)?;
            if user != participant.user {
                participant.shadow.prepare(secret)?;
            }
            participant.normalization.install(secret, now, grace)?;
            participant.media_user = user;
            json!({})
        }
        "media_execute" => {
            session.execute_media(u16::try_from(number(&request, "transition")?)?)?;
            if participant.media_user != participant.user {
                participant.shadow.execute()?;
            }
            json!({})
        }
        "encrypt" => {
            let input = &mut participant.input;
            Vec::<u8>::deserialize_in_place(&request["bytes"], input)?;
            let codec = codec(&request)?;
            let encrypted = &mut participant.encrypted;
            if participant.media_user == participant.user {
                if codec == Codec::Opus {
                    session.encrypt_opus_into(input, encrypted)?;
                } else {
                    session.encrypt_video_into(codec, input, encrypted)?;
                }
            } else if codec == Codec::Opus {
                participant.shadow.encrypt_opus_into(input, encrypted)?;
            } else {
                participant
                    .shadow
                    .encrypt_video_into(codec, input, encrypted)?;
            }
            if request["normalize"] == false {
                return Ok(json!({"bytes":encrypted}));
            }
            let normalized = &mut participant.plaintext;
            if codec == Codec::Opus {
                participant
                    .normalization
                    .decrypt_opus_into(encrypted, now, normalized)?;
            } else {
                participant
                    .normalization
                    .decrypt_video_into(encrypted, now, normalized)?;
            }
            json!({"bytes":encrypted,"normalized":normalized})
        }
        "decrypt" => {
            let input = &mut participant.input;
            Vec::<u8>::deserialize_in_place(&request["bytes"], input)?;
            let user = number(&request, "user")?;
            let plain = &mut participant.plaintext;
            let result = if request["video"].as_bool().unwrap_or(true) {
                session.decrypt_video_into(user, input, now, plain)
            } else {
                session.decrypt_opus_into(user, input, now, plain)
            };
            match result {
                Ok(()) if request["compact"] == true => json!({"bytes":plain}),
                Ok(()) => json!({"bytes":plain,"canonical":input}),
                Err(rsdave::session::SessionError::Media(error)) => {
                    json!({"rejected":error.to_string(),"canonical":input})
                }
                Err(error) => return Err(error.into()),
            }
        }
        _ => return Err("unknown operation".into()),
    })
}

fn main() {
    let mut participants = BTreeMap::new();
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
        let result = (|| {
            read?;
            command(&mut participants, serde_json::from_str(&line)?)
        })();
        let response = match result {
            Ok(result) => json!({"ok":true,"result":result}),
            Err(error) => json!({"ok":false,"error":error.to_string()}),
        };
        println!("{response}");
    }
}
