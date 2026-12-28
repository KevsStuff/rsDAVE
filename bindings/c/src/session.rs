use super::{destroy, input, output};
use rsdave::{
    SigningIdentity, generate_native_pairwise_fingerprint,
    session::{CommitOutcome, Session, SessionError},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::{CStr, CString, c_char, c_void},
    ptr,
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

type Failure = extern "C" fn(*const c_char, *const c_char, *mut c_void);
type Fingerprint = extern "C" fn(*const u8, usize, *mut c_void);
type Roster = BTreeMap<u64, Vec<u8>>;
pub(super) type Ratchet = Zeroizing<[u8; 16]>;

#[cfg(target_family = "wasm")]
#[unsafe(no_mangle)]
extern "C" fn rsdaveTransientKeyCreate() -> *mut SigningIdentity {
    SigningIdentity::try_generate().map_or(ptr::null_mut(), |k| Box::into_raw(Box::new(k)))
}

#[cfg(target_family = "wasm")]
#[unsafe(no_mangle)]
unsafe extern "C" fn rsdaveTransientKeyDestroy(key: *mut SigningIdentity) {
    unsafe { destroy(key) }
}

#[cfg(target_family = "wasm")]
#[unsafe(no_mangle)]
unsafe extern "C" fn rsdaveSessionInitWithTransientKey(
    h: Option<&Handle>,
    version: u16,
    group: u64,
    id: *const c_char,
    id_len: usize,
    key: Option<&SigningIdentity>,
) {
    let Some((h, key)) = h.zip(key) else { return };
    let user = unsafe { user_id(id) };
    let recognize = unsafe { canonical(id, Some(id_len)) }.is_some();
    h.with(
        |s| match s.session.init_with_transient_key(version, group, user, key) {
            Ok(()) => {
                s.user = user;
                s.session.set_implicit_self_recognition(recognize);
            }
            Err(e) => {
                let _ = s.session.reset();
                s.errors
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(("Init", e));
            }
        },
    );
}

#[unsafe(no_mangle)]
extern "C" fn rsdaveKeyRatchetSecret(key: Option<&Ratchet>) -> *const u8 {
    key.map_or(ptr::null(), |s| s.as_ptr())
}

struct State {
    session: Session,
    known: BTreeSet<u64>,
    auth_id: String,
    user: u64,
    errors: Arc<Mutex<Vec<(&'static str, SessionError)>>>,
}
struct Handle {
    state: Mutex<State>,
    callback: Option<Failure>,
    data: usize,
}

impl Handle {
    fn with<T>(&self, op: impl FnOnce(&mut State) -> T) -> T {
        let callback = self.callback;
        let data = self.data;
        let (value, errors) = rsdave::with_deferred_native_logs(|| {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let result = op(&mut state);
            let errors =
                std::mem::take(&mut *state.errors.lock().unwrap_or_else(|p| p.into_inner()));
            (result, errors)
        });
        if let Some(callback) = callback {
            for (site, error) in errors {
                let site = CString::new(site).expect("static failure source");
                let reason = CString::new(error.to_string()).expect("typed session failure");
                callback(site.as_ptr(), reason.as_ptr(), data as *mut c_void);
            }
        }
        value
    }
}

unsafe fn user_id(id: *const c_char) -> u64 {
    if id.is_null() {
        return 0;
    }
    unsafe { libc::strtoull(id, ptr::null_mut(), 10) as u64 }
}

unsafe fn canonical(id: *const c_char, len: Option<usize>) -> Option<u64> {
    if id.is_null() {
        return None;
    }
    let text = unsafe { CStr::from_ptr(id) };
    if len.is_some_and(|len| text.to_bytes().len() != len) {
        return None;
    }
    let text = text.to_str().ok()?;
    if text.starts_with('+') || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionCreate(
    _context: *mut c_void,
    auth: *const c_char,
    callback: Option<Failure>,
    data: *mut c_void,
) -> *mut Handle {
    let auth_id = if auth.is_null() {
        String::new()
    } else {
        let Ok(s) = unsafe { CStr::from_ptr(auth) }.to_str() else {
            return ptr::null_mut();
        };
        s.to_owned()
    };
    let Ok(mut session) = Session::uninitialized() else {
        return ptr::null_mut();
    };
    let errors = Arc::new(Mutex::new(Vec::new()));
    if callback.is_some() {
        let queue = Arc::clone(&errors);
        session.set_native_failure_callback(Some(Arc::new(move |site, error| {
            queue
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push((site, error.clone()));
        })));
    }
    Box::into_raw(Box::new(Handle {
        state: Mutex::new(State {
            session,
            known: BTreeSet::new(),
            auth_id,
            user: 0,
            errors,
        }),
        callback,
        data: data as usize,
    }))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionDestroy(h: *mut Handle) {
    unsafe { destroy(h) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionInit(
    h: Option<&Handle>,
    version: u16,
    group: u64,
    id: *const c_char,
) {
    let len = if id.is_null() {
        0
    } else {
        unsafe { CStr::from_ptr(id) }.to_bytes().len()
    };
    unsafe {
        rsdaveSessionInitCpp(
            h,
            version,
            group,
            id,
            len,
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
    }
}

fn persisted(id: &str) -> Result<SigningIdentity, SessionError> {
    #[cfg(all(
        feature = "persistent-keys",
        any(target_os = "windows", target_os = "linux", target_os = "macos")
    ))]
    {
        SigningIdentity::load_or_create_persisted(id)
    }
    #[cfg(not(all(
        feature = "persistent-keys",
        any(target_os = "windows", target_os = "linux", target_os = "macos")
    )))]
    {
        let _ = id;
        Err(SessionError::Identity)
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rsdaveSessionInitCpp(
    h: Option<&Handle>,
    version: u16,
    group: u64,
    id: *const c_char,
    id_len: usize,
    jwk: *const c_char,
    out: *mut *mut u8,
    len: *mut usize,
) {
    let Some(h) = h else { return };
    let user = unsafe { user_id(id) };
    let recognize = unsafe { canonical(id, Some(id_len)) }.is_some();
    let created = h.with(|s| {
        let result = (|| {
            let mut generated = false;
            let key = if !jwk.is_null() {
                SigningIdentity::from_jwk(
                    unsafe { CStr::from_ptr(jwk) }
                        .to_str()
                        .map_err(|_| SessionError::Identity)?,
                )?
            } else if !s.auth_id.is_empty() {
                match persisted(&s.auth_id) {
                    Ok(key) => key,
                    Err(e) => {
                        s.errors
                            .lock()
                            .unwrap_or_else(|p| p.into_inner())
                            .push(("GetPersistedKeyPair", e));
                        generated = true;
                        SigningIdentity::try_generate()?
                    }
                }
            } else {
                generated = true;
                SigningIdentity::try_generate()?
            };
            let export = if generated && !out.is_null() && !len.is_null() {
                Some(Zeroizing::new(key.try_to_jwk()?))
            } else {
                None
            };
            s.session.init_with_identity(version, group, user, key)?;
            s.user = user;
            s.session.set_implicit_self_recognition(recognize);
            Ok(export)
        })();
        result.unwrap_or_else(|e| {
            let _ = s.session.reset();
            s.errors
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(("Init", e));
            None
        })
    });
    unsafe {
        output(
            created.as_ref().map(|v| v.as_bytes()).unwrap_or_default(),
            out,
            len,
        )
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn rsdavePersistedPublicKey(
    id: *const c_char,
    key: *mut *mut u8,
    key_len: *mut usize,
    sig: *mut *mut u8,
    sig_len: *mut usize,
) {
    let result = (!id.is_null())
        .then(|| unsafe { CStr::from_ptr(id) })
        .and_then(|s| s.to_str().ok())
        .and_then(|s| {
            let k = persisted(s).ok()?;
            Some((k.try_public_key().ok()?, k.self_signature(s).ok()?))
        });
    let (public, signature) = result.unwrap_or_default();
    unsafe {
        output(&public, key, key_len);
        output(&signature, sig, sig_len);
    }
}

#[unsafe(no_mangle)]
extern "C" fn daveSessionReset(h: Option<&Handle>) {
    if let Some(h) = h {
        h.with(|s| {
            let _ = s.session.reset();
        });
    }
}
#[unsafe(no_mangle)]
extern "C" fn daveSessionSetProtocolVersion(h: Option<&Handle>, v: u16) {
    if let Some(h) = h {
        h.with(|s| s.session.set_protocol_version(v));
    }
}
#[unsafe(no_mangle)]
extern "C" fn daveSessionGetProtocolVersion(h: Option<&Handle>) -> u16 {
    h.map_or(0, |h| h.with(|s| s.session.protocol_version()))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionGetLastEpochAuthenticator(
    h: Option<&Handle>,
    ptr: *mut *mut u8,
    len: *mut usize,
) {
    let value = h
        .and_then(|h| h.with(|s| s.session.epoch_authenticator().ok()))
        .unwrap_or_default();
    unsafe { output(&value, ptr, len) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionSetExternalSender(h: Option<&Handle>, p: *const u8, n: usize) {
    if let (Some(h), Some(bytes)) = (h, unsafe { input(p, n) }) {
        h.with(|s| {
            let _ = s.session.set_external_sender(bytes);
        });
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionAddRecognizedUser(h: Option<&Handle>, id: *const c_char) {
    if let (Some(h), Some(id)) = (h, unsafe { canonical(id, None) }) {
        h.with(|s| s.known.insert(id));
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionRemoveRecognizedUser(h: Option<&Handle>, id: *const c_char) {
    if let (Some(h), Some(id)) = (h, unsafe { canonical(id, None) }) {
        h.with(|s| s.known.remove(&id));
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionGetMarshalledKeyPackage(
    h: Option<&Handle>,
    ptr: *mut *mut u8,
    len: *mut usize,
) {
    let value = h
        .and_then(|h| h.with(|s| s.session.key_package().ok()))
        .unwrap_or_default();
    unsafe { output(&value, ptr, len) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionProcessProposals(
    h: Option<&Handle>,
    p: *const u8,
    n: usize,
    ptr: *mut *mut u8,
    len: *mut usize,
) {
    let bundle = h.zip(unsafe { input(p, n) }).and_then(|(h, bytes)| {
        h.with(|s| s.session.process_proposals(bytes, &s.known).ok().flatten())
    });
    let Some(bundle) = bundle else {
        return unsafe { output(&[], ptr, len) };
    };
    let welcome = bundle.welcome.as_deref().unwrap_or_default();
    unsafe {
        crate::output_with(bundle.commit.len() + welcome.len(), ptr, len, |data| {
            ptr::copy_nonoverlapping(bundle.commit.as_ptr(), data, bundle.commit.len());
            ptr::copy_nonoverlapping(
                welcome.as_ptr(),
                data.add(bundle.commit.len()),
                welcome.len(),
            );
        });
    }
}

enum Commit {
    Failed,
    Ignored,
    Applied(Roster),
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionProcessCommit(
    h: Option<&Handle>,
    p: *const u8,
    n: usize,
) -> *mut Commit {
    let Some(h) = h else { return ptr::null_mut() };
    let outcome = unsafe { input(p, n) }
        .and_then(|bytes| h.with(|s| s.session.process_commit(bytes, &s.known).ok()));
    Box::into_raw(Box::new(match outcome {
        None => Commit::Failed,
        Some(CommitOutcome::IgnoredDuringReset) => Commit::Ignored,
        Some(CommitOutcome::Applied { changes, .. }) => Commit::Applied(changes),
        Some(CommitOutcome::Removed) => Commit::Applied(Roster::new()),
    }))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionProcessWelcome(
    h: Option<&Handle>,
    p: *const u8,
    n: usize,
) -> *mut Roster {
    h.zip(unsafe { input(p, n) })
        .and_then(|(h, bytes)| {
            h.with(|s| s.session.process_welcome_with_changes(bytes, &s.known).ok())
        })
        .map_or(ptr::null_mut(), |result| {
            Box::into_raw(Box::new(result.changes))
        })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionGetKeyRatchet(
    h: Option<&Handle>,
    id: *const c_char,
) -> *mut Ratchet {
    let user = unsafe { user_id(id) };
    h.and_then(|h| h.with(|s| s.session.media_secret(user).ok()))
        .map_or(ptr::null_mut(), |s| {
            Box::into_raw(Box::new(Zeroizing::new(s)))
        })
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveKeyRatchetDestroy(h: *mut Ratchet) {
    unsafe { destroy(h) }
}
// Each scrypt calculation needs roughly 16 MiB. Keep the work bounded
// without leaving idle threads behind when an embedding DLL is unloaded.
type FingerprintJob = Box<dyn FnOnce() + Send>;
const MAX_WORKERS: usize = 4;
const MAX_WAITING: usize = 64;

#[derive(Default)]
struct Fingerprints {
    workers: usize,
    jobs: VecDeque<FingerprintJob>,
}

static FINGERPRINTS: Mutex<Fingerprints> = Mutex::new(Fingerprints {
    workers: 0,
    jobs: VecDeque::new(),
});

fn fingerprint_worker() {
    loop {
        let job = {
            let mut state = FINGERPRINTS.lock().unwrap_or_else(|p| p.into_inner());
            let Some(job) = state.jobs.pop_front() else {
                state.workers -= 1;
                return;
            };
            job
        };
        // Both scrypt and the potentially reentrant host callback run unlocked.
        job();
    }
}

fn submit_fingerprint(job: FingerprintJob) -> bool {
    let mut state = FINGERPRINTS.lock().unwrap_or_else(|p| p.into_inner());
    if state.jobs.len() >= MAX_WAITING {
        return false;
    }
    if state.workers < MAX_WORKERS
        && std::thread::Builder::new()
            .spawn(fingerprint_worker)
            .is_ok()
    {
        state.workers += 1;
    }
    if state.workers == 0 {
        return false;
    }
    state.jobs.push_back(job);
    true
}

#[unsafe(no_mangle)]
unsafe extern "C" fn daveSessionGetPairwiseFingerprint(
    h: Option<&Handle>,
    version: u16,
    id: *const c_char,
    callback: Option<Fingerprint>,
    data: *mut c_void,
) {
    let Some(callback) = callback else { return };
    let user = unsafe { user_id(id) };
    let keys = h.and_then(|h| {
        h.with(|s| {
            let remote = s.session.member_signing_key(user).ok()?.to_vec();
            Some((s.session.signing_public_key().to_vec(), s.user, remote))
        })
    });
    let data = data as usize;
    if let Some((local, local_id, remote)) = keys
        && submit_fingerprint(Box::new(
            move || match generate_native_pairwise_fingerprint(
                version, &local, local_id, &remote, user,
            ) {
                Ok(bytes) => callback(bytes.as_ptr(), bytes.len(), data as *mut c_void),
                Err(_) => callback(ptr::null(), 0, data as *mut c_void),
            },
        ))
    {
        return;
    }
    callback(ptr::null(), 0, data as *mut c_void);
}
#[unsafe(no_mangle)]
extern "C" fn daveCommitResultIsFailed(r: Option<&Commit>) -> bool {
    matches!(r, Some(Commit::Failed))
}
#[unsafe(no_mangle)]
extern "C" fn daveCommitResultIsIgnored(r: Option<&Commit>) -> bool {
    matches!(r, Some(Commit::Ignored))
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveCommitResultDestroy(h: *mut Commit) {
    unsafe { destroy(h) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveWelcomeResultDestroy(h: *mut Roster) {
    unsafe { destroy(h) }
}

fn changes(commit: Option<&Commit>) -> Option<&Roster> {
    match commit {
        Some(Commit::Applied(r)) => Some(r),
        _ => None,
    }
}
unsafe fn ids(roster: Option<&Roster>, p: *mut *mut u64, n: *mut usize) {
    let Some(roster) = roster else {
        return unsafe { output(&[], p, n) };
    };
    unsafe {
        crate::output_with(roster.len(), p, n, |data| {
            for (i, &id) in roster.keys().enumerate() {
                data.add(i).write(id);
            }
        });
    }
}
unsafe fn signature(roster: Option<&Roster>, id: u64, p: *mut *mut u8, n: *mut usize) {
    unsafe {
        output(
            roster
                .and_then(|r| r.get(&id))
                .map(Vec::as_slice)
                .unwrap_or_default(),
            p,
            n,
        )
    }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveCommitResultGetRosterMemberIds(
    r: Option<&Commit>,
    p: *mut *mut u64,
    n: *mut usize,
) {
    unsafe { ids(changes(r), p, n) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveWelcomeResultGetRosterMemberIds(
    r: Option<&Roster>,
    p: *mut *mut u64,
    n: *mut usize,
) {
    unsafe { ids(r, p, n) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveCommitResultGetRosterMemberSignature(
    r: Option<&Commit>,
    id: u64,
    p: *mut *mut u8,
    n: *mut usize,
) {
    unsafe { signature(changes(r), id, p, n) }
}
#[unsafe(no_mangle)]
unsafe extern "C" fn daveWelcomeResultGetRosterMemberSignature(
    r: Option<&Roster>,
    id: u64,
    p: *mut *mut u8,
    n: *mut usize,
) {
    unsafe { signature(r, id, p, n) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_load_is_bounded_and_callbacks_run_unlocked() {
        use std::sync::{Barrier, mpsc};
        use std::time::Duration;
        let barrier = Arc::new(Barrier::new(MAX_WORKERS + 1));
        let (started, running) = mpsc::channel();
        for _ in 0..MAX_WORKERS {
            let gate = barrier.clone();
            let started = started.clone();
            assert!(submit_fingerprint(Box::new(move || {
                started.send(()).unwrap();
                gate.wait();
            })));
        }
        for _ in 0..MAX_WORKERS {
            running.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        let (finished, received) = mpsc::channel();
        for _ in 0..MAX_WAITING {
            let done = finished.clone();
            assert!(submit_fingerprint(Box::new(move || done.send(()).unwrap())));
        }
        let accepted = submit_fingerprint(Box::new(|| {}));
        barrier.wait();
        assert!(!accepted);
        for _ in 0..MAX_WAITING {
            received.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    }

    #[test]
    fn canonical_user_ids_preserve_string_and_length_checks() {
        for (text, expected) in [
            (c"0", Some(0)),
            (c"18446744073709551615", Some(u64::MAX)),
            (c"18446744073709551616", None),
            (c"00", None),
            (c"01", None),
            (c"+1", None),
            (c"-1", None),
            (c"", None),
            (c" 1", None),
            (c"\xff", None),
        ] {
            let len = text.to_bytes().len();
            assert_eq!(unsafe { canonical(text.as_ptr(), None) }, expected);
            assert_eq!(unsafe { canonical(text.as_ptr(), Some(len)) }, expected);
            assert_eq!(unsafe { canonical(text.as_ptr(), Some(len + 1)) }, None);
        }
    }
}
