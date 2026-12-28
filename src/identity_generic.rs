//! Linux generic key storage, following libdave's key-file layout.
use super::{SessionError, SigningIdentity};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};
use zeroize::Zeroizing;

type Cache = Mutex<BTreeMap<PathBuf, Zeroizing<[u8; 32]>>>;

fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn directory() -> Result<PathBuf, SessionError> {
    let base = if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        PathBuf::from(xdg)
    } else if let Some(home) = std::env::var_os("HOME") {
        PathBuf::from(home).join(".config")
    } else {
        return Err(SessionError::Identity);
    };
    Ok(base.join("Discord Key Storage"))
}

fn key_path(directory: &Path, session_id: &str) -> PathBuf {
    directory.join(format!("{session_id}-2-1.key"))
}

fn remove_if_present(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn ensure_directory(directory: &Path) -> io::Result<()> {
    if directory.is_dir() {
        return Ok(());
    }
    let parent = directory
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_directory(parent)?;
    match fs::create_dir(directory) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && directory.is_dir() => {}
        Err(e) => return Err(e),
    }
    fs::File::open(parent)?.sync_all()
}

fn lock_directory(directory: &Path) -> io::Result<fs::File> {
    let file = fs::File::open(directory)?;
    file.lock()?;
    Ok(file)
}

// Earlier releases published a random .rsdave-<128-bit nonce>.tmp by hard link.
// After an interrupted unlink, only remove an alias proved to be this exact key.
fn remove_legacy_links(directory: &Path, path: &Path) -> io::Result<()> {
    let key = match fs::symlink_metadata(path) {
        Ok(key) if key.is_file() && key.nlink() > 1 => key,
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(nonce) = name
            .to_str()
            .and_then(|n| n.strip_prefix(".rsdave-"))
            .and_then(|n| n.strip_suffix(".tmp"))
        else {
            continue;
        };
        if nonce.len() != 32 || !nonce.bytes().all(|c| c.is_ascii_hexdigit()) {
            continue;
        }
        let meta = match fs::symlink_metadata(entry.path()) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if (meta.dev(), meta.ino()) == (key.dev(), key.ino()) {
            remove_if_present(&entry.path())?;
        }
    }
    Ok(())
}

fn read_key(path: &Path) -> io::Result<Zeroizing<String>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let mut jwk = Zeroizing::new(String::new());
    file.read_to_string(&mut jwk)?;
    Ok(jwk)
}

fn load_or_create_at(directory: &Path, session_id: &str) -> Result<SigningIdentity, SessionError> {
    ensure_directory(directory).map_err(|_| SessionError::Identity)?;
    let guard = lock_directory(directory).map_err(|_| SessionError::Identity)?;
    let path = key_path(directory, session_id);
    // A terminated publisher may have left this session's staging name behind.
    let temporary = path.with_extension("key.rsdave.tmp");
    remove_if_present(&temporary).map_err(|_| SessionError::Identity)?;
    match read_key(&path) {
        Ok(jwk) => {
            guard.sync_all().map_err(|_| SessionError::Identity)?;
            return SigningIdentity::from_jwk(&jwk);
        }

        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err(SessionError::Identity),
    }

    let identity = SigningIdentity::try_generate()?;
    let jwk = Zeroizing::new(identity.try_to_jwk()?);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(|_| SessionError::Identity)?;
    let result = file
        .write_all(jwk.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::hard_link(&temporary, &path));
    drop(file);
    fs::remove_file(temporary).map_err(|_| SessionError::Identity)?;
    match result {
        Ok(()) => {
            guard.sync_all().map_err(|_| SessionError::Identity)?;
            Ok(identity)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            guard.sync_all().map_err(|_| SessionError::Identity)?;
            SigningIdentity::from_jwk(&read_key(&path).map_err(|_| SessionError::Identity)?)
        }
        Err(_) => Err(SessionError::Identity),
    }
}

pub(super) fn load_or_create(session_id: &str) -> Result<SigningIdentity, SessionError> {
    let dir = std::path::absolute(directory()?).map_err(|_| SessionError::Identity)?;
    let path = key_path(&dir, session_id);
    let mut cache = cache().lock().map_err(|_| SessionError::Identity)?;
    if let Some(secret) = cache.get(&path) {
        return SigningIdentity::from_bytes(secret);
    }
    let identity = load_or_create_at(&dir, session_id)?;
    let secret = identity.0.secret().map_err(|_| SessionError::Identity)?;
    cache.insert(path, secret);
    Ok(identity)
}

pub(super) fn delete(session_id: &str) -> Result<bool, SessionError> {
    let mut cache = cache().lock().map_err(|_| SessionError::Identity)?;
    let dir = std::path::absolute(directory()?).map_err(|_| SessionError::Identity)?;
    let path = key_path(&dir, session_id);
    cache.remove(&path);
    let guard = match lock_directory(&dir) {
        Ok(guard) => guard,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(SessionError::Identity),
    };
    remove_legacy_links(&dir, &path).map_err(|_| SessionError::Identity)?;
    let staged = remove_if_present(&path.with_extension("key.rsdave.tmp"))
        .map_err(|_| SessionError::Identity)?;
    let removed = remove_if_present(&path).map_err(|_| SessionError::Identity)?;
    guard.sync_all().map_err(|_| SessionError::Identity)?;
    Ok(removed || staged)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        time::{SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn generic_key_file_roundtrips_and_does_not_follow_symlinks() {
        let id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/generic-identity-tests")
            .join(format!("{}-{id}", std::process::id()));
        let first = load_or_create_at(&directory, "session").unwrap();
        let canonical = key_path(&directory, "session");
        let staging = canonical.with_extension("key.rsdave.tmp");
        fs::hard_link(&canonical, &staging).unwrap();
        let second = load_or_create_at(&directory, "session").unwrap();
        assert!(!staging.exists());
        let old_alias = directory.join(".rsdave-00000000000000000000000000000001.tmp");
        fs::hard_link(&canonical, &old_alias).unwrap();
        remove_legacy_links(&directory, &canonical).unwrap();
        assert!(!old_alias.exists());
        assert_eq!(first.public_key(), second.public_key());
        let probe = directory.join("mode-probe");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&probe)
            .unwrap();
        let requested_mode = fs::metadata(probe).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            fs::metadata(key_path(&directory, "session"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            requested_mode
        );

        symlink(
            &key_path(&directory, "session"),
            key_path(&directory, "other"),
        )
        .unwrap();
        assert!(load_or_create_at(&directory, "other").is_err());
        assert_eq!(
            load_or_create_at(&directory, "session")
                .unwrap()
                .public_key(),
            first.public_key()
        );
    }
}
