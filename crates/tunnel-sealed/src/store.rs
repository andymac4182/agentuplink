//! What a machine keeps: its key, the apps it approved and the invites that
//! wait.  Each is a file of its own, so the program that serves and the
//! command a person runs can change them at the same time, and what one
//! removes is gone for the other.

use std::{
    io::{Error, ErrorKind, Result, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{Fingerprint, Invite};

const MAX_NAME: usize = 64;

/// An app that may come in.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct Approved {
    #[serde(skip)]
    pub id: Option<Fingerprint>,
    pub name: String,
    /// Seconds since 1970.
    pub since: u64,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Waiting {
    until: u64,
}

/// A directory that only its owner can read.
#[derive(Clone, Debug)]
pub struct Store(PathBuf);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn private_directory(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Not there is an answer, and anything else is not.
fn found<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_private(path: &Path) -> Result<Zeroizing<String>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            return Err(Error::other("others can read this key"));
        }
    }
    std::fs::read_to_string(path).map(Zeroizing::new)
}

impl Store {
    /// The one in a connector's state directory.
    #[must_use]
    pub fn in_state(directory: &Path) -> Self {
        Self(directory.join("sealed"))
    }

    fn apps(&self) -> PathBuf {
        self.0.join("apps")
    }

    fn app(&self, id: Fingerprint) -> PathBuf {
        self.apps().join(format!("{id}.json"))
    }

    fn invite_at(&self, secret: &str) -> PathBuf {
        // A copy of the directory does not let anyone in.
        let name = format!("{}.json", Fingerprint::of(secret.as_bytes()));
        self.0.join("invites").join(name)
    }

    /// Write a file whole or not at all.  `replace` says what becomes of one
    /// that is there.
    fn write(&self, path: &Path, content: &[u8], replace: bool) -> Result<()> {
        private_directory(path.parent().unwrap_or(&self.0))?;
        let staged = self.0.join(format!(".new-{}", Uuid::new_v4()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let written = options.open(&staged).and_then(|mut file| {
            file.write_all(content)?;
            file.sync_all()?;
            if replace {
                return std::fs::rename(&staged, path);
            }
            match std::fs::hard_link(&staged, path) {
                Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
                linked => linked,
            }
        });
        let _ = std::fs::remove_file(&staged);
        written
    }

    /// The machine's key, if it has one.
    fn existing_key(&self) -> Result<Option<KeyPair>> {
        let path = self.0.join("machine.key");
        let Some(pem) = found(read_private(&path))
            .map_err(|error| Error::new(error.kind(), format!("{}: {error}", path.display())))?
        else {
            return Ok(None);
        };
        KeyPair::from_pem(&pem)
            .ok()
            .filter(|key| key.is_compatible(&PKCS_ECDSA_P256_SHA256))
            .map(Some)
            .ok_or_else(|| Error::other(format!("{}: not a P-256 key", path.display())))
    }

    /// The machine's key, made when there is none.
    pub(crate) fn key(&self) -> Result<KeyPair> {
        if let Some(key) = self.existing_key()? {
            return Ok(key);
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(Error::other)?;
        let pem = Zeroizing::new(key.serialize_pem());
        self.write(&self.0.join("machine.key"), pem.as_bytes(), false)?;
        // Of two that started together, one key was kept.
        self.existing_key()?
            .ok_or_else(|| Error::other("the key is gone"))
    }

    /// The fingerprint of a machine that has served before.
    ///
    /// # Errors
    /// A key that cannot be used.
    pub fn machine(&self) -> Result<Option<Fingerprint>> {
        Ok(self
            .existing_key()?
            .map(|key| Fingerprint::of(&key.subject_public_key_info())))
    }

    pub(crate) fn set_hostname(&self, hostname: &str) -> Result<()> {
        self.write(&self.0.join("hostname"), hostname.as_bytes(), true)
    }

    /// Let one more app in, once, for as long as `valid`.  `None` when this
    /// machine has not served yet, so that it has no key or no address.
    ///
    /// # Errors
    /// Files that cannot be used.
    pub fn invite(&self, valid: Duration) -> Result<Option<Invite>> {
        let hostname = found(std::fs::read_to_string(self.0.join("hostname")))?;
        let (Some(machine), Some(hostname)) = (self.machine()?, hostname) else {
            return Ok(None);
        };
        self.forget_old_invites();
        let invite = Invite::new(hostname, machine).map_err(Error::other)?;
        let waiting = Waiting {
            until: now() + valid.as_secs(),
        };
        let path = self.invite_at(&invite.secret());
        self.write(&path, &serde_json::to_vec(&waiting)?, false)?;
        Ok(Some(invite))
    }

    fn forget_old_invites(&self) {
        let Ok(entries) = std::fs::read_dir(self.0.join("invites")) else {
            return;
        };
        for path in entries.flatten().map(|entry| entry.path()) {
            let until = std::fs::read(&path)
                .ok()
                .and_then(|text| serde_json::from_slice::<Waiting>(&text).ok())
                .map_or(0, |waiting| waiting.until);
            if until <= now() {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// Use an invite up and approve `app`.  `None` when it is no invite.
    pub(crate) fn redeem(
        &self,
        secret: &str,
        app: Fingerprint,
        name: &str,
    ) -> Result<Option<Approved>> {
        let path = self.invite_at(secret);
        let Some(text) = found(std::fs::read(&path))? else {
            return Ok(None);
        };
        // Whoever removes it has it, and nobody else.
        if found(std::fs::remove_file(&path))?.is_none() {
            return Ok(None);
        }
        if serde_json::from_slice::<Waiting>(&text)?.until <= now() {
            return Ok(None);
        }
        let approved = Approved {
            id: Some(app),
            name: shown(name),
            since: now(),
        };
        self.write(&self.app(app), &serde_json::to_vec(&approved)?, true)?;
        Ok(Some(approved))
    }

    pub(crate) fn is_approved(&self, app: Fingerprint) -> Result<bool> {
        std::fs::exists(self.app(app))
    }

    /// Every app that may come in, the oldest first.
    ///
    /// # Errors
    /// Files that cannot be used.
    pub fn approved(&self) -> Result<Vec<Approved>> {
        let Some(entries) = found(std::fs::read_dir(self.apps()))? else {
            return Ok(Vec::new());
        };
        let mut apps = Vec::new();
        for path in entries.flatten().map(|entry| entry.path()) {
            let id = path
                .file_stem()
                .and_then(|name| name.to_str())
                .and_then(Fingerprint::parse);
            let Some(text) = id.map(|_| std::fs::read(&path)).map(found).transpose()? else {
                continue;
            };
            if let Some(app) = text.and_then(|text| serde_json::from_slice::<Approved>(&text).ok())
            {
                apps.push(Approved { id, ..app });
            }
        }
        apps.sort_by_key(|app| (app.since, app.id));
        Ok(apps)
    }

    /// Let an app in no longer.  Its open connections end within seconds.
    /// `false` when it was not approved.
    ///
    /// # Errors
    /// A file that cannot be removed.
    pub fn remove(&self, app: Fingerprint) -> Result<bool> {
        Ok(found(std::fs::remove_file(self.app(app)))?.is_some())
    }
}

/// A name that says what it says on a terminal, and no more.
fn shown(name: &str) -> String {
    let plain: String = name
        .chars()
        .filter(|char| char.is_alphanumeric() || " -_.,'()+&".contains(*char))
        .take(MAX_NAME)
        .collect();
    match plain.trim() {
        "" => "unnamed".into(),
        plain => plain.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let home = tempfile::tempdir().unwrap();
        let store = Store::in_state(&home.path().join("state"));
        store.key().unwrap();
        store.set_hostname("a.test").unwrap();
        (home, store)
    }

    #[test]
    fn a_machine_keeps_its_key() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::in_state(home.path());
        assert_eq!(store.machine().unwrap(), None);
        assert!(store.invite(Duration::from_secs(60)).unwrap().is_none());
        let made = store.key().unwrap().serialize_pem();
        assert_eq!(store.key().unwrap().serialize_pem(), made);
        assert!(store.machine().unwrap().is_some());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = store.0.join("machine.key");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(store.key().is_err(), "others can read it");
        }
    }

    #[test]
    fn an_invite_lets_one_app_in_once() {
        let (_home, store) = store();
        let (first, second) = (Fingerprint::of(b"1"), Fingerprint::of(b"2"));
        let invite = store.invite(Duration::from_secs(60)).unwrap().unwrap();
        assert!(!store.is_approved(first).unwrap());
        assert!(!store.redeem("another", first, "x").unwrap().is_some());
        assert!(
            store
                .redeem(&invite.secret(), first, "Ann's phone")
                .unwrap()
                .is_some()
        );
        assert!(
            !store
                .redeem(&invite.secret(), second, "x")
                .unwrap()
                .is_some()
        );
        assert!(store.is_approved(first).unwrap());
        assert!(!store.is_approved(second).unwrap());
        let approved = store.approved().unwrap();
        assert_eq!(approved.len(), 1);
        assert_eq!(
            (approved[0].id, &*approved[0].name),
            (Some(first), "Ann's phone")
        );
        assert!(store.remove(first).unwrap());
        assert!(!store.remove(first).unwrap());
        assert!(!store.is_approved(first).unwrap());
    }

    #[test]
    fn of_many_that_use_one_invite_at_once_one_gets_in() {
        let (_home, store) = store();
        let secret = store
            .invite(Duration::from_secs(60))
            .unwrap()
            .unwrap()
            .secret();
        let let_in = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..16_u8)
                .map(|n| {
                    let (store, secret) = (&store, &secret);
                    scope.spawn(move || {
                        store
                            .redeem(secret, Fingerprint::of(&[n]), "x")
                            .unwrap()
                            .is_some()
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|in_| *in_)
                .count()
        });
        assert_eq!(let_in, 1);
        assert_eq!(store.approved().unwrap().len(), 1);
    }

    #[test]
    fn an_invite_that_ran_out_lets_nobody_in() {
        let (_home, store) = store();
        let old = store.invite(Duration::ZERO).unwrap().unwrap();
        let app = Fingerprint::of(b"1");
        assert!(!store.redeem(&old.secret(), app, "x").unwrap().is_some());
        assert!(!store.is_approved(app).unwrap());
        let old = store.invite(Duration::ZERO).unwrap().unwrap();
        store.invite(Duration::from_secs(60)).unwrap().unwrap();
        assert!(!store.invite_at(&old.secret()).exists(), "cleaned up");
    }

    #[test]
    fn a_name_cannot_act_on_a_terminal() {
        assert_eq!(shown("Ann's Mac (work)"), "Ann's Mac (work)");
        assert_eq!(shown("a\u{1b}[2Jb\nc\u{202e}d"), "a2Jbcd");
        assert_eq!(shown("\u{7}"), "unnamed");
        assert_eq!(shown(&"x".repeat(500)).len(), MAX_NAME);
    }
}
