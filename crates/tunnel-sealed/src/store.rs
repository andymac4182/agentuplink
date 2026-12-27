//! What a machine keeps: its key, the apps it approved and the invites that
//! wait.  Each is a file of its own, so the program that serves and the
//! command a person runs can change them at the same time, and what one
//! removes is gone for the other.
//!
//! Whoever uses an invite first makes a claim to it that names the app, then
//! the app is approved, then the claim says that it is spent.  Whatever stops in
//! between, that app alone can finish with the same invite, for as long as the
//! invite is valid.  A claim can only be made once.  Renaming the invite would
//! not do: on Windows several can rename one file at the same moment, and each
//! is told that it did.
//!
//! An approval that nobody was told of yet has a mark beside it, made first,
//! so that a restart in between does not hide it.

use std::{
    io::{Error, ErrorKind, Result, Write},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use tunnel_connector::{Door, DoorKey, MOST_REFUSED, TICKET_DAYS, TICKET_LEN};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    Fingerprint, Invite,
    pass::{Known, PassKey},
};

const MAX_NAME: usize = 64;
/// What the relay checks tickets with, and what marks those of each app, which
/// it only hears for a removed one.
const DOOR: &str = "door.key";
const MARKS: &str = "tickets.key";
/// Until the last ticket of a removed app is out of date, and the clocks of
/// machine and relay may differ.
const REFUSED_FOR: u64 = (TICKET_DAYS as u64 + 2) * 24 * 60 * 60;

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

/// Who uses an invite, for as long as the invite is valid.
#[derive(serde::Deserialize, serde::Serialize)]
struct Claim {
    until: u64,
    /// `None` once that is done, or is not to be done any more.
    app: Option<String>,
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

/// Have a name that was just given or taken outlast a power cut.
fn keep_names(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(directory) = path.parent() {
        return std::fs::File::open(directory)?.sync_all();
    }
    let _ = path;
    Ok(())
}

fn claim(path: &Path) -> Result<Option<Claim>> {
    let text = found(std::fs::read(path))?;
    let claim = text.map(|text| serde_json::from_slice(&text));
    let damaged = |error| Error::new(ErrorKind::InvalidData, error);
    claim.transpose().map_err(damaged)
}

/// Until when an invite or a claim is valid.  One that cannot be read says
/// nothing about that, and is an error.
fn valid_until(path: &Path) -> Result<Option<u64>> {
    let Some(text) = found(std::fs::read(path))? else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_slice::<Waiting>(&text)?.until))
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

    fn claims(&self) -> PathBuf {
        self.0.join("claims")
    }

    fn claim_at(&self, secret: &str) -> PathBuf {
        let name = format!("{}.json", Fingerprint::of(secret.as_bytes()));
        self.claims().join(name)
    }

    /// Nobody else changes who may come in until this is dropped, in this
    /// program or another.  Without that, two that replace one file at the same
    /// moment can fail on Windows.  Where a file cannot be locked they may.
    fn lock(&self) -> Result<std::fs::File> {
        private_directory(&self.0)?;
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options.open(self.0.join("lock"))?;
        match file.lock() {
            Err(error) if error.kind() != ErrorKind::Unsupported => Err(error),
            _ => Ok(file),
        }
    }

    /// What an app or an invite makes its passes with.  An app from before this
    /// was kept has none until it comes in again by the relay.
    fn passes(&self) -> PathBuf {
        self.0.join("passes")
    }

    fn pass_at(&self, id: Fingerprint) -> PathBuf {
        self.passes().join(id.to_string())
    }

    fn keep_pass(&self, id: Fingerprint, pass: &PassKey) -> Result<()> {
        self.write(&self.pass_at(id), pass.encode().as_bytes(), true)
    }

    /// For an app that is approved.  `false` when it was there.
    pub(crate) fn know_pass(&self, app: Fingerprint, pass: &PassKey) -> Result<bool> {
        // One that is damaged is written again.
        let kept = read_private(&self.pass_at(app));
        if kept.is_ok_and(|kept| kept == pass.encode()) {
            return Ok(false);
        }
        self.keep_pass(app, pass).map(|()| true)
    }

    #[cfg(test)]
    pub(crate) fn forget_passes(&self) {
        std::fs::remove_dir_all(self.passes()).unwrap();
    }

    #[cfg(test)]
    pub(crate) fn damage_pass(&self, id: Fingerprint) {
        self.write(&self.pass_at(id), b"cut sh", true).unwrap();
    }

    fn unannounced_at(&self, app: Fingerprint) -> PathBuf {
        self.0.join("unannounced").join(app.to_string())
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
        written.and_then(|()| keep_names(path))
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

    /// What the relay is to know the tickets of this machine's apps by.
    ///
    /// # Errors
    /// Files that cannot be used.
    pub fn door(&self) -> Result<Door> {
        let marks = self.kept_key(MARKS)?;
        let mut refused = self.removed()?;
        refused.sort_unstable();
        let mark = |app: Fingerprint| marks.mark_of(app.to_string().as_bytes());
        Ok(Door {
            door_key: self.kept_key(DOOR)?,
            refused: refused.into_iter().map(mark).collect(),
        })
    }

    /// New ones for an app that comes in.
    pub(crate) fn tickets(&self, app: Fingerprint, count: usize) -> Result<Vec<[u8; TICKET_LEN]>> {
        let mark = self.kept_key(MARKS)?.mark_of(app.to_string().as_bytes());
        let door = self.kept_key(DOOR)?;
        (0..count)
            .map(|_| door.ticket(TICKET_DAYS, &mark))
            .collect()
    }

    /// The apps that were removed, for as long as they may have tickets, and
    /// not those that came in again.
    fn removed(&self) -> Result<Vec<Fingerprint>> {
        let mut removed = Vec::new();
        for entry in found(std::fs::read_dir(self.0.join("removed")))?
            .into_iter()
            .flatten()
        {
            let path = entry?.path();
            let id = path.file_stem().and_then(|name| name.to_str());
            let Some(app) = id.and_then(Fingerprint::parse) else {
                continue;
            };
            if valid_until(&path)?.is_none_or(|until| until <= now()) {
                let _ = std::fs::remove_file(path);
            } else if !self.is_approved(app)? {
                removed.push(app);
            }
        }
        Ok(removed)
    }

    /// One of this machine's keys for tickets, made when there is none.
    fn kept_key(&self, name: &str) -> Result<DoorKey> {
        let path = self.0.join(name);
        let read = || {
            let Some(text) = found(read_private(&path))? else {
                return Ok(None);
            };
            let key = DoorKey::decode(&text);
            key.map(Some)
                .ok_or_else(|| Error::other(format!("{name}: not a key")))
        };
        if let Some(key) = read()? {
            return Ok(key);
        }
        self.write(&path, DoorKey::generate()?.encode().as_bytes(), false)?;
        // As for the machine's key.
        read()?.ok_or_else(|| Error::other(format!("{name} is gone")))
    }

    pub(crate) fn set_hostname(&self, hostname: &str) -> Result<()> {
        self.write(&self.0.join("hostname"), hostname.as_bytes(), true)
    }

    /// Where the machine itself takes connections, for the invites to come.
    pub(crate) fn set_direct(&self, direct: &[String]) -> Result<()> {
        self.write(&self.0.join("direct"), direct.join("\n").as_bytes(), true)
    }

    /// Let one more app in, once, for as long as `valid`.  `None` when this
    /// machine has not served yet, so that it has no key or no address.
    ///
    /// # Errors
    /// Files that cannot be used.
    pub fn invite(&self, valid: Duration) -> Result<Option<Invite>> {
        let hostname = found(std::fs::read_to_string(self.0.join("hostname")))?;
        let direct = found(std::fs::read_to_string(self.0.join("direct")))?;
        let direct: Vec<_> = direct
            .iter()
            .flat_map(|direct| direct.lines().map(str::to_owned))
            .collect();
        let hostname = hostname.unwrap_or_default();
        let machine = self
            .machine()?
            .filter(|_| !hostname.is_empty() || !direct.is_empty());
        let Some(machine) = machine else {
            return Ok(None);
        };
        let _lock = self.lock()?;
        self.forget_old_invites();
        let invite =
            Invite::new(hostname, machine, direct, &self.kept_key(DOOR)?).map_err(Error::other)?;
        let waiting = Waiting {
            until: now() + valid.as_secs(),
        };
        let secret = invite.secret();
        let pass = PassKey::of(secret.as_bytes());
        self.keep_pass(Fingerprint::of(secret.as_bytes()), &pass)?;
        let path = self.invite_at(&secret);
        self.write(&path, &serde_json::to_vec(&waiting)?, false)?;
        Ok(Some(invite))
    }

    /// Only those that say themselves that they ran out, and the passes that are
    /// nobody's any more.  Under the lock: a pass is written before what it is
    /// of.
    fn forget_old_invites(&self) {
        for directory in [self.0.join("invites"), self.claims()] {
            let Ok(entries) = std::fs::read_dir(directory) else {
                continue;
            };
            for path in entries.flatten().map(|entry| entry.path()) {
                if matches!(valid_until(&path), Ok(Some(until)) if until <= now()) {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
        let passes = std::fs::read_dir(self.passes());
        for path in passes.into_iter().flatten().flatten().map(|it| it.path()) {
            let id = path.file_name().and_then(|name| name.to_str());
            if matches!(
                id.and_then(Fingerprint::parse).map(|id| self.is_past(id)),
                Some(Ok(None))
            ) {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// Whether an app or an invite is one that only hears why it comes in no
    /// more.  `None` when nothing is left of it.
    fn is_past(&self, id: Fingerprint) -> Result<Option<bool>> {
        if self.is_approved(id)? {
            return Ok(Some(false));
        }
        let name = format!("{id}.json");
        if let Some(claim) = claim(&self.claims().join(&name))? {
            return Ok((claim.until > now()).then_some(claim.app.is_none()));
        }
        if let Some(until) = valid_until(&self.0.join("invites").join(&name))? {
            return Ok(Some(until <= now()));
        }
        let until = valid_until(&self.0.join("removed").join(name))?;
        Ok(until.filter(|until| *until > now()).map(|_| true))
    }

    /// Use an invite up and approve `app`, whose passes are made with `pass`.  `None` when it is no invite, or
    /// one that ran out or that another app used.
    ///
    /// # Errors
    /// Files that cannot be used.  Nobody else can use the invite after that,
    /// and `app` can try again with it.
    pub(crate) fn redeem(
        &self,
        secret: &str,
        app: Fingerprint,
        pass: &PassKey,
        name: &str,
    ) -> Result<Option<Approved>> {
        let (invite, claimed) = (self.invite_at(secret), self.claim_at(secret));
        // Whoever has no invite waits for nobody.
        if !invite.exists() && !claimed.exists() {
            return Ok(None);
        }
        let _lock = self.lock()?;
        let named = Some(app.to_string());
        if let Some(until) = valid_until(&invite)?
            && until > now()
        {
            let mine = Claim {
                until,
                app: named.clone(),
            };
            // The first one stays, whoever else tries.
            self.write(&claimed, &serde_json::to_vec(&mine)?, false)?;
        }
        let Some(mine) = claim(&claimed)?.filter(|it| it.until > now() && it.app == named) else {
            return Ok(None);
        };
        let approved = Approved {
            id: Some(app),
            name: shown(name),
            since: now(),
        };
        self.keep_pass(app, pass)?;
        self.write(&self.unannounced_at(app), b"", true)?;
        self.write(&self.app(app), &serde_json::to_vec(&approved)?, true)?;
        // It keeps the invite from being used again, also by one that looked
        // before.  If it cannot be written, the one that is there lets in nobody
        // but this app, and not for long.
        let _ = self.spend(&claimed, mine.until);
        let _ = std::fs::remove_file(&invite);
        Ok(Some(approved))
    }

    fn spend(&self, claimed: &Path, until: u64) -> Result<()> {
        let spent = Claim { until, app: None };
        self.write(claimed, &serde_json::to_vec(&spent)?, true)
    }

    /// The apps that came in and that nobody was told of.
    pub(crate) fn unannounced(&self) -> Result<Vec<Approved>> {
        let mut apps = self.approved()?;
        apps.retain(|app| app.id.is_some_and(|id| self.unannounced_at(id).exists()));
        Ok(apps)
    }

    pub(crate) fn announced(&self, app: &Approved) -> Result<()> {
        let mark = app
            .id
            .map(|id| std::fs::remove_file(self.unannounced_at(id)));
        mark.map(found).transpose().map(drop)
    }

    /// Everyone who can have made a pass.  Files that cannot be used now are
    /// nobody's.
    pub(crate) fn expected(&self) -> Vec<Known> {
        let passes = std::fs::read_dir(self.passes());
        let known = |path: PathBuf| {
            let id = Fingerprint::parse(path.file_name()?.to_str()?)?;
            let past = self.is_past(id).ok()??;
            let pass = PassKey::decode(&read_private(&path).ok()?)?;
            Some(Known::new(id, past, &pass))
        };
        let paths = passes.into_iter().flatten().flatten().map(|it| it.path());
        paths.filter_map(known).collect()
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
        let _lock = self.lock()?;
        // First what could bring it back.
        for entry in found(std::fs::read_dir(self.claims()))?
            .into_iter()
            .flatten()
        {
            let path = entry?.path();
            let its_own = match claim(&path) {
                Ok(claim) => claim.filter(|claim| claim.app == Some(app.to_string())),
                // One that is damaged brings nobody back.
                Err(error) if error.kind() == ErrorKind::InvalidData => None,
                Err(error) => return Err(error),
            };
            if let Some(claim) = its_own {
                self.spend(&path, claim.until)?;
            }
        }
        // Its tickets are nobody's then, and the other apps keep theirs.
        let tickets = Waiting {
            until: now() + REFUSED_FOR,
        };
        let path = self.0.join("removed").join(format!("{app}.json"));
        self.write(&path, &serde_json::to_vec(&tickets)?, true)?;
        let removed = found(std::fs::remove_file(self.app(app)))?.is_some();
        found(std::fs::remove_file(self.unannounced_at(app)))?;
        if self.removed()?.len() > MOST_REFUSED {
            // More than a relay takes: nobody's are good then, until each app
            // comes in again.
            found(std::fs::remove_file(self.0.join(DOOR)))?;
            found(std::fs::remove_dir_all(self.0.join("removed")))?;
        }
        Ok(removed)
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
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use tunnel_connector::Ticket;

    use super::*;

    fn pass() -> PassKey {
        PassKey::of(b"some app")
    }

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
        assert!(
            !store
                .redeem("another", first, &pass(), "x")
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .redeem(&invite.secret(), first, &pass(), "Ann's phone")
                .unwrap()
                .is_some()
        );
        assert!(
            !store
                .redeem(&invite.secret(), second, &pass(), "x")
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
        for _ in 0..50 {
            many_use_one_invite();
        }
    }

    fn many_use_one_invite() {
        let (_home, store) = store();
        let secret = store
            .invite(Duration::from_secs(60))
            .unwrap()
            .unwrap()
            .secret();
        let together = std::sync::Barrier::new(16);
        let let_in = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..16_u8)
                .map(|n| {
                    let (store, secret, together) = (&store, &secret, &together);
                    scope.spawn(move || {
                        together.wait();
                        store
                            .redeem(secret, Fingerprint::of(&[n]), &pass(), "x")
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
        assert!(
            !store
                .redeem(&old.secret(), app, &pass(), "x")
                .unwrap()
                .is_some()
        );
        assert!(!store.is_approved(app).unwrap());
        let old = store.invite(Duration::ZERO).unwrap().unwrap();
        store.invite(Duration::from_secs(60)).unwrap().unwrap();
        assert!(!store.invite_at(&old.secret()).exists(), "cleaned up");
    }

    #[test]
    fn an_invite_that_cannot_be_read_now_is_kept() {
        let (_home, store) = store();
        let app = Fingerprint::of(b"1");
        let secret = store
            .invite(Duration::from_secs(60))
            .unwrap()
            .unwrap()
            .secret();
        let (path, aside) = (store.invite_at(&secret), store.0.join("aside"));
        // A directory in its place fails to read for any user, root included.
        std::fs::rename(&path, &aside).unwrap();
        std::fs::create_dir(&path).unwrap();
        store.redeem(&secret, app, &pass(), "x").unwrap_err();
        store.invite(Duration::from_secs(60)).unwrap().unwrap();
        assert!(path.exists(), "making another one cleans up old ones only");
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(&aside, &path).unwrap();
        assert!(store.redeem(&secret, app, &pass(), "x").unwrap().is_some());

        let damaged = store.invite(Duration::from_secs(60)).unwrap().unwrap();
        let path = store.invite_at(&damaged.secret());
        std::fs::write(&path, "{").unwrap();
        store
            .redeem(&damaged.secret(), app, &pass(), "x")
            .unwrap_err();
        store.invite(Duration::from_secs(60)).unwrap().unwrap();
        assert!(path.exists(), "nor does it take a damaged one for old");
    }

    #[test]
    fn an_approval_that_could_not_be_saved_is_finished_by_the_same_app_only() {
        let (_home, store) = store();
        let (app, other) = (Fingerprint::of(b"1"), Fingerprint::of(b"2"));
        let secret = store
            .invite(Duration::from_secs(60))
            .unwrap()
            .unwrap()
            .secret();
        std::fs::write(store.apps(), "in the way").unwrap();
        store.redeem(&secret, app, &pass(), "x").unwrap_err();
        std::fs::remove_file(store.apps()).unwrap();
        assert!(!store.is_approved(app).unwrap());
        assert!(
            store
                .redeem(&secret, other, &pass(), "x")
                .unwrap()
                .is_none()
        );
        assert!(store.redeem(&secret, app, &pass(), "x").unwrap().is_some());
        let spent = claim(&store.claim_at(&secret)).unwrap().unwrap();
        assert!(spent.app.is_none() && !store.invite_at(&secret).exists());
        let expected = store.expected();
        let link = expected
            .iter()
            .find(|it| it.id == Fingerprint::of(secret.as_bytes()));
        assert!(link.unwrap().past);
        // Done is done: it brings nobody back.
        assert!(store.remove(app).unwrap());
        assert!(store.redeem(&secret, app, &pass(), "x").unwrap().is_none());
    }

    /// Without the lock too, which not every file system has: another app that
    /// saw the invite before it was used comes too late.
    #[test]
    fn a_used_invite_that_is_still_there_lets_nobody_in() {
        let (_home, store) = store();
        let invite = store.invite(Duration::from_secs(60)).unwrap().unwrap();
        let path = store.invite_at(&invite.secret());
        let seen = std::fs::read(&path).unwrap();
        let [app, other] = [b"1", b"2"].map(|id| Fingerprint::of(id));
        let redeem = |app| store.redeem(&invite.secret(), app, &pass(), "x").unwrap();
        assert!(redeem(app).is_some());
        std::fs::write(&path, seen).unwrap();
        assert!(redeem(other).is_none());
        store.remove(app).unwrap();
        assert!(redeem(app).is_none() && redeem(other).is_none());
        // Nor does a damaged claim keep an app from being removed.
        for damaged in ["", "{", "{}"] {
            std::fs::write(store.claims().join("damaged.json"), damaged).unwrap();
            store.remove(app).unwrap();
        }
    }

    #[test]
    fn a_claim_ends_with_its_invite_and_with_its_app() {
        let (_home, store) = store();
        let app = Fingerprint::of(b"1");
        let claim = |until| {
            private_directory(&store.claims()).unwrap();
            let app = Some(app.to_string());
            let text = serde_json::to_vec(&Claim { until, app }).unwrap();
            std::fs::write(store.claim_at("secret"), text).unwrap();
        };
        claim(now() - 1);
        assert!(store.redeem("secret", app, &pass(), "x").unwrap().is_none());
        store.invite(Duration::from_secs(60)).unwrap().unwrap();
        assert!(!store.claim_at("secret").exists(), "cleaned up");
        claim(now() + 60);
        store.remove(app).unwrap();
        assert!(store.redeem("secret", app, &pass(), "x").unwrap().is_none());
    }

    #[test]
    fn a_removed_app_loses_its_tickets_and_the_others_do_not() {
        let (_home, store) = store();
        let [stays, gone] = [b"1", b"2"].map(|id| Fingerprint::of(id));
        let comes_in = |app| {
            let invite = store.invite(Duration::from_secs(60)).unwrap().unwrap();
            store
                .redeem(&invite.secret(), app, &pass(), "x")
                .unwrap()
                .unwrap();
        };
        let good = |tickets: &[[u8; TICKET_LEN]]| {
            let door = store.door().unwrap();
            let known = |ticket: &&[u8; TICKET_LEN]| {
                let text = URL_SAFE_NO_PAD.encode(ticket);
                door.knows(&Ticket::read(text.as_bytes()).unwrap())
            };
            tickets.iter().filter(known).count()
        };
        comes_in(stays);
        comes_in(gone);
        let of = |app| store.tickets(app, 100).unwrap();
        let (of_stays, of_gone) = (of(stays), of(gone));
        assert_eq!((good(&of_stays), good(&of_gone)), (100, 100));
        assert!(store.remove(gone).unwrap());
        // One may look like the other's.
        assert!(good(&of_stays) >= 98);
        assert_eq!(good(&of_gone), 0);
        assert_eq!(good(&of(gone)), 0, "nor any that it is given meanwhile");
        // It comes in again, and what it has is good.
        comes_in(gone);
        assert_eq!(good(&of(gone)), 100);
        // More than a relay takes.
        for id in 0..=MOST_REFUSED {
            store.remove(Fingerprint::of(&id.to_be_bytes())).unwrap();
        }
        assert!(store.door().unwrap().refused.is_empty());
        assert_eq!(good(&of_gone), 0);
        assert_eq!(good(&of(stays)), 100);
    }

    #[test]
    fn a_name_cannot_act_on_a_terminal() {
        assert_eq!(shown("Ann's Mac (work)"), "Ann's Mac (work)");
        assert_eq!(shown("a\u{1b}[2Jb\nc\u{202e}d"), "a2Jbcd");
        assert_eq!(shown("\u{7}"), "unnamed");
        assert_eq!(shown(&"x".repeat(500)).len(), MAX_NAME);
    }
}
