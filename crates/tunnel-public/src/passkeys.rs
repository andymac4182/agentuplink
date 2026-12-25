//! Passkeys: people a tenant lets in by itself, without a provider.
//!
//! An operator invites a person, and the invitation adds one passkey to that
//! person.  A person is one document in Redis with everything about them, so
//! an invitation is spent in the same write that keeps its passkey, and
//! deleting the document puts the person out: every request asks for it.
//!
//! A passkey belongs to the tenant's own address.  The tenants and tunnels of
//! a relay are sibling names, so the domain above them is never used.

use std::{collections::BTreeMap, sync::Arc};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tunnel_catalog::{CatalogError, RedisCatalog};
use url::Url;
use uuid::Uuid;
use webauthn_rs::{
    Webauthn, WebauthnBuilder,
    prelude::{
        DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
        RegisterPublicKeyCredential, WebauthnError,
    },
};

use crate::{
    adapter::Adapter,
    digest::{base64url, sha256},
    grants::random_id,
    identity::Person,
    store::{Change, Record, Store, StoreError},
    tunnels,
};

/// What an account of the relay's own people says vouched for it.  Not a URL,
/// so no provider's issuer is ever the same.
pub(crate) const ISSUER: &str = "passkeys";
/// Longer than any other account's name by its form, so neither reads as the
/// other.
const ACCOUNT_PREFIX: &str = "acct_passkey_";
pub(crate) const INVITE_SECONDS: i64 = 60 * 60;
const MAX_PEOPLE: usize = 1000;
const MAX_PASSKEYS: usize = 10;
const MAX_NAME: usize = 64;
/// Optimistic attempts before an operator is told to try again.
const ATTEMPTS: usize = 8;

/// The account of a person the relay named itself.
pub(crate) fn account(subject: &str) -> String {
    format!("{ACCOUNT_PREFIX}{subject}")
}

/// The person behind such an account.
pub(crate) fn person_of(account: &str) -> Option<Uuid> {
    let subject = account.strip_prefix(ACCOUNT_PREFIX)?;
    let id = Uuid::try_parse(subject).ok()?;
    // One spelling, so that one person is one account.
    (id.simple().to_string() == subject).then_some(id)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Member {
    pub(crate) name: String,
    /// One the operator vouches for.
    pub(crate) email: Option<String>,
    invited_at: i64,
    /// Sign-ins up to here are over.
    signed_out_at: i64,
    passkeys: Vec<Kept>,
    invitation: Option<Invitation>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Kept {
    passkey: Passkey,
    added_at: i64,
    used_at: Option<i64>,
}

/// The one invitation that counts.  Another one replaces it.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct Invitation {
    digest: String,
    expires_at: i64,
}

/// What an invitation's link leads to.
#[derive(Debug, Deserialize, Serialize)]
struct Invited {
    person: Uuid,
}

/// The names an operator knows people by, in lower case.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct Names {
    people: BTreeMap<String, Uuid>,
}

impl Record for Member {
    const KIND: &'static str = "member";
}
impl Record for Invited {
    const KIND: &'static str = "invitation";
}
impl Record for Names {
    const KIND: &'static str = "member-names";
}

const NAMES: &str = "all";

impl Kept {
    /// What an operator calls it.
    fn id(&self) -> String {
        let digest = sha256(self.passkey.cred_id());
        digest[..5].iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl Member {
    pub(crate) fn person(&self, id: Uuid) -> Person {
        Person {
            issuer: ISSUER.to_owned(),
            subject: id.simple().to_string(),
            verified: self.email.iter().cloned().collect(),
            unverified: None,
            email: self.email.clone(),
            name: Some(self.name.clone()),
            picture: None,
            seen_at: self.invited_at,
            signed_out_at: self.signed_out_at,
        }
    }

    fn is_invited_by(&self, digest: &str, now: i64) -> bool {
        self.invitation
            .as_ref()
            .is_some_and(|known| known.digest == digest && known.expires_at > now)
    }
}

pub(crate) async fn member(store: &Store, id: Uuid) -> Result<Option<Member>, StoreError> {
    store.read(&id.to_string()).await
}

fn digest_of(secret: &str) -> String {
    base64url(&sha256(secret.as_bytes()))
}

/// One tenant's passkeys, as its pages use them.
pub(crate) struct Passkeys {
    webauthn: Webauthn,
    store: Store,
}

/// Why a passkey was not accepted.  For the log.
pub(crate) enum Refused {
    /// The form does not hold what a browser answers.
    Unreadable,
    Unknown,
    /// The invitation, or room for another passkey, is gone.
    NotInvited,
    /// Its signature counter fell behind.  Whose it is, and its ID.
    Copied(String, String),
    Failed(WebauthnError),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable => formatter.write_str("the browser's answer cannot be read"),
            Self::Unknown => formatter.write_str("nobody here has this passkey"),
            Self::NotInvited => formatter.write_str("the invitation does not count any more"),
            Self::Copied(name, id) => write!(
                formatter,
                "passkey {id} of {name} counted backwards, so there may be a copy of it; remove it"
            ),
            Self::Failed(error) => write!(formatter, "{error}"),
        }
    }
}

impl Passkeys {
    /// `origin` is the tenant's address.  Its host name alone is whom the
    /// passkeys are for.
    pub(crate) fn new(origin: &str, name: &str, store: Store) -> Result<Self, String> {
        let origin = Url::parse(origin).map_err(|error| error.to_string())?;
        let host = origin.domain().ok_or("passkeys need a host name")?;
        let webauthn = WebauthnBuilder::new(host, &origin)
            .and_then(|builder| builder.rp_name(name).build())
            .map_err(|error| format!("passkeys: {error}"))?;
        Ok(Self { webauthn, store })
    }

    /// Ask for any passkey of this tenant's: what a browser is told, and what
    /// is kept to check its answer.
    pub(crate) fn ask(&self) -> Result<(Value, DiscoverableAuthentication), WebauthnError> {
        let (options, state) = self.webauthn.start_discoverable_authentication()?;
        Ok((as_json(&options.public_key), state))
    }

    /// The person who answered.
    pub(crate) async fn person(
        &self,
        answer: &str,
        state: &DiscoverableAuthentication,
    ) -> Result<Result<Person, Refused>, StoreError> {
        let Ok(answer) = serde_json::from_str::<PublicKeyCredential>(answer) else {
            return Ok(Err(Refused::Unreadable));
        };
        // The passkey says whose it is, and only that person's are looked
        // through.  So one that names another person is nobody's.
        let Ok((id, credential)) = self.webauthn.identify_discoverable_authentication(&answer)
        else {
            return Ok(Err(Refused::Unknown));
        };
        let now = Utc::now().timestamp();
        // Decided and written together: a signature counter that another
        // sign-in moved is looked at again.
        let checked = self
            .store
            .change(&id.to_string(), |member: &mut Member| {
                let Some(kept) = member
                    .passkeys
                    .iter_mut()
                    .find(|kept| kept.passkey.cred_id().as_slice() == credential)
                else {
                    return (Change::Keep, Err(Refused::Unknown));
                };
                match self.webauthn.finish_discoverable_authentication_v2(
                    &answer,
                    state.clone(),
                    &kept.passkey,
                ) {
                    Ok(verified) => {
                        kept.passkey.update_credential(&verified);
                        kept.used_at = Some(now);
                        (Change::Store, Ok(member.person(id)))
                    }
                    Err(WebauthnError::CredentialPossibleCompromise) => {
                        let copied = Refused::Copied(member.name.clone(), kept.id());
                        (Change::Keep, Err(copied))
                    }
                    Err(error) => (Change::Keep, Err(Refused::Failed(error))),
                }
            })
            .await?;
        Ok(checked.unwrap_or(Err(Refused::Unknown)))
    }

    /// Whose an invitation is, and the digest that stands for it from here on.
    pub(crate) async fn invitation(
        &self,
        secret: &str,
    ) -> Result<Option<(Uuid, String)>, StoreError> {
        let invited = self.store.read::<Invited>(secret).await?;
        Ok(invited.map(|invited| (invited.person, digest_of(secret))))
    }

    /// The person an invitation is for, while it counts.
    pub(crate) async fn invited(
        &self,
        id: Uuid,
        invitation: &str,
    ) -> Result<Option<Member>, StoreError> {
        let member = member(&self.store, id).await?;
        Ok(member.filter(|member| member.is_invited_by(invitation, Utc::now().timestamp())))
    }

    /// Ask a browser to make a passkey for a person.
    pub(crate) fn offer(
        &self,
        id: Uuid,
        member: &Member,
    ) -> Result<(Value, PasskeyRegistration), WebauthnError> {
        let known = member
            .passkeys
            .iter()
            .map(|kept| kept.passkey.cred_id().clone())
            .collect();
        let (options, state) = self.webauthn.start_passkey_registration(
            id,
            &member.name,
            &member.name,
            Some(known),
        )?;
        let mut options = as_json(&options.public_key);
        // Nobody types a name to sign in, so the passkey has to know whose it
        // is.  The library leaves that open.
        options["authenticatorSelection"]["residentKey"] = "required".into();
        options["authenticatorSelection"]["requireResidentKey"] = true.into();
        Ok((options, state))
    }

    /// Keep the passkey a browser made, and spend the invitation with it.
    pub(crate) async fn keep(
        &self,
        id: Uuid,
        invitation: &str,
        answer: &str,
        state: &PasskeyRegistration,
    ) -> Result<Result<(), Refused>, StoreError> {
        let Ok(answer) = serde_json::from_str::<RegisterPublicKeyCredential>(answer) else {
            return Ok(Err(Refused::Unreadable));
        };
        let passkey = match self.webauthn.finish_passkey_registration(&answer, state) {
            Ok(passkey) => passkey,
            Err(error) => return Ok(Err(Refused::Failed(error))),
        };
        let now = Utc::now().timestamp();
        let kept = self
            .store
            .change(&id.to_string(), |member: &mut Member| {
                let known = member
                    .passkeys
                    .iter()
                    .any(|kept| kept.passkey.cred_id() == passkey.cred_id());
                if known
                    || member.passkeys.len() >= MAX_PASSKEYS
                    || !member.is_invited_by(invitation, now)
                {
                    return (Change::Keep, Err(Refused::NotInvited));
                }
                member.invitation = None;
                member.passkeys.push(Kept {
                    passkey: passkey.clone(),
                    added_at: now,
                    used_at: None,
                });
                (Change::Store, Ok(()))
            })
            .await?;
        Ok(kept.unwrap_or(Err(Refused::NotInvited)))
    }
}

fn as_json(options: &impl Serialize) -> Value {
    serde_json::to_value(options).unwrap_or_default()
}

/// A tenant's people, as an operator sees them.
pub(crate) struct People {
    store: Store,
    catalog: RedisCatalog,
    tenant: Uuid,
    adapters: Vec<Arc<dyn Adapter>>,
}

/// A name people and operators can read, and nothing that hides in a
/// terminal or a page.
fn read_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    let fits = (1..=MAX_NAME).contains(&name.chars().count())
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_' | '@' | '+' | '\''));
    fits.then(|| name.to_owned()).ok_or_else(|| {
        format!("a person's name is 1 to {MAX_NAME} letters, digits, spaces or .-_@+'")
    })
}

/// One spelling of a name, whatever case it is given in.
pub(crate) fn key(name: &str) -> String {
    name.to_lowercase()
}

fn nobody(name: &str) -> String {
    format!("there is nobody called {name}")
}

fn failed(error: &StoreError) -> String {
    error.to_string()
}

fn day(seconds: i64) -> String {
    chrono::DateTime::from_timestamp(seconds, 0)
        .map(|at| at.format("%Y-%m-%d").to_string())
        .unwrap_or_default()
}

impl People {
    pub(crate) fn new(
        store: Store,
        catalog: RedisCatalog,
        tenant: Uuid,
        adapters: Vec<Arc<dyn Adapter>>,
    ) -> Self {
        Self {
            store,
            catalog,
            tenant,
            adapters,
        }
    }

    async fn names(&self) -> Result<Names, String> {
        let names = self.store.read::<Names>(NAMES).await;
        Ok(names.map_err(|error| failed(&error))?.unwrap_or_default())
    }

    /// Change the names, or leave them when `change` refuses.
    async fn change_names<T>(
        &self,
        mut change: impl FnMut(&mut Names) -> Result<T, String>,
    ) -> Result<T, String> {
        self.store
            .save_new(NAMES, &Names::default(), None)
            .await
            .map_err(|error| failed(&error))?;
        self.store
            .change(NAMES, |names: &mut Names| match change(names) {
                Ok(answer) => (Change::Store, Ok(answer)),
                refused => (Change::Keep, refused),
            })
            .await
            .map_err(|error| failed(&error))?
            .unwrap_or_else(|| Err("the tenant is being removed".to_owned()))
    }

    /// Someone who is there, whatever case their name is given in.
    async fn find(&self, name: &str) -> Result<Option<(Uuid, Member)>, String> {
        let Some(id) = self.names().await?.people.get(&key(name)).copied() else {
            return Ok(None);
        };
        let member = member(&self.store, id).await;
        Ok(member
            .map_err(|error| failed(&error))?
            .map(|member| (id, member)))
    }

    /// The person of this name, new if there is none.  One who was removed is
    /// never the same person again.
    async fn person_called(&self, name: &str) -> Result<Uuid, String> {
        for _ in 0..ATTEMPTS {
            if self.names().await?.people.contains_key(&key(name)) {
                // A name goes last, so its machines may still be linked.
                let found = self.find(name).await?;
                return found.map(|(id, _)| id).ok_or_else(|| {
                    format!("the removal of {name} was interrupted; use remove-person again first")
                });
            }
            let id = Uuid::new_v4();
            let member = Member {
                name: name.to_owned(),
                email: None,
                invited_at: Utc::now().timestamp(),
                signed_out_at: 0,
                passkeys: Vec::new(),
                invitation: None,
            };
            self.store
                .save(&id.to_string(), &member, None)
                .await
                .map_err(|error| failed(&error))?;
            let ours = self
                .change_names(|names| {
                    // Someone else added them meanwhile.
                    if names.people.contains_key(&key(name)) {
                        return Ok(false);
                    }
                    if names.people.len() >= MAX_PEOPLE {
                        return Err(format!("there are {MAX_PEOPLE} people already"));
                    }
                    names.people.insert(key(name), id);
                    Ok(true)
                })
                .await;
            if ours == Ok(true) {
                return Ok(id);
            }
            self.store
                .forget::<Member>(&id.to_string())
                .await
                .map_err(|error| failed(&error))?;
            ours?;
        }
        Err("someone else is changing the same person; try again".to_owned())
    }

    /// Invite a person, new or known.  Returns the secret of the link and how
    /// many passkeys they have already.
    pub(crate) async fn invite(
        &self,
        name: &str,
        email: Option<&str>,
    ) -> Result<(String, usize), String> {
        let name = read_name(name)?;
        let email = email.map(|email| email.trim().to_ascii_lowercase());
        if let Some(email) = &email
            && (!crate::settings::is_address(email) || email.chars().any(char::is_control))
        {
            return Err(format!("{email} is not an address"));
        }
        let id = self.person_called(&name).await?;
        let secret = random_id();
        self.store
            .save(&secret, &Invited { person: id }, Some(INVITE_SECONDS))
            .await
            .map_err(|error| failed(&error))?;
        let invited = self
            .store
            .change(&id.to_string(), |member: &mut Member| {
                if member.passkeys.len() >= MAX_PASSKEYS {
                    let full = format!("{name} has {MAX_PASSKEYS} passkeys; remove one first");
                    return (Change::Keep, Err(full));
                }
                if email.is_some() {
                    member.email.clone_from(&email);
                }
                member.invitation = Some(Invitation {
                    digest: digest_of(&secret),
                    expires_at: Utc::now().timestamp() + INVITE_SECONDS,
                });
                (Change::Store, Ok(member.passkeys.len()))
            })
            .await
            .map_err(|error| failed(&error))?;
        let known = invited.ok_or_else(|| nobody(&name))??;
        Ok((secret, known))
    }

    pub(crate) async fn list(&self) -> Result<String, String> {
        let mut lines = Vec::new();
        let now = Utc::now().timestamp();
        for (name, id) in self.names().await?.people {
            let member = member(&self.store, id).await;
            let Some(member) = member.map_err(|error| failed(&error))? else {
                lines.push(format!("{name}\tremoval was interrupted; remove again"));
                continue;
            };
            let waits = member
                .invitation
                .as_ref()
                .is_some_and(|invitation| invitation.expires_at > now);
            lines.push(format!(
                "{}\t{}\tinvited {}{}",
                member.name,
                member.email.as_deref().unwrap_or("-"),
                day(member.invited_at),
                if waits { ", a link is open" } else { "" }
            ));
            for kept in &member.passkeys {
                let used = kept.used_at.map_or("never".to_owned(), day);
                lines.push(format!(
                    "  passkey {}\tadded {}\tlast used {used}",
                    kept.id(),
                    day(kept.added_at)
                ));
            }
        }
        if lines.is_empty() {
            return Ok("Nobody has been invited yet.".to_owned());
        }
        Ok(lines.join("\n"))
    }

    /// Forget one passkey and end the person's sign-ins, since whoever has
    /// the passkey may have those too.  Returns how many are left, or nothing
    /// if they do not have this one, as after a removal that was interrupted.
    pub(crate) async fn remove_passkey(
        &self,
        name: &str,
        passkey: &str,
    ) -> Result<Option<usize>, String> {
        let (id, _) = self.find(name).await?.ok_or_else(|| nobody(name))?;
        self.store
            .change(&id.to_string(), |member: &mut Member| {
                let before = member.passkeys.len();
                member.passkeys.retain(|kept| kept.id() != passkey);
                if member.passkeys.len() == before {
                    return (Change::Keep, None);
                }
                member.signed_out_at = Utc::now().timestamp();
                // Whoever has a link still open could put it back.
                member.invitation = None;
                (Change::Store, Some(member.passkeys.len()))
            })
            .await
            .map_err(|error| failed(&error))?
            .ok_or_else(|| nobody(name))
    }

    /// Put a person out and end the addresses of their machines.  Their name
    /// stays until [`Self::forget_name`], so this can be repeated when it was
    /// interrupted.
    pub(crate) async fn remove(&self, name: &str) -> Result<(Uuid, usize), String> {
        let known = self.names().await?.people.get(&key(name)).copied();
        let id = known.ok_or_else(|| nobody(name))?;
        let account = account(&id.simple().to_string());
        // First what every request asks for.
        let forgotten = self.store.forget::<Member>(&id.to_string()).await;
        forgotten.map_err(|error| failed(&error))?;
        let ended = self.end_addresses(&account).await;
        let ended = ended.map_err(|error| format!("relay catalog: {error}"))?;
        for adapter in &self.adapters {
            let forgotten = adapter.forget(&self.store, &account).await;
            forgotten.map_err(|error| failed(&error))?;
        }
        Ok((id, ended))
    }

    async fn end_addresses(&self, account: &str) -> Result<usize, CatalogError> {
        let mut ended = 0;
        for device in self.catalog.public_addresses(self.tenant).await? {
            let address = self.catalog.public_address(self.tenant, device).await?;
            if address.is_some_and(|address| address.account == account) {
                tunnels::revoke(&self.catalog, self.tenant, device).await?;
                ended += 1;
            }
        }
        Ok(ended)
    }

    /// The end of a removal.
    pub(crate) async fn forget_name(&self, name: &str, id: Uuid) -> Result<(), String> {
        self.change_names(|names| {
            if names.people.get(&key(name)) == Some(&id) {
                names.people.remove(&key(name));
            }
            Ok(())
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_names_one_person_in_one_spelling() {
        let id = Uuid::new_v4();
        let name = account(&id.simple().to_string());
        assert_eq!(person_of(&name), Some(id));
        for other in [
            account(&id.to_string()),
            account(&id.simple().to_string().to_uppercase()),
            account(""),
            // A provider's person, whatever its digest spells.
            format!("acct_{}", base64url(&sha256(b"someone"))),
            "acct_passkey_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
        ] {
            assert_eq!(person_of(&other), None, "{other}");
        }
    }

    #[test]
    fn an_invitation_ends_by_itself() {
        let member = Member {
            name: "ann".to_owned(),
            email: None,
            invited_at: 0,
            signed_out_at: 0,
            passkeys: Vec::new(),
            invitation: Some(Invitation {
                digest: digest_of("secret"),
                expires_at: 100,
            }),
        };
        assert!(member.is_invited_by(&digest_of("secret"), 99));
        assert!(!member.is_invited_by(&digest_of("secret"), 100));
        assert!(!member.is_invited_by(&digest_of("other"), 99));
        assert!(!member.is_invited_by("secret", 99));
    }

    #[test]
    fn a_name_hides_nothing() {
        for name in ["andy", " Ann O'Neil ", "Zoë", "ann@example.test"] {
            assert!(read_name(name).is_ok(), "{name}");
        }
        let long = "a".repeat(MAX_NAME + 1);
        for name in ["", "  ", "a\nb", "a\u{202e}b", "<b>", "a\u{1b}[2J", &long] {
            assert!(read_name(name).is_err(), "{name:?}");
        }
    }
}
