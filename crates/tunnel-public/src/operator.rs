//! What an operator does to tenants, while relays run.

use std::{fmt::Write, sync::Arc};

use bytes::Bytes;
use chrono::Utc;
use http::Method;
use serde::Deserialize;
use tunnel_catalog::{CatalogError, RedisCatalog};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    adapter::Adapter,
    config::ServiceConfig,
    keys::State,
    machines::{Asker, Machines},
    managed,
    moving::{Moving, MovingAddress},
    passkeys::{self, INVITE_SECONDS, People},
    registry::{Parts, adapter_of},
    settings::{ManagedDeviceSettings, TenantSettings},
    store::{Directory, Store, TenantEntry, TenantState},
    tunnels,
};

/// One document holds them all, and every relay reads it whole.
const MAX_TENANTS: usize = 1000;
/// After this no relay does anything more for a tenant that was suspended.
/// They look every two seconds.
const AT_REST: chrono::Duration = chrono::Duration::seconds(10);

/// The operator's hands.  Every answer is text for a terminal.
pub struct Operator {
    config: ServiceConfig,
    store: Store,
    catalog: RedisCatalog,
    adapters: Vec<Arc<dyn Adapter>>,
}

fn not_open(label: &str, reason: &str) -> String {
    format!("{label} cannot be opened: {reason}")
}

fn missing(label: &str) -> String {
    format!("there is no tenant {label}")
}

impl Operator {
    #[must_use]
    pub fn new(
        config: ServiceConfig,
        store: Store,
        catalog: RedisCatalog,
        adapters: Vec<Arc<dyn Adapter>>,
    ) -> Self {
        Self {
            config,
            store,
            catalog,
            adapters,
        }
    }

    /// Read a tenant's file and the files it names, as a relay would.
    ///
    /// # Errors
    /// What a relay would refuse it for.
    pub fn check(
        config: &ServiceConfig,
        adapters: &[Arc<dyn Adapter>],
        text: &str,
    ) -> Result<TenantSettings, String> {
        let settings = TenantSettings::parse(text)?;
        Parts::read(settings, adapters, &config.secrets_dir()).map(|parts| parts.settings)
    }

    /// Add a tenant from its file.
    ///
    /// # Errors
    /// Settings that cannot be used, a label that is taken, or Redis.
    pub async fn add(&self, text: &str) -> Result<String, String> {
        let settings = Self::check(&self.config, &self.adapters, text)?;
        let value = serde_json::to_value(&settings).map_err(|error| error.to_string())?;
        let id = Uuid::new_v4();
        let now = Utc::now();
        // Looked at before the catalog is touched, and again when it counts.
        let fits = |directory: &Directory| {
            if directory.tenants.contains_key(&settings.label) {
                return Err(format!("there is a tenant {} already", settings.label));
            }
            if directory.tenants.len() >= MAX_TENANTS {
                return Err(format!("there are {MAX_TENANTS} tenants already"));
            }
            Ok(())
        };
        fits(
            &self
                .store
                .directory()
                .await
                .map_err(|error| error.to_string())?,
        )?;
        tunnels::add_tenant(&self.catalog, id, &settings.name)
            .await
            .map_err(|error| format!("relay catalog: {error}"))?;
        self.store
            .change_directory(|directory| {
                fits(directory)?;
                directory.tenants.insert(
                    settings.label.clone(),
                    TenantEntry {
                        id,
                        state: TenantState::Active,
                        created_at: now,
                        updated_at: now,
                        settings: value.clone(),
                        put_out: 0,
                        moved_key: None,
                        exported_at: None,
                    },
                );
                Ok::<_, String>(())
            })
            .await
            .map_err(|error| error.to_string())??;
        Ok(self.describe(&settings).await)
    }

    /// Replace a tenant's settings.  Also makes relays read the files they
    /// name again.
    ///
    /// # Errors
    /// As [`Self::add`].
    pub async fn update(&self, text: &str) -> Result<String, String> {
        let settings = Self::check(&self.config, &self.adapters, text)?;
        let value = serde_json::to_value(&settings).map_err(|error| error.to_string())?;
        self.change(&settings.label, |entry| {
            entry.settings = value.clone();
            Ok(())
        })
        .await?;
        Ok(self.describe(&settings).await)
    }

    /// Stop serving a tenant and keep everything of it.
    ///
    /// # Errors
    /// No such tenant, or Redis.
    pub async fn suspend(&self, label: &str) -> Result<String, String> {
        self.change(label, |entry| {
            entry.state = TenantState::Suspended;
            Ok(())
        })
        .await?;
        Ok(format!(
            "{label} is suspended. Relays stop serving it within seconds, and keep its records."
        ))
    }

    /// # Errors
    /// No such tenant, or Redis.
    pub async fn resume(&self, label: &str) -> Result<String, String> {
        self.change(label, |entry| {
            if let Some(at) = entry.exported_at {
                return Err(format!(
                    "{label} was exported on {}, and another server may serve it. If none does, take it back with take-back.",
                    at.format("%-d %B %Y at %H:%M UTC")
                ));
            }
            entry.state = TenantState::Active;
            Ok(())
        })
        .await?;
        Ok(format!("{label} is served again within seconds."))
    }

    /// Everything of a suspended tenant, for [`Self::import`] at another
    /// server with the same domain.  It cannot be resumed here afterwards.
    ///
    /// # Errors
    /// A tenant that is not suspended, its key, or Redis.
    pub async fn export(&self, label: &str) -> Result<Zeroizing<String>, String> {
        let suspended = |entry: &TenantEntry| {
            if entry.state == TenantState::Suspended {
                Ok(())
            } else {
                Err(format!("{label} is being served. Suspend it first."))
            }
        };
        let entry = self.entry(label).await?;
        suspended(&entry)?;
        // They belong to this server's machine manager and would stay behind.
        self.has_no_machines(label, entry.id).await?;
        if let Ok(rest) = (entry.updated_at + AT_REST - Utc::now()).to_std() {
            tokio::time::sleep(rest).await;
        }
        // First, so that it is never here and there because this was
        // interrupted.
        self.change(label, |entry| {
            suspended(entry)?;
            entry.exported_at = Some(Utc::now());
            Ok(())
        })
        .await?;
        let settings: TenantSettings =
            serde_json::from_value(entry.settings.clone()).map_err(|error| error.to_string())?;
        let generation = settings.key_generation;
        let key = State::load(&self.config.state_dir)
            .and_then(|state| state.tenant_secret(entry.id, generation, entry.moved_key))
            .map_err(|error| error.to_string())?;
        let failed = |error| format!("relay catalog: {error}");
        let mut addresses = Vec::new();
        for device in self
            .catalog
            .public_addresses(entry.id)
            .await
            .map_err(failed)?
        {
            let address = self.catalog.public_address(entry.id, device).await;
            // One of earlier keys has ended.
            let address = address.map_err(failed)?;
            if let Some(address) = address.filter(|it| it.generation == generation) {
                // It would stay otherwise, because it asks for its place
                // only when it connects.
                let ended = self.catalog.end_session(entry.id, device).await;
                ended.map_err(failed)?;
                let keys = self.catalog.device_keys(entry.id, device).await;
                addresses.push(MovingAddress::new(address, keys.map_err(failed)?));
            }
        }
        let records = self.store.of_tenant(entry.id).copy().await;
        Moving::new(
            (&self.config.domain, &entry),
            (generation, &key),
            addresses,
            records.map_err(|error| error.to_string())?,
        )
        .write()
    }

    /// Serve a tenant again that was exported and is nowhere else.
    ///
    /// # Errors
    /// A tenant that was not exported, or Redis.
    pub async fn take_back(&self, label: &str) -> Result<String, String> {
        self.change(label, |entry| {
            if entry.exported_at.take().is_none() {
                return Err(format!("{label} was not exported"));
            }
            entry.state = TenantState::Active;
            Ok(())
        })
        .await?;
        Ok(format!(
            "{label} is served here again within seconds. Import its file nowhere now."
        ))
    }

    /// Take a tenant in that another server has exported.  It is suspended
    /// until [`Self::resume`].  To be run at every relay, because each needs
    /// the tenant's key, and to be repeated when it was interrupted.
    ///
    /// # Errors
    /// A file, settings or a label that cannot be used here, or Redis.
    pub async fn import(&self, file: &str) -> Result<String, String> {
        let moving = Moving::read(file)?;
        if moving.domain != self.config.domain {
            return Err(format!(
                "its names are below {} and this server's below {}; passkeys and machines would not know it any more",
                moving.domain, self.config.domain
            ));
        }
        let settings = serde_json::from_value(moving.settings.clone())
            .map_err(|error| error.to_string())
            .and_then(|settings| Parts::read(settings, &self.adapters, &self.config.secrets_dir()))?
            .settings;
        let (label, id, generation) = (&settings.label, moving.id, moving.key_generation);
        if settings.key_generation != generation {
            return Err("the file is damaged".to_owned());
        }
        let here = self.store.directory().await;
        let here = here.map_err(|error| error.to_string())?;
        let is_here = match here.tenants.get(label) {
            None => false,
            Some(entry)
                if entry.id == id
                    && entry.moved_key == Some(generation)
                    && entry.exported_at.is_none()
                    && entry.state != TenantState::Removing =>
            {
                true
            }
            Some(_) => {
                return Err(format!(
                    "there is a tenant {label} already. If it is what this one left behind, remove it first."
                ));
            }
        };
        if here.tenants.len() >= MAX_TENANTS && !is_here {
            return Err(format!("there are {MAX_TENANTS} tenants already"));
        }
        let state = State::load(&self.config.state_dir).map_err(|error| error.to_string())?;
        let keys = moving
            .key()
            .and_then(|key| state.keep_key(id, generation, &key))
            .and_then(|()| state.tenant(id, generation, Some(generation)))
            .map_err(|error| error.to_string())?;
        if is_here {
            return Ok(format!(
                "This relay has the key of {label} too. Its records are here already."
            ));
        }
        let failed = |error| format!("relay catalog: {error}");
        match tunnels::add_tenant(&self.catalog, id, &settings.name).await {
            // Left by an import that was interrupted.
            Ok(()) | Err(CatalogError::Conflict(_)) => {}
            Err(error) => return Err(failed(error)),
        }
        for moved in &moving.addresses {
            let address = moved.address(id, generation)?;
            tunnels::receive(&self.catalog, &keys, &address, &moved.keys)
                .await
                .map_err(failed)?;
        }
        let store = self.store.of_tenant(id);
        store
            .paste(&moving.records)
            .await
            .map_err(|error| error.to_string())?;
        self.store
            .change_directory(|directory| {
                if directory.tenants.contains_key(label) {
                    return Err(format!("there is a tenant {label} already"));
                }
                directory.tenants.insert(
                    label.clone(),
                    TenantEntry {
                        id,
                        state: TenantState::Suspended,
                        created_at: moving.created_at,
                        updated_at: Utc::now(),
                        settings: moving.settings.clone(),
                        put_out: moving.put_out,
                        moved_key: Some(generation),
                        exported_at: None,
                    },
                );
                Ok(())
            })
            .await
            .map_err(|error| error.to_string())??;
        Ok(format!(
            "{label} is here with {} address(es), and suspended. Import the same file at every other relay of this server. Then send its names here and resume it.",
            moving.addresses.len()
        ))
    }

    /// Delete a suspended tenant and everything of it.  Can be repeated when
    /// it was interrupted.
    ///
    /// # Errors
    /// A tenant that is not suspended, or Redis.
    pub async fn remove(&self, label: &str) -> Result<String, String> {
        let entry = self.tenant(label).await?;
        if entry.state == TenantState::Suspended {
            self.has_no_machines(label, entry.id).await?;
        }
        let id = self
            .store
            .change_directory(|directory| {
                let entry = directory
                    .tenants
                    .get_mut(label)
                    .ok_or_else(|| missing(label))?;
                if entry.state == TenantState::Active {
                    return Err(format!(
                        "{label} is being served. Suspend it first; removing it cannot be undone."
                    ));
                }
                entry.state = TenantState::Removing;
                entry.updated_at = Utc::now();
                Ok(entry.id)
            })
            .await
            .map_err(|error| error.to_string())??;
        let failed = |error| format!("relay catalog: {error}");
        let addresses = self.catalog.public_addresses(id).await.map_err(failed)?;
        for device in &addresses {
            tunnels::revoke(&self.catalog, id, *device)
                .await
                .map_err(failed)?;
        }
        let store = self.store.of_tenant(id);
        store.erase().await.map_err(|error| error.to_string())?;
        self.store
            .change_directory(|directory| {
                directory.tenants.remove(label);
                Ok::<_, String>(())
            })
            .await
            .map_err(|error| error.to_string())??;
        Ok(format!(
            "{label} is removed, with {} address(es).",
            addresses.len()
        ))
    }

    /// # Errors
    /// Redis.
    ///
    /// The other half are the tenants that this version cannot open, each with
    /// the reason.
    pub async fn list(&self) -> Result<(String, Vec<String>), String> {
        let directory = self
            .store
            .directory()
            .await
            .map_err(|error| error.to_string())?;
        if directory.tenants.is_empty() {
            return Ok(("There are no tenants yet.".to_owned(), Vec::new()));
        }
        let mut lines = String::new();
        let mut left_out = Vec::new();
        for (label, entry) in &directory.tenants {
            let addresses = self.catalog.public_addresses(entry.id).await;
            let addresses = addresses.map_err(|error| format!("relay catalog: {error}"))?;
            let reason = self.cannot_open(entry);
            let state = match entry.state {
                _ if entry.exported_at.is_some() => "exported",
                TenantState::Active if reason.is_some() => "not-open",
                TenantState::Active => "active",
                TenantState::Suspended => "suspended",
                TenantState::Removing => "removing",
            };
            let _ = writeln!(
                lines,
                "{label}\t{state}\t{}\t{}\t{}",
                self.config.origin(label),
                entry.id,
                addresses.len()
            );
            left_out.extend(reason.map(|reason| not_open(label, &reason)));
        }
        Ok((lines.trim_end().to_owned(), left_out))
    }

    /// Why a relay of this version would not open a tenant.  One that is
    /// leaving is never opened again.
    fn cannot_open(&self, entry: &TenantEntry) -> Option<String> {
        if entry.state == TenantState::Removing || entry.exported_at.is_some() {
            return None;
        }
        let secrets = self.config.secrets_dir();
        Parts::stored(&entry.settings, &self.adapters, &secrets).err()
    }

    /// Whether a relay of this version can open every tenant that Redis holds.
    /// Changes nothing, so it can run beside the relay that is to be replaced.
    ///
    /// # Errors
    /// The tenants it cannot open, each with the reason, or Redis.
    pub async fn check_stored(&self) -> Result<String, String> {
        let directory = self
            .store
            .directory()
            .await
            .map_err(|error| error.to_string())?;
        let left_out: Vec<_> = directory
            .tenants
            .iter()
            .filter_map(|(label, entry)| Some(not_open(label, &self.cannot_open(entry)?)))
            .collect();
        let count = directory.tenants.len();
        if left_out.is_empty() {
            return Ok(format!(
                "This version can open every tenant. There are {count}."
            ));
        }
        Err(format!(
            "this version cannot open {} of {count} tenants, and does not serve them:\n{}",
            left_out.len(),
            left_out.join("\n")
        ))
    }

    async fn entry(&self, label: &str) -> Result<TenantEntry, String> {
        let directory = self.store.directory().await;
        let mut directory = directory.map_err(|error| error.to_string())?;
        let entry = directory
            .tenants
            .remove(label)
            .ok_or_else(|| missing(label))?;
        if entry.state == TenantState::Removing {
            return Err(format!("{label} is being removed"));
        }
        Ok(entry)
    }

    fn people_of(&self, tenant: Uuid) -> People {
        let store = self.store.of_tenant(tenant);
        People::new(store, self.catalog.clone(), tenant, self.adapters.clone())
    }

    /// The people a tenant lets in by itself.
    async fn people(&self, label: &str) -> Result<People, String> {
        let entry = self.entry(label).await?;
        Ok(self.people_of(entry.id))
    }

    /// End what is open to the devices of a tenant.  People who are still let
    /// in connect again.
    async fn put_out(&self, label: &str) -> Result<(), String> {
        self.change(label, |entry| {
            entry.put_out += 1;
            Ok(())
        })
        .await
    }

    /// Invite a person to a tenant with passkeys, or give one who is there
    /// another passkey.
    ///
    /// # Errors
    /// A tenant without passkeys, a name that cannot be used, or Redis.
    pub async fn invite(
        &self,
        label: &str,
        name: &str,
        email: Option<&str>,
    ) -> Result<String, String> {
        let entry = self.entry(label).await?;
        if entry.settings.get("passkeys").is_none() {
            return Err(format!(
                "{label} has no passkeys: add a [passkeys] table to its file and update it"
            ));
        }
        let people = self.people_of(entry.id);
        let (secret, known) = people.invite(name, email).await?;
        let name = name.trim();
        let already = if known == 0 {
            String::new()
        } else {
            format!(
                "{name} is here already, with {known} passkey(s). For someone else of that name, use another name.\n"
            )
        };
        Ok(format!(
            "{already}This link adds one passkey for {name} and works once, for {} minutes. Whoever opens it first can sign in as them and reach their machines:\n\n  {}/passkey#{secret}",
            INVITE_SECONDS / 60,
            self.config.origin(label)
        ))
    }

    /// The people a tenant lets in with passkeys.
    ///
    /// # Errors
    /// No such tenant, or Redis.
    pub async fn list_people(&self, label: &str) -> Result<String, String> {
        self.people(label).await?.list().await
    }

    /// Forget a passkey, and sign its person out everywhere.
    ///
    /// # Errors
    /// No such passkey, or Redis.
    pub async fn remove_passkey(
        &self,
        label: &str,
        name: &str,
        passkey: &str,
    ) -> Result<String, String> {
        let left = self
            .people(label)
            .await?
            .remove_passkey(name, passkey)
            .await?;
        // Also when it was gone, because a removal before may have stopped here.
        self.put_out(label).await?;
        let left = left.ok_or_else(|| format!("{name} has no passkey {passkey}"))?;
        let next = if left == 0 {
            format!(" It was the last one: invite {name} again for another.")
        } else {
            String::new()
        };
        Ok(format!(
            "Passkey {passkey} is removed and {name} is signed out of every app.{next}\n\
             Their machines keep their addresses. A service with a sign-in of its own, such as T3 Code, may let a device back in that it knows. \
             If one was stolen, end its sessions there too, or use remove-person, which ends every address."
        ))
    }

    /// Put a person out and end the addresses of their machines.
    ///
    /// # Errors
    /// No such person, or Redis.
    pub async fn remove_person(&self, label: &str, name: &str) -> Result<String, String> {
        let people = self.people(label).await?;
        let (id, machines) = people.remove(name).await?;
        self.put_out(label).await?;
        let paused = self.pause_machines(label, id).await;
        people.forget_name(name, id).await?;
        let paused = paused.err().map_or_else(String::new, |error| {
            format!(
                "\nWarning: their cloud machines go on until they are idle, because {error}. An admin of {label} can pause them."
            )
        });
        Ok(format!(
            "{name} is removed, with {machines} address(es). Someone invited under this name later starts anew.{paused}"
        ))
    }

    /// Ask the machine manager, if there is one, as an admin of the tenant.
    async fn ask_manager(
        &self,
        label: &str,
        tenant: Uuid,
        account: &str,
        (method, target): (Method, &str),
    ) -> Result<Option<Bytes>, String> {
        let Some(config) = self.config.machines.as_ref() else {
            return Ok(None);
        };
        if config.manager.is_none() {
            return Ok(None);
        }
        let origin = self.config.origin(label);
        let asker = Asker {
            tenant,
            origin: &origin,
            account,
            admin: true,
        };
        let machines = Machines::load(config)?;
        let (status, body) = machines
            .ask(asker, method, target, Bytes::new())
            .await
            .map_err(|error| error.to_string())?;
        if status.is_success() {
            Ok(Some(body))
        } else {
            Err(format!("the machine manager answered {status}"))
        }
    }

    /// Nobody could see them after the tenant is gone from here, and they would
    /// go on costing money.
    async fn has_no_machines(&self, label: &str, tenant: Uuid) -> Result<(), String> {
        #[derive(Deserialize)]
        struct List {
            machines: Vec<Machine>,
        }
        #[derive(Deserialize)]
        struct Machine {
            /// Those that only the provider knows have none.
            state: Option<String>,
        }
        let mut left = 0;
        for target in ["/v1/machines?everyone=1", "/v1/unknown-machines"] {
            let list = (Method::GET, target);
            let Some(answer) = self.ask_manager(label, tenant, "operator", list).await? else {
                return Ok(());
            };
            let List { machines } = serde_json::from_slice(&answer)
                .map_err(|_| "the machine manager answered something unexpected".to_owned())?;
            left += machines
                .iter()
                .filter(|machine| !matches!(machine.state.as_deref(), Some("deleted" | "failed")))
                .count();
        }
        if left > 0 {
            return Err(format!(
                "{label} still has {left} cloud machine(s). Resume it, let an admin of it delete them, suspend it again and repeat this."
            ));
        }
        Ok(())
    }

    async fn pause_machines(&self, label: &str, person: Uuid) -> Result<(), String> {
        let tenant = self.tenant(label).await?.id;
        let account = passkeys::account(&person.simple().to_string());
        let left = (Method::POST, "/internal/person-left");
        self.ask_manager(label, tenant, &account, left)
            .await
            .map(drop)
    }

    /// Give each device a one-time token, in place of one it had.  The answer
    /// is CSV, for the operator's device management.
    ///
    /// # Errors
    /// A tenant without managed devices, a name that cannot be used, or Redis.
    pub async fn issue_device_tokens(
        &self,
        label: &str,
        names: &[String],
    ) -> Result<String, String> {
        let entry = self.entry(label).await?;
        let settings = entry.settings.get("managed_devices").ok_or_else(|| {
            format!(
                "{label} takes any device: add a [managed_devices] table to its file and update it"
            )
        })?;
        let settings: ManagedDeviceSettings =
            serde_json::from_value(settings.clone()).map_err(|error| error.to_string())?;
        managed::issue(
            &self.store.of_tenant(entry.id),
            names,
            i64::from(settings.token_days),
        )
        .await
    }

    /// The devices of a tenant, and what became of their tokens.
    ///
    /// # Errors
    /// No such tenant, or Redis.
    pub async fn list_devices(&self, label: &str) -> Result<String, String> {
        let entry = self.entry(label).await?;
        managed::list(&self.store.of_tenant(entry.id)).await
    }

    /// Forget a device: its token and its key stop counting.
    ///
    /// # Errors
    /// No such device, or Redis.
    pub async fn remove_device(&self, label: &str, name: &str) -> Result<String, String> {
        let entry = self.entry(label).await?;
        let removed = self
            .store
            .of_tenant(entry.id)
            .remove_managed_device(name.trim())
            .await
            .map_err(|error| error.to_string())?;
        // Also when it was gone, because a removal before may have stopped here.
        self.put_out(label).await?;
        let removed = removed.ok_or_else(|| format!("{label} has no device {name}"))?;
        Ok(format!(
            "{} is removed. While {label} requires managed devices, it reaches no machine through this server. \
             If it was stolen, also revoke it in T3 Code on each machine it was connected to.",
            removed.name
        ))
    }

    async fn change(
        &self,
        label: &str,
        change: impl Fn(&mut TenantEntry) -> Result<(), String>,
    ) -> Result<(), String> {
        self.store
            .change_directory(|directory| {
                let entry = directory
                    .tenants
                    .get_mut(label)
                    .ok_or_else(|| missing(label))?;
                if entry.state == TenantState::Removing {
                    return Err(format!("{label} is being removed"));
                }
                change(entry)?;
                entry.updated_at = Utc::now();
                Ok(())
            })
            .await
            .map_err(|error| error.to_string())?
    }

    /// What the operator needs next: what to register at the provider, and
    /// what to set on a host.
    async fn describe(&self, settings: &TenantSettings) -> String {
        let origin = self.config.origin(&settings.label);
        let mut text = format!("{} is served at {origin} within seconds.\n", settings.label);
        if settings.passkeys.is_some() {
            let _ = writeln!(
                text,
                "\nInvite people with:\n  \
                 tunnel-relay public invite --config ... --label {} --person NAME",
                settings.label
            );
        }
        if settings.provider.is_some() {
            let _ = write!(
                text,
                "\nRegister this redirect address with the identity provider:\n  \
                 {origin}/oauth/callback\n"
            );
        }
        if let (Ok(Some(adapter)), Some(table)) =
            (adapter_of(settings, &self.adapters), &settings.adapter)
        {
            let _ = write!(text, "\n{}", adapter.guide(settings, &table.table, &origin));
        }
        let secrets = self.config.secrets_dir();
        let Ok(parts) = Parts::read(settings.clone(), &self.adapters, &secrets) else {
            return text.trim_end().to_owned();
        };
        if let Some(provider) = &parts.provider
            && let Err(error) = provider.check().await
        {
            let _ = write!(
                text,
                "\n\nWarning: the identity provider cannot be used from here now: {error}"
            );
        }
        if let Some(adapter) = &parts.adapter
            && let Some(warning) = adapter.warning().await
        {
            let _ = write!(text, "\n\nWarning: {warning}");
        }
        text.trim_end().to_owned()
    }

    async fn tenant(&self, label: &str) -> Result<TenantEntry, String> {
        let directory = self.store.directory().await;
        let mut directory = directory.map_err(|error| error.to_string())?;
        directory
            .tenants
            .remove(label)
            .ok_or_else(|| missing(label))
    }

    /// The addresses of a tenant's people.
    ///
    /// # Errors
    /// No such tenant, or Redis.
    pub async fn addresses(&self, label: &str) -> Result<String, String> {
        let id = self.tenant(label).await?.id;
        let failed = |error| format!("relay catalog: {error}");
        let addresses = self.catalog.public_address_records(id).await;
        let mut lines: Vec<_> = addresses
            .map_err(failed)?
            .iter()
            .map(|address| {
                format!(
                    "{}\t{}\t{}\t{}",
                    address.name,
                    self.config
                        .origin(&self.config.address_label(&address.name, label)),
                    address.access.as_str(),
                    address.account.escape_debug(),
                )
            })
            .collect();
        lines.sort();
        if lines.is_empty() {
            return Ok(format!("{label} has no addresses."));
        }
        Ok(lines.join("\n"))
    }

    /// End an address with its device.  Its connector token ends with it.
    ///
    /// # Errors
    /// No such tenant or address, or Redis.
    pub async fn end_address(&self, label: &str, name: &str) -> Result<String, String> {
        let id = self.tenant(label).await?.id;
        let failed = |error| format!("relay catalog: {error}");
        let address = self.catalog.public_address_named(id, name).await;
        let Some(address) = address.map_err(failed)? else {
            return Err(format!("{label} has no address {name}"));
        };
        tunnels::revoke(&self.catalog, id, address.device_id)
            .await
            .map_err(failed)?;
        Ok(format!("{name} has ended, and its device with it."))
    }
}
