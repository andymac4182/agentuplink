//! What an operator does to tenants, while relays run.

use std::fmt::Write;

use chrono::Utc;
use t3_connect_store::{Directory, Store, TenantEntry, TenantState};
use tunnel_catalog::RedisCatalog;
use uuid::Uuid;

use crate::{
    api::tag_of,
    config::ServiceConfig,
    passkeys::{INVITE_SECONDS, People},
    registry::Parts,
    tenant::TenantSettings,
    tunnels,
};

/// One document holds them all, and every relay reads it whole.
const MAX_TENANTS: usize = 1000;

/// The operator's hands.  Every answer is text for a terminal.
pub struct Operator {
    config: ServiceConfig,
    store: Store,
    catalog: RedisCatalog,
}

fn missing(label: &str) -> String {
    format!("there is no tenant {label}")
}

impl Operator {
    #[must_use]
    pub fn new(config: ServiceConfig, store: Store, catalog: RedisCatalog) -> Self {
        Self {
            config,
            store,
            catalog,
        }
    }

    /// Read a tenant's file and the files it names, as a relay would.
    ///
    /// # Errors
    /// What a relay would refuse it for.
    pub fn check(config: &ServiceConfig, text: &str) -> Result<TenantSettings, String> {
        let settings = TenantSettings::parse(text)?;
        Parts::read(settings, &config.secrets_dir()).map(|parts| parts.settings)
    }

    /// Add a tenant from its file.
    ///
    /// # Errors
    /// Settings that cannot be used, a label that is taken, or Redis.
    pub async fn add(&self, text: &str) -> Result<String, String> {
        let settings = Self::check(&self.config, text)?;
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
            if directory
                .tenants
                .values()
                .any(|known| tag_of(known.id) == tag_of(id))
            {
                return Err("the new tenant's tag is taken; try again".to_owned());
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
        tunnels::add_tenant(&self.catalog, id, &format!("T3 Connect {}", settings.label))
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
        let settings = Self::check(&self.config, text)?;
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
            entry.state = TenantState::Active;
            Ok(())
        })
        .await?;
        Ok(format!("{label} is served again within seconds."))
    }

    /// Delete a suspended tenant and everything of it.  Can be repeated when
    /// it was interrupted.
    ///
    /// # Errors
    /// A tenant that is not suspended, or Redis.
    pub async fn remove(&self, label: &str) -> Result<String, String> {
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
        let store = self.store.of_tenant(id);
        let tunnels = store
            .all_tunnels()
            .await
            .map_err(|error| error.to_string())?;
        for tunnel_id in &tunnels {
            tunnels::revoke(&self.catalog, id, *tunnel_id)
                .await
                .map_err(|error| format!("relay catalog: {error}"))?;
        }
        store.erase().await.map_err(|error| error.to_string())?;
        self.store
            .change_directory(|directory| {
                directory.tenants.remove(label);
                Ok::<_, String>(())
            })
            .await
            .map_err(|error| error.to_string())??;
        Ok(format!(
            "{label} is removed, with {} tunnel(s).",
            tunnels.len()
        ))
    }

    /// # Errors
    /// Redis.
    pub async fn list(&self) -> Result<String, String> {
        let directory = self
            .store
            .directory()
            .await
            .map_err(|error| error.to_string())?;
        if directory.tenants.is_empty() {
            return Ok("There are no tenants yet.".to_owned());
        }
        let mut lines = String::new();
        for (label, entry) in &directory.tenants {
            let state = match entry.state {
                TenantState::Active => "active",
                TenantState::Suspended => "suspended",
                TenantState::Removing => "removing",
            };
            let _ = writeln!(
                lines,
                "{label}\t{state}\t{}\t{}",
                self.config.origin(label),
                entry.id
            );
        }
        Ok(lines.trim_end().to_owned())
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

    /// The people a tenant lets in by itself.
    async fn people(&self, label: &str) -> Result<People, String> {
        let entry = self.entry(label).await?;
        Ok(People::new(self.store.of_tenant(entry.id)))
    }

    /// End what is open to the hosts of a tenant.  People who are still let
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
        let people = People::new(self.store.of_tenant(entry.id));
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
             Their machines stay linked. An app that was connected to one can come back to it for up to an hour, and for longer if it was paired there. \
             If a device was stolen, revoke it in T3 Code on each machine, or use remove-person, which unlinks them all."
        ))
    }

    /// Put a person out and unlink their machines.
    ///
    /// # Errors
    /// No such person, or Redis.
    pub async fn remove_person(&self, label: &str, name: &str) -> Result<String, String> {
        let people = self.people(label).await?;
        let (id, machines) = people.remove(name).await?;
        self.put_out(label).await?;
        people.forget_name(name, id).await?;
        Ok(format!(
            "{name} is removed, with {machines} machine(s). Someone invited under this name later starts anew."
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
        if settings.provider.is_none() && settings.passkeys.is_none() {
            text +=
                "Set T3CODE_RELAY_URL to this address on each host, beside Clerk's own settings.";
            return text;
        }
        let host = origin.trim_start_matches("https://");
        let key = {
            use base64::{Engine, engine::general_purpose::STANDARD};
            STANDARD.encode(format!("{host}$"))
        };
        if settings.passkeys.is_some() {
            let _ = writeln!(
                text,
                "\nInvite people with:\n  \
                 tunnel-relay t3-connect invite --config ... --label {} --person NAME",
                settings.label
            );
        }
        if settings.provider.is_some() {
            let _ = writeln!(
                text,
                "\nRegister this redirect address with the identity provider:\n  \
                 {origin}/oauth/callback"
            );
        }
        let _ = write!(
            text,
            "\nSet these on each T3 Code host:\n  \
             T3CODE_RELAY_URL={origin}\n  \
             T3CODE_HOSTED_APP_URL={origin}\n  \
             T3CODE_CLERK_PUBLISHABLE_KEY=pk_live_{key}\n  \
             T3CODE_CLERK_CLI_OAUTH_CLIENT_ID=t3-code-cli"
        );
        if let Ok(Parts {
            provider: Some(provider),
            ..
        }) = Parts::read(settings.clone(), &self.config.secrets_dir())
            && let Err(error) = provider.check().await
        {
            let _ = write!(
                text,
                "\n\nWarning: the identity provider cannot be used from here now: {error}"
            );
        }
        text
    }
}
