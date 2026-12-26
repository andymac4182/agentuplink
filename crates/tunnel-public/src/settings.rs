//! What an operator decides about one tenant.
//!
//! The file an operator writes and the record in Redis are the same
//! document.  It names files that hold secrets; it never holds one.

use std::collections::BTreeMap;

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{DeserializeOwned, Error as _},
};
use tunnel_http_forward::proxy;
use url::Url;

use crate::{config::is_tenant_label, passkeys, tunnels::MAX_TUNNELS_PER_USER};

/// Parameters of an authorization request that are not the operator's.
const OWN_PARAMETERS: [&str; 9] = [
    "client_id",
    "code_challenge",
    "code_challenge_method",
    "nonce",
    "prompt",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
];
const MAX_SESSION_DAYS: u32 = 365;
const MAX_TOKEN_DAYS: u32 = 365;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TenantSettings {
    /// The tenant's name below the domain.  It is part of every token and
    /// link, so it never changes.
    pub label: String,
    /// What people see when they sign in.
    pub name: String,
    #[serde(default = "default_max_tunnels")]
    pub max_tunnels_per_user: u32,
    /// Another number gives the tenant new keys.  Every host has to be
    /// linked again then.
    #[serde(default = "default_generation")]
    pub key_generation: u32,
    /// How long a sign-in lasts at most.
    #[serde(default = "default_session_days")]
    pub session_days: u32,
    /// Where people sign in, unless the relay signs them in itself or the
    /// adapter brings people of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderSettings>,
    /// Sign people in with passkeys that this relay keeps.  Whoever an
    /// operator invites may; `access` only keeps people out here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkeys: Option<PasskeySettings>,
    /// Whom the provider signs in may.
    #[serde(default)]
    pub access: AccessSettings,
    /// Know the devices the operator manages, and keep others from what the
    /// adapter serves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_devices: Option<ManagedDeviceSettings>,
    /// Let people start cloud machines, if this relay has a machine manager
    /// (docs/cloud-machines.md).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machines: Option<MachineSettings>,
    /// Serves another program's contract at the tenant's address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<AdapterSettings>,
    /// Whether devices are `http-proxy-v1` services, and with which settings.
    /// Without the table the adapter says.  A device takes them when it
    /// joins; one that cannot, and one that joined before, gets a byte stream
    /// for each connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_proxy: Option<HttpProxySettings>,
    /// Whether the bodies of those services may be compressed between the
    /// relay and the device.  They are unless this is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_body_zstd: Option<bool>,
}

/// `[http_proxy]`.  With settings it is written as they are, which is all that
/// a relay from before `enabled` reads.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HttpProxySettings {
    /// `enabled = false`, whatever else the table says: a byte stream for each
    /// connection.
    Off,
    On(proxy::Options),
}

/// Read settings.  What is wrong with them is said without repeating a value,
/// because an operator's screen and the relay's log show it.
///
/// # Errors
/// The setting and what it should be.
pub fn read_json<T: DeserializeOwned>(value: serde_json::Value) -> Result<T, String> {
    serde_path_to_error::deserialize(value).map_err(|error| {
        let (path, said) = (error.path().to_string(), error.inner().to_string());
        // `invalid type: string "a value", expected u32`.  The name of a
        // setting is no value.
        let said = match said.rsplit_once(", expected ") {
            Some((what, expected)) if !what.starts_with("unknown field") => {
                format!("expected {expected}")
            }
            _ => said,
        };
        if path == "." {
            said
        } else {
            format!("{path}: {said}")
        }
    })
}

impl Serialize for HttpProxySettings {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Off => serde_json::json!({ "enabled": false }).serialize(serializer),
            Self::On(options) => options.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for HttpProxySettings {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut table = serde_json::Map::deserialize(deserializer)?;
        let enabled = table
            .remove("enabled")
            .map_or(Ok(true), serde_json::from_value)
            .map_err(|_| D::Error::custom("http_proxy.enabled must be true or false"))?;
        let options = read_json(table.into()).map_err(D::Error::custom)?;
        Ok(if enabled {
            Self::On(options)
        } else {
            Self::Off
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSettings {
    /// What the sign-in page calls it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The issuer.  Everything else comes from its discovery document,
    /// unless `authorization_endpoint` is set: then this only names the
    /// provider, and must not change.
    pub issuer: String,
    pub client_id: String,
    /// A file in the relay's secrets directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_file: Option<String>,
    /// How the secret is sent.  Taken from the discovery document by
    /// default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_auth: Option<ClientAuth>,
    /// PEM in the secrets directory, trusted in place of the public CAs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// Sent along with every sign-in, such as a domain hint.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub authorization_parameters: BTreeMap<String, String>,
    /// Treat an address the provider does not call verified as if it did.
    /// Only for a provider whose addresses nobody can choose for themselves.
    #[serde(default)]
    pub trust_unverified_email: bool,

    // A provider without a discovery document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,
    /// With it the provider's ID tokens are used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Answers a list of `email`, `verified` and `primary`, as GitHub does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub emails_endpoint: Option<String>,
    /// The member of the user information that names the account for good.
    #[serde(default = "default_subject_claim")]
    pub subject_claim: String,
}

/// Nothing to set: the table says that there are passkeys.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeySettings {}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MachineSettings {
    /// Who adds the provider account, decides sizes and limits, and sees
    /// everyone's machines.  Each is a proven address, a subject of the
    /// provider, or the name that someone with a passkey was invited under.
    #[serde(default)]
    pub admins: Vec<String>,
}

/// Devices enroll with a one-time token, which the operator's device
/// management put on them.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedDeviceSettings {
    /// Let only enrolled devices reach hosts.  Without it they enroll and
    /// nobody is kept out, which is how to begin.
    #[serde(default = "default_required")]
    pub required: bool,
    /// How long a token waits to be used.
    #[serde(default = "default_token_days")]
    pub token_days: u32,
    /// Let the web and desktop apps in without a token.  They have no way to
    /// be given one, so by default they are kept out.
    #[serde(default)]
    pub allow_web_and_desktop: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuth {
    Basic,
    Post,
}

/// Any one of these lets a person in.  Addresses count only when the
/// provider says that they are verified.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct AccessSettings {
    /// Everyone the provider signs in.
    pub any_user: bool,
    /// The provider's own ids of people.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub email_domains: Vec<String>,
    /// People who are not let in whatever else says so: the provider's ids of
    /// them, their addresses, or the names they were invited under.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<String>,
}

/// Which adapter, and settings only it can read.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AdapterSettings {
    pub kind: String,
    #[serde(flatten)]
    pub table: serde_json::Map<String, serde_json::Value>,
}

fn default_max_tunnels() -> u32 {
    16
}

fn default_generation() -> u32 {
    1
}

fn default_session_days() -> u32 {
    90
}

fn default_required() -> bool {
    true
}

fn default_token_days() -> u32 {
    30
}

fn default_scopes() -> Vec<String> {
    ["openid", "email", "profile"].map(str::to_owned).to_vec()
}

fn default_subject_claim() -> String {
    "sub".to_owned()
}

/// A secret is a plain file name, so a record in Redis cannot name a file
/// elsewhere.
#[must_use]
pub fn is_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn https_url(value: &str, what: &str) -> Result<Url, String> {
    Url::parse(value)
        .ok()
        .filter(|url| {
            url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
        })
        .ok_or_else(|| format!("{what} must be an https URL"))
}

/// Whether this looks like one mail address.
#[must_use]
pub fn is_address(address: &str) -> bool {
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    !address.chars().any(char::is_whitespace)
        && !local.is_empty()
        && !domain.contains('@')
        && domain
            .char_indices()
            .any(|(at, c)| c == '.' && at > 0 && at + 1 < domain.len())
}

impl TenantSettings {
    /// Read an operator's file.
    ///
    /// # Errors
    /// The line and what is wrong with it.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut settings: Self = toml::from_str(text).map_err(|error| {
            let line = error.span().map_or(0, |span| {
                text[..span.start.min(text.len())].matches('\n').count() + 1
            });
            format!("line {line}: {}", error.message())
        })?;
        settings.normalize()?;
        Ok(settings)
    }

    /// Bring every value into the one spelling the relay compares.
    ///
    /// # Errors
    /// The first setting that cannot be used.
    pub fn normalize(&mut self) -> Result<(), String> {
        if !is_tenant_label(&self.label) {
            return Err(
                "label must be a lower-case DNS label of at most 29 characters, without `--`, and not `relay`".into(),
            );
        }
        if self.name.trim().is_empty() || self.name.chars().count() > 80 {
            return Err("name must be 1 to 80 characters".into());
        }
        let most = u32::try_from(MAX_TUNNELS_PER_USER).unwrap_or(u32::MAX);
        if !(1..=most).contains(&self.max_tunnels_per_user) {
            return Err(format!("max_tunnels_per_user must be 1 to {most}"));
        }
        if !(1..=MAX_SESSION_DAYS).contains(&self.session_days) {
            return Err(format!("session_days must be 1 to {MAX_SESSION_DAYS}"));
        }
        if let Some(provider) = &mut self.provider {
            provider.normalize()?;
        }
        if let Some(managed) = self.managed_devices {
            if !(1..=MAX_TOKEN_DAYS).contains(&managed.token_days) {
                return Err(format!(
                    "managed_devices.token_days must be 1 to {MAX_TOKEN_DAYS}"
                ));
            }
            if self.adapter.is_none() {
                return Err("[managed_devices] does nothing without an [adapter], whose apps prove which device they are on".into());
            }
        }
        if let Some(machines) = &mut self.machines {
            for admin in &mut machines.admins {
                *admin = admin.trim().to_owned();
                if admin.is_empty() {
                    return Err("machines.admins has an empty entry".into());
                }
            }
            if self.adapter.is_none() {
                return Err(
                    "[machines] does nothing without an [adapter], whose apps show them".into(),
                );
            }
        }
        let proxied = match &self.http_proxy {
            Some(HttpProxySettings::On(_)) => true,
            Some(HttpProxySettings::Off) => false,
            // It is the adapter's to say.
            None => self.adapter.is_some(),
        };
        if self.http_body_zstd == Some(true) && !proxied {
            return Err("http_body_zstd does nothing without [http_proxy]: a byte stream is never compressed".into());
        }
        if let Some(HttpProxySettings::On(options)) = &self.http_proxy {
            let checked = options.validate();
            checked.map_err(|error| format!("http_proxy: {error}"))?;
            if !options.pass_through {
                return Err("http_proxy.pass_through must be true: a service at a public address signs its clients in itself and reads their headers".into());
            }
        }
        self.access.normalize()?;
        if self.provider.is_none() && self.passkeys.is_none() {
            return Err("a tenant needs [passkeys] or a [provider] to sign people in".into());
        }
        if self.provider.is_some() && self.access.is_empty() {
            return Err(
                "[access] lets nobody in: set emails, email_domains, subjects or any_user".into(),
            );
        }
        Ok(())
    }
}

impl ProviderSettings {
    fn normalize(&mut self) -> Result<(), String> {
        https_url(&self.issuer, "provider.issuer")?;
        if self.client_id.is_empty() {
            return Err("provider.client_id must not be empty".into());
        }
        for (what, file) in [
            ("client_secret_file", &self.client_secret_file),
            ("ca_file", &self.ca_file),
        ] {
            if file.as_deref().is_some_and(|file| !is_file_name(file)) {
                return Err(format!(
                    "provider.{what} must be the name of a file in the secrets directory"
                ));
            }
        }
        if self.scopes.iter().any(|scope| {
            scope.is_empty() || !scope.bytes().all(|b| b.is_ascii_graphic() && b != b'"')
        }) {
            return Err("provider.scopes has a scope that cannot be sent".into());
        }
        if let Some(own) = self
            .authorization_parameters
            .keys()
            .find(|name| OWN_PARAMETERS.contains(&name.as_str()))
        {
            return Err(format!(
                "provider.authorization_parameters cannot set {own}"
            ));
        }
        for (what, url) in [
            ("authorization_endpoint", &self.authorization_endpoint),
            ("token_endpoint", &self.token_endpoint),
            ("userinfo_endpoint", &self.userinfo_endpoint),
            ("jwks_uri", &self.jwks_uri),
            ("emails_endpoint", &self.emails_endpoint),
        ] {
            if let Some(url) = url {
                https_url(url, &format!("provider.{what}"))?;
            }
        }
        if self.authorization_endpoint.is_some() != self.token_endpoint.is_some() {
            return Err(
                "provider.authorization_endpoint and provider.token_endpoint go together".into(),
            );
        }
        if self.authorization_endpoint.is_some()
            && self.jwks_uri.is_none()
            && self.userinfo_endpoint.is_none()
        {
            return Err("a provider without discovery needs provider.userinfo_endpoint".into());
        }
        if self.authorization_endpoint.is_none()
            && !self.scopes.iter().any(|scope| scope == "openid")
        {
            return Err("provider.scopes needs openid unless the endpoints are given".into());
        }
        if self.subject_claim.is_empty() {
            return Err("provider.subject_claim must not be empty".into());
        }
        Ok(())
    }
}

impl AccessSettings {
    fn normalize(&mut self) -> Result<(), String> {
        for email in &mut self.emails {
            *email = email.trim().to_ascii_lowercase();
            if !is_address(email) {
                return Err(format!("access.emails: {email} is not an address"));
            }
        }
        for domain in &mut self.email_domains {
            *domain = domain.trim().trim_start_matches('@').to_ascii_lowercase();
            if !domain.contains('.') || domain.contains(['@', ' ']) {
                return Err(format!("access.email_domains: {domain} is not a domain"));
            }
        }
        if self.subjects.iter().any(String::is_empty) {
            return Err("access.subjects has an empty one".into());
        }
        for blocked in &mut self.blocked {
            *blocked = blocked.trim().to_owned();
            if blocked.is_empty() {
                return Err("access.blocked has an empty one".into());
            }
        }
        Ok(())
    }

    fn by_address(&self) -> bool {
        !self.emails.is_empty() || !self.email_domains.is_empty()
    }

    fn is_empty(&self) -> bool {
        !self.any_user && self.subjects.is_empty() && !self.by_address()
    }

    /// Whether this id or address is kept out.
    pub fn blocks(&self, who: &str) -> bool {
        self.blocked.iter().any(|blocked| {
            blocked == who || (who.contains('@') && blocked.eq_ignore_ascii_case(who))
        })
    }

    /// Whether the person an operator invited under this name is kept out.
    pub(crate) fn blocks_name(&self, name: &str) -> bool {
        let name = passkeys::key(name);
        self.blocked
            .iter()
            .any(|blocked| passkeys::key(blocked) == name)
    }

    /// Whether one of these addresses is let in.
    pub fn admits_address(&self, verified: &[String]) -> bool {
        verified.iter().any(|email| {
            let email = email.trim().to_ascii_lowercase();
            self.emails.contains(&email)
                || email
                    .rsplit_once('@')
                    .is_some_and(|(_, domain)| self.email_domains.iter().any(|own| own == domain))
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const HOME: &str = r#"
label = "home"
name = "Home"
[provider]
issuer = "https://accounts.example.com"
client_id = "abc"
client_secret_file = "home-provider"
[access]
emails = ["Ann@Example.com"]
email_domains = ["@corp.example"]
"#;

    #[test]
    fn what_is_wrong_with_settings_never_repeats_a_value() {
        let home = serde_json::to_value(TenantSettings::parse(HOME).unwrap()).unwrap();
        // Also one that reads like the end of an error.
        let planted = "canary-7f3a, expected canary-7f3a";
        for (pointer, value, said) in [
            (
                "/max_tunnels_per_user",
                json!(planted),
                "max_tunnels_per_user: expected u32",
            ),
            (
                "/access",
                json!({ "emails": planted }),
                "access.emails: expected a sequence",
            ),
            (
                "/access",
                json!(planted),
                "access: expected struct AccessSettings",
            ),
            (
                "/provider/client_auth",
                json!(planted),
                "provider.client_auth: expected ",
            ),
            (
                "/http_proxy",
                json!({ "websockets": planted }),
                "websockets: expected a boolean",
            ),
            (
                "/http_proxy",
                json!({ "enabled": planted }),
                "http_proxy.enabled must be true or false",
            ),
            (
                "/http_body_zstd",
                json!(planted),
                "http_body_zstd: expected ",
            ),
            (
                "/planted",
                json!(planted),
                "unknown field `planted`, expected one of",
            ),
        ] {
            let mut settings = home.clone();
            let (table, name) = pointer.rsplit_once('/').unwrap();
            settings.pointer_mut(table).unwrap()[name] = value;
            let error = read_json::<TenantSettings>(settings).unwrap_err();
            assert!(error.contains(said), "{pointer}: {error}");
            assert!(!error.contains("canary"), "{pointer}: {error}");
        }
    }

    #[test]
    fn a_short_file_is_a_tenant() {
        let settings = TenantSettings::parse(HOME).unwrap();
        assert_eq!(settings.access.emails, ["ann@example.com"]);
        let access = &settings.access;
        let admits = |email: &str| access.admits_address(&[email.to_owned()]);
        assert!(admits("ANN@example.com"));
        assert!(admits("bob@corp.example"));
        // A domain is the whole of what follows the last `@`.
        for other in [
            "bob@evil-corp.example",
            "bob@sub.corp.example",
            "corp.example",
        ] {
            assert!(!admits(other), "{other}");
        }
        // What goes to Redis reads back the same.
        let json = serde_json::to_value(&settings).unwrap();
        assert_eq!(
            serde_json::from_value::<TenantSettings>(json).unwrap(),
            settings
        );
    }

    #[test]
    fn a_tenants_devices_are_proxy_services_that_pass_requests_through() {
        let read = |table: &str| {
            TenantSettings::parse(&format!(
                "label = \"home\"\nname = \"Home\"\n[passkeys]\n{table}"
            ))
        };
        let settings = read("[http_proxy]\npass_through = true\nwebsockets = true\n").unwrap();
        let Some(HttpProxySettings::On(options)) = &settings.http_proxy else {
            panic!("they are services");
        };
        assert!(options.pass_through && options.websockets);
        // What a relay from before the switch reads.
        assert_eq!(
            serde_json::to_value(&settings).unwrap()["http_proxy"],
            serde_json::to_value(options).unwrap()
        );
        let json = serde_json::to_value(&settings).unwrap();
        assert_eq!(
            serde_json::from_value::<TenantSettings>(json).unwrap(),
            settings
        );
        // An older relay can read what a tenant without the table is.
        let without = serde_json::to_value(read("").unwrap()).unwrap();
        assert!(without.get("http_proxy").is_none());
        // One line turns it off, whatever stands beside it.
        for off in ["enabled = false", "enabled = false\nwebsockets = true"] {
            let settings = read(&format!("[http_proxy]\n{off}\n")).unwrap();
            assert_eq!(settings.http_proxy, Some(HttpProxySettings::Off));
            let json = serde_json::to_value(&settings).unwrap();
            assert_eq!(json["http_proxy"], serde_json::json!({ "enabled": false }));
            assert_eq!(
                serde_json::from_value::<TenantSettings>(json).unwrap(),
                settings
            );
        }
        let on = read("[http_proxy]\nenabled = true\npass_through = true\nwebsockets = true\n");
        assert_eq!(on.unwrap(), settings);
        assert!(without.get("http_body_zstd").is_none());
        for on in [true, false] {
            let with = |table: &str| {
                TenantSettings::parse(&format!(
                    "label = \"home\"\nname = \"Home\"\nhttp_body_zstd = {on}\n[passkeys]\n{table}"
                ))
            };
            let settings = with("[http_proxy]\npass_through = true\n").unwrap();
            assert_eq!(settings.http_body_zstd, Some(on));
            assert!(with("[adapter]\nkind = \"any\"\n").is_ok());
            for streams in [
                "",
                "[http_proxy]\nenabled = false\n[adapter]\nkind = \"any\"\n",
            ] {
                assert_eq!(
                    with(streams).is_err(),
                    on,
                    "a byte stream is never compressed"
                );
            }
        }
        for wrong in [
            "[http_proxy]\nenabled = \"no\"\n",
            "[http_proxy]\nenabled = false\nupstream = \"http://127.0.0.1\"\n",
            "[http_proxy]\n",
            "[http_proxy]\nwebsockets = true\n",
            "[http_proxy]\npass_through = true\ntimeout_seconds = 0\n",
            "[http_proxy]\npass_through = true\nupstream = \"http://127.0.0.1\"\n",
        ] {
            assert!(read(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn managed_devices_need_an_adapter_and_are_required_unless_told_otherwise() {
        let read = |more: &str| {
            TenantSettings::parse(&format!(
                "label = \"home\"\nname = \"Home\"\n[passkeys]\n{more}"
            ))
        };
        let adapter = "[adapter]\nkind = \"any\"\n";
        assert!(read("[managed_devices]\n").is_err(), "it would do nothing");
        let settings = read(&format!("{adapter}[managed_devices]\n")).unwrap();
        let managed = settings.managed_devices.unwrap();
        assert!(managed.required && !managed.allow_web_and_desktop);
        assert_eq!(managed.token_days, 30);
        for days in [0, MAX_TOKEN_DAYS + 1] {
            let table = format!("{adapter}[managed_devices]\ntoken_days = {days}\n");
            assert!(read(&table).is_err(), "{days}");
        }
    }

    #[test]
    fn passkeys_are_enough_and_go_with_a_provider() {
        let alone = "label = \"home\"\nname = \"Home\"\n[passkeys]\n";
        let settings = TenantSettings::parse(alone).unwrap();
        assert!(settings.passkeys.is_some() && settings.provider.is_none());
        let json = serde_json::to_value(&settings).unwrap();
        assert_eq!(
            serde_json::from_value::<TenantSettings>(json).unwrap(),
            settings
        );
        let both = HOME.replace("[access]", "[passkeys]\n[access]");
        assert!(TenantSettings::parse(&both).is_ok());
        // Invited people do not open the provider to anyone.
        let closed = both.split("emails").next().unwrap();
        assert!(TenantSettings::parse(closed).is_err());
        assert!(TenantSettings::parse(&alone.replace("[passkeys]\n", "")).is_err());
        assert!(TenantSettings::parse(&format!("{alone}rp_id = \"t3.test\"")).is_err());
    }

    #[test]
    fn what_would_be_unsafe_or_useless_is_refused() {
        for (from, to) in [
            ("\"home\"", "\"relay\""),
            ("\"home\"", "\"laptop--home\""),
            ("https://accounts", "http://accounts"),
            ("\"home-provider\"", "\"../relay.toml\""),
            ("\"home-provider\"", "\"/etc/passwd\""),
            (
                "emails = [\"Ann@Example.com\"]\nemail_domains = [\"@corp.example\"]",
                "",
            ),
            ("[access]", "scopes = [\"email\"]\n[access]"),
            (
                "[access]",
                "authorization_parameters = { redirect_uri = \"https://a.test\" }\n[access]",
            ),
        ] {
            let text = HOME.replace(from, to);
            assert_ne!(text, HOME);
            assert!(TenantSettings::parse(&text).is_err(), "{to}");
        }
    }
}
