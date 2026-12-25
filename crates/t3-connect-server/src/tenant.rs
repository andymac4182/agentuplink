//! What an operator decides about one tenant.
//!
//! The file an operator writes and the record in Redis are the same
//! document.  It names files that hold secrets; it never holds one.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::{config::is_tenant_label, passkeys, tunnels::MAX_TUNNELS_PER_USER};

/// The audience T3 Code's own web, desktop and mobile apps ask Clerk for.
const T3_CODE_AUDIENCE: &str = "t3-code-relay";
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
    /// Origins of web apps that may sign people in here.  Loopback ones need
    /// not be listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub web_origins: Vec<String>,
    /// The web app that T3 Code's own links are sent on to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_app_url: Option<String>,
    /// Where people sign in, unless the relay signs them in itself or takes
    /// Clerk's tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderSettings>,
    /// Sign people in with passkeys that this relay keeps.  Whoever an
    /// operator invites may; `access` only keeps people out here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passkeys: Option<PasskeySettings>,
    /// Whom the provider signs in may.
    #[serde(default)]
    pub access: AccessSettings,
    /// Also accept the tokens of a Clerk application, which is what T3
    /// Code's apps have when nothing in them is changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clerk: Option<ClerkSettings>,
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClerkSettings {
    /// The application's Frontend API URL.
    pub issuer: String,
    /// Defaults to `<issuer>/.well-known/jwks.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(default = "default_audience")]
    pub audience: String,
    /// OAuth clients whose access tokens are accepted, the T3 Code CLI's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oauth_client_ids: Vec<String>,
    /// A Clerk secret key in the secrets directory.  Lets the relay check
    /// opaque Clerk tokens and learn people's verified addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    /// Clerk's ids of the people who may.  `access.emails` and
    /// `access.email_domains` let people in too when there is a secret key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    #[serde(default)]
    pub any_user: bool,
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

fn default_scopes() -> Vec<String> {
    ["openid", "email", "profile"].map(str::to_owned).to_vec()
}

fn default_subject_claim() -> String {
    "sub".to_owned()
}

fn default_audience() -> String {
    T3_CODE_AUDIENCE.to_owned()
}

/// A secret is a plain file name, so a record in Redis cannot name a file
/// elsewhere.
fn is_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn https_url(value: &str, what: &str) -> Result<Url, String> {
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

/// `https://host[:port]`, or a loopback `http` origin for development.
fn web_origin(value: &str) -> Result<String, String> {
    let refused = || format!("web_origins: {value} is not an https origin");
    let url = Url::parse(value).map_err(|_| refused())?;
    let loopback =
        url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1"));
    let origin = url.origin().ascii_serialization();
    if (url.scheme() != "https" && !loopback)
        || url.path() != "/"
        || url.query().is_some()
        || value.trim_end_matches('/') != origin
    {
        return Err(refused());
    }
    Ok(origin)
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
                "label must be one lower-case DNS label, not `relay` and not `t3-...`".into(),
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
        for origin in &mut self.web_origins {
            *origin = web_origin(origin)?;
        }
        if let Some(url) = &mut self.web_app_url {
            *url = web_origin(url)?;
        }
        if let Some(provider) = &mut self.provider {
            provider.normalize()?;
        }
        if let Some(clerk) = &mut self.clerk {
            clerk.normalize()?;
        }
        self.access.normalize()?;
        let provider_open = self.provider.is_none() || !self.access.is_empty();
        let clerk_open = self.clerk.as_ref().is_none_or(|clerk| {
            clerk.any_user
                || !clerk.users.is_empty()
                || (clerk.secret_key_file.is_some() && self.access.by_address())
        });
        if self.provider.is_none() && self.passkeys.is_none() && self.clerk.is_none() {
            return Err("a tenant needs [passkeys], a [provider] or [clerk]".into());
        }
        if !provider_open {
            return Err(
                "[access] lets nobody in: set emails, email_domains, subjects or any_user".into(),
            );
        }
        if !clerk_open {
            return Err("[clerk] lets nobody in: set users or any_user, or secret_key_file together with access.emails".into());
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
            if !t3_connect_core::host_request::is_address(email) {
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
    pub(crate) fn blocks(&self, who: &str) -> bool {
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
    pub(crate) fn admits_address(&self, verified: &[String]) -> bool {
        verified.iter().any(|email| {
            let email = email.trim().to_ascii_lowercase();
            self.emails.contains(&email)
                || email
                    .rsplit_once('@')
                    .is_some_and(|(_, domain)| self.email_domains.iter().any(|own| own == domain))
        })
    }
}

impl ClerkSettings {
    fn normalize(&mut self) -> Result<(), String> {
        self.issuer = t3_connect_core::jwt::normalize_issuer(&self.issuer);
        https_url(&self.issuer, "clerk.issuer")?;
        if let Some(url) = &self.jwks_uri {
            https_url(url, "clerk.jwks_uri")?;
        }
        if self.audience.is_empty() {
            return Err("clerk.audience must not be empty".into());
        }
        for (what, file) in [
            ("secret_key_file", &self.secret_key_file),
            ("ca_file", &self.ca_file),
        ] {
            if file.as_deref().is_some_and(|file| !is_file_name(file)) {
                return Err(format!(
                    "clerk.{what} must be the name of a file in the secrets directory"
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn jwks_uri(&self) -> String {
        self.jwks_uri
            .clone()
            .unwrap_or_else(|| format!("{}/.well-known/jwks.json", self.issuer))
    }
}

#[cfg(test)]
mod tests {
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
            ("\"home\"", "\"t3-home\""),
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
            (
                "name = \"Home\"",
                "name = \"Home\"\nweb_origins = [\"https://a.test/x\"]",
            ),
            (
                "name = \"Home\"",
                "name = \"Home\"\nweb_origins = [\"http://a.test\"]",
            ),
        ] {
            let text = HOME.replace(from, to);
            assert_ne!(text, HOME);
            assert!(TenantSettings::parse(&text).is_err(), "{to}");
        }
    }
}
