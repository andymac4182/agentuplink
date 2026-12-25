//! `[adapter]` with `kind = "t3-connect"` in a tenant's file.

use serde::{Deserialize, Serialize};
use tunnel_public::settings::{TenantSettings, https_url, is_file_name};
use url::Url;

use crate::contract::jwt::normalize_issuer;

/// The audience T3 Code's own web, desktop and mobile apps ask Clerk for.
const T3_CODE_AUDIENCE: &str = "t3-code-relay";

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct T3Settings {
    /// Origins of web apps that may sign people in here.  Loopback ones need
    /// not be listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub web_origins: Vec<String>,
    /// The web app that T3 Code's own links are sent on to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_app_url: Option<String>,
    /// Also accept the tokens of a Clerk application, which is what T3
    /// Code's apps have when nothing in them is changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clerk: Option<ClerkSettings>,
    /// Where alerts go that a machine encrypted for a phone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_push: Option<SealedPushSettings>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealedPushSettings {
    /// The origin of the T3 Connect server that can push to T3 Code's app: the
    /// one the app was built with.
    pub gateway: String,
    /// PEM in the secrets directory, trusted in place of the public CAs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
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

fn default_audience() -> String {
    T3_CODE_AUDIENCE.to_owned()
}

impl T3Settings {
    pub(crate) fn normalize(&mut self, tenant: &TenantSettings) -> Result<(), String> {
        for origin in &mut self.web_origins {
            *origin = web_origin(origin)?;
        }
        if let Some(url) = &mut self.web_app_url {
            *url = web_origin(url)?;
        }
        if let Some(sealed_push) = &mut self.sealed_push {
            sealed_push.normalize()?;
        }
        if let Some(clerk) = &mut self.clerk {
            clerk.normalize()?;
            let by_address = clerk.secret_key_file.is_some() && tenant.access.by_address();
            if !clerk.any_user && clerk.users.is_empty() && !by_address {
                return Err("[adapter.clerk] lets nobody in: set users or any_user, or secret_key_file together with access.emails".into());
            }
        } else if tenant.provider.is_none() && tenant.passkeys.is_none() {
            return Err("a tenant needs [passkeys], a [provider] or [adapter.clerk]".into());
        }
        Ok(())
    }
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
        || value.trim_end_matches('/').to_ascii_lowercase() != origin
    {
        return Err(refused());
    }
    Ok(origin)
}

impl SealedPushSettings {
    fn normalize(&mut self) -> Result<(), String> {
        let what = "adapter.sealed_push.gateway";
        let origin = https_url(&self.gateway, what)?
            .origin()
            .ascii_serialization();
        if self.gateway.trim_end_matches('/').to_ascii_lowercase() != origin {
            return Err(format!("{what} must be an https origin, without a path"));
        }
        self.gateway = origin;
        if self
            .ca_file
            .as_deref()
            .is_some_and(|file| !is_file_name(file))
        {
            return Err(
                "adapter.sealed_push.ca_file must be the name of a file in the secrets directory"
                    .into(),
            );
        }
        Ok(())
    }
}

impl ClerkSettings {
    fn normalize(&mut self) -> Result<(), String> {
        self.issuer = normalize_issuer(&self.issuer);
        https_url(&self.issuer, "adapter.clerk.issuer")?;
        if let Some(url) = &self.jwks_uri {
            https_url(url, "adapter.clerk.jwks_uri")?;
        }
        if self.audience.is_empty() {
            return Err("adapter.clerk.audience must not be empty".into());
        }
        for (what, file) in [
            ("secret_key_file", &self.secret_key_file),
            ("ca_file", &self.ca_file),
        ] {
            if file.as_deref().is_some_and(|file| !is_file_name(file)) {
                return Err(format!(
                    "adapter.clerk.{what} must be the name of a file in the secrets directory"
                ));
            }
        }
        Ok(())
    }

    pub fn jwks_uri(&self) -> String {
        self.jwks_uri
            .clone()
            .unwrap_or_else(|| format!("{}/.well-known/jwks.json", self.issuer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(tenant: &str, table: &str) -> Result<T3Settings, String> {
        let tenant = TenantSettings::parse(&format!(
            "label = \"home\"\nname = \"Home\"\n{tenant}\n[adapter]\nkind = \"t3-connect\"\n"
        ))?;
        let mut settings: T3Settings = toml::from_str(table).map_err(|error| error.to_string())?;
        settings.normalize(&tenant)?;
        Ok(settings)
    }

    const CLERK: &str = "[clerk]\nissuer = \"https://clerk.example.test/\"\n";

    #[test]
    fn a_tenant_may_have_only_clerk_when_clerk_lets_someone_in() {
        assert!(read("", "").is_err(), "nowhere to sign in");
        assert!(read("", CLERK).is_err(), "nobody is let in");
        let users = format!("{CLERK}users = [\"user_1\"]\n");
        let clerk = read("", &users).unwrap().clerk.unwrap();
        assert_eq!(clerk.issuer, "https://clerk.example.test");
        assert_eq!(clerk.audience, T3_CODE_AUDIENCE);
        // Addresses are known only through Clerk's API.
        let access = "[access]\nemails = [\"ann@example.test\"]";
        assert!(read(access, CLERK).is_err());
        assert!(read(access, &format!("{CLERK}secret_key_file = \"key\"\n")).is_ok());
        assert!(read(access, &format!("{CLERK}secret_key_file = \"../key\"\n")).is_err());
    }

    #[test]
    fn a_push_gateway_is_an_https_origin() {
        let with = |gateway: &str| {
            let users = format!("{CLERK}users = [\"user_1\"]\n");
            read(
                "",
                &format!("{users}[sealed_push]\ngateway = \"{gateway}\"\n"),
            )
        };
        // As T3 Code spells the address it compares this with.
        let settings = with("https://Push.example.test/").unwrap();
        assert_eq!(
            settings.sealed_push.unwrap().gateway,
            "https://push.example.test"
        );
        for refused in [
            "http://push.example.test",
            "https://push.example.test/path",
            "https://push.example.test?a=b",
            "https://me@push.example.test",
            "push.example.test",
        ] {
            assert!(with(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_web_app_is_an_https_origin() {
        let users = format!("{CLERK}users = [\"user_1\"]\n");
        let with = |origin: &str| read("", &format!("web_origins = [\"{origin}\"]\n{users}"));
        assert_eq!(
            with("https://App.example.test/").unwrap().web_origins,
            ["https://app.example.test"]
        );
        assert!(with("http://localhost:3000").is_ok());
        for bad in [
            "http://app.example.test",
            "https://app.example.test/x",
            "https://app.example.test?x",
            "app",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }
}
