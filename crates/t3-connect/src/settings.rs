//! `[adapter]` with `kind = "t3-connect"` in a tenant's file.

use serde::{Deserialize, Serialize};
use tunnel_public::settings::{https_url, is_file_name};
use url::Url;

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

impl T3Settings {
    pub(crate) fn normalize(&mut self) -> Result<(), String> {
        for origin in &mut self.web_origins {
            *origin = web_origin(origin)?;
        }
        if let Some(url) = &mut self.web_app_url {
            *url = web_origin(url)?;
        }
        if let Some(sealed_push) = &mut self.sealed_push {
            sealed_push.normalize()?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn read(table: &str) -> Result<T3Settings, String> {
        let mut settings: T3Settings = toml::from_str(table).map_err(|error| error.to_string())?;
        settings.normalize()?;
        Ok(settings)
    }

    #[test]
    fn a_push_gateway_is_an_https_origin() {
        let with = |gateway: &str| read(&format!("[sealed_push]\ngateway = \"{gateway}\"\n"));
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
        let with = |origin: &str| read(&format!("web_origins = [\"{origin}\"]\n"));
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
