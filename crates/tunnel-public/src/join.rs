//! A device asks for an address, and a person approves it.
//!
//! The device made its key before it asked and proves that it has it.  What
//! the person compares is the key's fingerprint, so what they approve is that
//! machine and not another that shows the same words.

use axum::{
    Json,
    response::{IntoResponse, Response},
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tunnel_catalog::{AddressAccess, PublicAddress};
use tunnel_connector::{DeviceRequest, JoinRequest, LoopbackOrigin};
use uuid::Uuid;

use crate::{
    adapter::{NativeEnrollmentAuthorization, NativeEnrollmentRequest},
    config::is_label,
    held,
    identity::AccessError,
    pages::escape,
    tenant::{Reserved, Tenant, Wanted},
};

/// A checked request.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Join {
    pub device: Uuid,
    pub name: String,
    pub fingerprint: String,
    origin: LoopbackOrigin,
    access: String,
    webhooks: String,
}

pub fn problem(text: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": text }))).into_response()
}

impl Join {
    pub fn check(request: JoinRequest) -> Result<Self, String> {
        let key = DeviceRequest::verify(request.device_id, &request.csr)
            .map_err(|_| "the certificate request is not signed with the device's key")?;
        if !PublicAddress::is_name(&request.name) || !is_label(&request.name) {
            return Err(format!(
                "a name is 1 to {} lower-case letters, digits and single hyphens",
                tunnel_catalog::MAX_ADDRESS_NAME
            ));
        }
        if AddressAccess::parse(&request.access).is_none() {
            return Err("access is owner, members or service".into());
        }
        let webhooks = request.webhooks.unwrap_or_default();
        if !webhooks.is_empty() && !held::is_prefix(&webhooks) {
            return Err(
                "webhooks is a plain path such as /hooks, below the root and without a final slash"
                    .into(),
            );
        }
        Ok(Self {
            device: request.device_id,
            name: request.name,
            fingerprint: key.fingerprint,
            origin: request.origin,
            access: request.access,
            webhooks,
        })
    }

    fn access(&self) -> AddressAccess {
        AddressAccess::parse(&self.access).unwrap_or(AddressAccess::Owner)
    }

    pub(crate) fn native_enrollment_request(&self) -> NativeEnrollmentRequest<'_> {
        NativeEnrollmentRequest {
            device: self.device,
            fingerprint: &self.fingerprint,
            name: &self.name,
            origin: self.origin,
            access: self.access(),
            webhooks: (!self.webhooks.is_empty()).then_some(self.webhooks.as_str()),
        }
    }

    pub(crate) fn matches_native_authorization(
        &self,
        authorization: &NativeEnrollmentAuthorization,
    ) -> bool {
        authorization.name == self.name
            && authorization.device == self.device
            && authorization.fingerprint == self.fingerprint
            && authorization.origin == self.origin
            && authorization.access == self.access()
            && authorization.webhooks.as_deref()
                == (!self.webhooks.is_empty()).then_some(self.webhooks.as_str())
    }

    /// The question to the person, as HTML.
    pub fn describe(&self, tenant: &Tenant, who: &str, user_code: &str) -> String {
        let server = escape(&tenant.settings.name);
        let config = &tenant.service.config;
        let label = config.address_label(&self.name, &tenant.settings.label);
        let host = escape(&config.origin(&label));
        let reach = match self.access() {
            AddressAccess::Owner => "Only you can open it, after signing in.".to_owned(),
            AddressAccess::Members => format!("Everyone who may sign in to {server} can open it."),
            AddressAccess::Service => {
                "<b>Anyone on the internet can open it.</b> The service has to sign people in \
                 itself."
                    .to_owned()
            }
        };
        let webhooks = if self.webhooks.is_empty() {
            String::new()
        } else {
            format!(
                "<p><b>Anyone can send to {}</b> there, for webhooks.</p>",
                escape(&self.webhooks)
            )
        };
        format!(
            "<p>Let a device join as <b>{who}</b> on {server}?</p>\
             <p>Its service at {} will be <b>{host}</b>. {reach}</p>{webhooks}\
             <p>Its terminal shows this code and this key:</p>\
             <p class=\"code\">{}</p><p class=\"key\">{}</p>\
             <p><small>If they differ, if someone sent you this code, or if you did not start \
             this, choose No.</small></p>",
            escape(&self.origin.url()),
            escape(user_code),
            escape(&self.fingerprint),
        )
    }

    /// Why the device cannot have its address, as far as that is known before
    /// it comes for it.
    pub async fn problem(
        &self,
        tenant: &Tenant,
        account: &str,
    ) -> Result<Option<String>, AccessError> {
        let catalog = tenant.tunnels.catalog();
        let found = catalog.public_address_named(tenant.id, &self.name).await?;
        let taken = found.is_some_and(|found| {
            found.generation == tenant.settings.key_generation
                && (found.account != account || found.device_id != self.device)
        });
        Ok(taken.then(|| self.taken()))
    }

    fn taken(&self) -> String {
        format!(
            "The name {} is in use. Choose another with --name.",
            self.name
        )
    }

    /// Give the device its address.  The inner error is for the person.
    pub async fn reserve(
        &self,
        tenant: &Tenant,
        account: &str,
    ) -> Result<Result<(), String>, AccessError> {
        let reserved = tenant
            .reserve(&Wanted {
                name: &self.name,
                account,
                origin: self.origin,
                access: self.access(),
                hold: &self.webhooks,
                device: Some(self.device),
            })
            .await?;
        Ok(match reserved {
            Reserved::Address(_) => Ok(()),
            Reserved::Taken => Err(self.taken()),
            Reserved::Limit => Err(format!(
                "Your account has {} addresses, which is the most it may have.",
                tenant.settings.max_tunnels_per_user
            )),
        })
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ML_DSA_65};

    use super::*;

    fn request(device: Uuid) -> JoinRequest {
        let key = KeyPair::generate_for(&PKCS_ML_DSA_65).unwrap();
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, format!("device/{device}"));
        JoinRequest {
            device_id: device,
            csr: params.serialize_request(&key).unwrap().pem().unwrap(),
            name: "laptop".into(),
            origin: LoopbackOrigin::new("127.0.0.1", 3000).unwrap(),
            access: "owner".into(),
            webhooks: None,
        }
    }

    #[test]
    fn a_request_is_checked_before_a_person_sees_it() {
        let good = request(Uuid::from_u128(1));
        assert!(Join::check(good.clone()).is_ok());
        let with = |change: fn(&mut JoinRequest)| {
            let mut request = good.clone();
            change(&mut request);
            Join::check(request)
        };
        assert!(with(|it| it.webhooks = Some("/hooks".into())).is_ok());
        // The key was shown for another device.
        assert!(with(|it| it.device_id = Uuid::from_u128(2)).is_err());
        assert!(with(|it| it.name = "a--b".into()).is_err());
        assert!(with(|it| it.name = "Laptop".into()).is_err());
        assert!(with(|it| it.access = "everyone".into()).is_err());
        assert!(with(|it| it.webhooks = Some("/".into())).is_err());
        assert!(with(|it| it.webhooks = Some("/hooks/../admin".into())).is_err());
    }

    #[test]
    fn native_authorization_must_cover_the_exact_device_and_exposure() {
        let join = Join::check(request(Uuid::from_u128(3))).unwrap();
        let authorization = NativeEnrollmentAuthorization {
            person: crate::Person {
                issuer: "https://issuer.example".into(),
                subject: "subject".into(),
                verified: Vec::new(),
                unverified: None,
                email: None,
                name: None,
                picture: None,
                seen_at: 1,
                signed_out_at: 0,
            },
            device: join.device,
            fingerprint: join.fingerprint.clone(),
            name: join.name.clone(),
            origin: join.origin,
            access: join.access(),
            webhooks: None,
        };
        assert!(join.matches_native_authorization(&authorization));
        let mut changed = authorization.clone();
        changed.access = AddressAccess::Service;
        assert!(!join.matches_native_authorization(&changed));
        changed = authorization.clone();
        changed.webhooks = Some("/hooks".into());
        assert!(!join.matches_native_authorization(&changed));
        changed = authorization;
        changed.device = Uuid::from_u128(4);
        assert!(!join.matches_native_authorization(&changed));
    }
}
