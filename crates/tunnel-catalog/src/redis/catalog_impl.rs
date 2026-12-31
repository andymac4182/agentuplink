//! [`Catalog`] trait implementation for [`RedisCatalog`].

use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::RedisCatalog;
use crate::{
    AttachmentTicket, AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest,
    AuthenticatedConsumer, Catalog, CatalogError, CatalogFixture, ConsumedAttachmentTicket,
    DeviceChallengeSnapshot, DeviceIdentity, DeviceListFilter, DeviceQuery, DeviceStanding,
    DeviceSummary, GrantSnapshot, GrantSpec, OwnerClaim, OwnerClaimRequest, OwnerToken,
    SignedMembershipRecord,
};

#[async_trait]
impl Catalog for RedisCatalog {
    fn redis_peer_registry(self: std::sync::Arc<Self>) -> Option<std::sync::Arc<RedisCatalog>> {
        Some(self)
    }

    async fn resolve_device(
        &self,
        spki_fingerprint: &str,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>, CatalogError> {
        self.resolve_device_op(spki_fingerprint, at).await
    }

    async fn resolve_consumer(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
    ) -> Result<Option<AuthenticatedConsumer>, CatalogError> {
        self.resolve_consumer_op(issuer, subject, tenant_id).await
    }

    async fn authorize(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Option<GrantSnapshot>, CatalogError> {
        self.authorize_op(principal, device_id, service_id, read_started_at, at)
            .await
    }

    async fn resolve_consumer_for_service(
        &self,
        issuer: &str,
        subject: &str,
        tenant_id: Option<Uuid>,
        query: crate::ServiceQuery<'_>,
        read_started_at: DateTime<Utc>,
    ) -> Result<Option<(AuthenticatedConsumer, Option<crate::ServiceRead>)>, CatalogError> {
        self.resolve_consumer_for_service_op(issuer, subject, tenant_id, query, read_started_at)
            .await
    }

    async fn authorized_owner(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        operation: &str,
        read_started_at: DateTime<Utc>,
    ) -> Result<Option<(GrantSnapshot, Option<OwnerClaim>)>, CatalogError> {
        self.authorized_owner_op(principal, device_id, service_id, operation, read_started_at)
            .await
    }

    async fn authorize_device_challenge(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        spki_fingerprint: &str,
        read_started_at: DateTime<Utc>,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceChallengeSnapshot>, CatalogError> {
        self.authorize_device_challenge_op(
            principal,
            device_id,
            service_id,
            spki_fingerprint,
            read_started_at,
            at,
        )
        .await
    }

    async fn list_devices_filtered(
        &self,
        principal: &AuthenticatedConsumer,
        filter: &DeviceListFilter,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        self.list_devices_filtered_op(principal, filter, at).await
    }

    async fn exit_group_candidates(
        &self,
        principal: &AuthenticatedConsumer,
        service_id: Uuid,
        group_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>, CatalogError> {
        self.exit_group_candidates_op(principal, service_id, group_id, at)
            .await
    }

    async fn visible_device(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<DeviceSummary>, CatalogError> {
        self.visible_device_op(principal, device_id, at).await
    }

    async fn visible_device_and_grant(
        &self,
        principal: &AuthenticatedConsumer,
        device_id: Uuid,
        service_id: Uuid,
        read_started_at: DateTime<Utc>,
    ) -> Result<(Option<DeviceSummary>, Option<GrantSnapshot>), CatalogError> {
        self.visible_device_and_grant_op(principal, device_id, service_id, read_started_at)
            .await
    }

    async fn upsert_grant(&self, spec: &GrantSpec) -> Result<GrantSnapshot, CatalogError> {
        self.upsert_grant_op(spec).await
    }

    async fn revoke_grant(
        &self,
        tenant_id: Uuid,
        principal_id: Uuid,
        device_id: Uuid,
        service_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.revoke_grant_op(tenant_id, principal_id, device_id, service_id, at)
            .await
    }

    async fn revoke_device(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.revoke_device_op(tenant_id, device_id, at).await
    }

    async fn revoke_credential(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        credential_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<u64, CatalogError> {
        self.revoke_credential_op(tenant_id, device_id, credential_id, at)
            .await
    }

    async fn seed_fixture(&self, fixture: &CatalogFixture) -> Result<(), CatalogError> {
        self.seed_fixture_op(fixture).await
    }

    async fn claim_owner(&self, request: &OwnerClaimRequest) -> Result<OwnerClaim, CatalogError> {
        self.claim_owner_op(request).await
    }

    async fn renew_owner(
        &self,
        token: &OwnerToken,
        lease_expires_at: DateTime<Utc>,
    ) -> Result<bool, CatalogError> {
        self.renew_owner_op(token, lease_expires_at).await
    }

    async fn release_owner(&self, token: &OwnerToken) -> Result<bool, CatalogError> {
        self.release_owner_op(token).await
    }

    async fn current_owner(
        &self,
        tenant_id: Uuid,
        device_id: Uuid,
        at: DateTime<Utc>,
    ) -> Result<Option<OwnerClaim>, CatalogError> {
        self.current_owner_op(tenant_id, device_id, at).await
    }

    async fn device_standings(
        &self,
        devices: &[DeviceQuery],
        at: DateTime<Utc>,
    ) -> Result<Vec<Result<DeviceStanding, CatalogError>>, CatalogError> {
        self.read_device_standings(devices, at).await
    }

    async fn device_standing(
        &self,
        device: &DeviceQuery,
        at: DateTime<Utc>,
    ) -> Result<DeviceStanding, CatalogError> {
        self.read_device_standing(device, at).await
    }

    async fn issue_attachment_ticket(
        &self,
        request: &AttachmentTicketIssueRequest,
    ) -> Result<AttachmentTicket, CatalogError> {
        self.issue_attachment_ticket_op(request).await
    }

    async fn consume_attachment_ticket(
        &self,
        request: &AttachmentTicketConsumeRequest,
    ) -> Result<ConsumedAttachmentTicket, CatalogError> {
        self.consume_attachment_ticket_op(request).await
    }

    async fn read_signed_membership(&self) -> Result<Option<SignedMembershipRecord>, CatalogError> {
        Ok(self
            .read_signed_membership_directory()
            .await?
            .into_iter()
            .next())
    }

    async fn read_signed_memberships(&self) -> Result<Vec<SignedMembershipRecord>, CatalogError> {
        self.read_signed_membership_directory().await
    }

    async fn check_authority(&self) -> Result<(), CatalogError> {
        self.check_authority_op().await
    }

    async fn establish_node_fence(
        &self,
        boot: &crate::RelayBeacon,
        ttl: Duration,
    ) -> Result<(), CatalogError> {
        self.establish_node_fence_op(boot, ttl).await
    }

    async fn refresh_node_fence(
        &self,
        boot: &crate::RelayBeacon,
        ttl: Duration,
    ) -> Result<crate::NodeFenceState, CatalogError> {
        self.refresh_node_fence_op(boot, ttl).await
    }

    async fn refresh_relay_beacon(
        &self,
        beacon: &crate::RelayBeacon,
        ttl: Duration,
    ) -> Result<(), CatalogError> {
        self.refresh_relay_beacon_op(beacon, ttl).await
    }

    async fn read_relay_beacon(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<Option<String>, CatalogError> {
        self.read_relay_beacon_op(deployment_incarnation, node_id)
            .await
    }

    async fn read_node_fence(
        &self,
        boot: &crate::RelayBeacon,
    ) -> Result<crate::NodeFenceState, CatalogError> {
        self.read_node_fence_op(boot).await
    }

    async fn clear_node_fence(&self, boot: &crate::RelayBeacon) -> Result<bool, CatalogError> {
        self.clear_node_fence_op(boot).await
    }

    async fn clear_relay_beacon(&self, beacon: &crate::RelayBeacon) -> Result<bool, CatalogError> {
        self.clear_relay_beacon_op(beacon).await
    }

    async fn publish_relay_departure(
        &self,
        beacon: &crate::RelayBeacon,
        ttl: Duration,
    ) -> Result<(), CatalogError> {
        self.publish_relay_departure_op(beacon, ttl).await
    }

    async fn clear_relay_departure(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<bool, CatalogError> {
        self.clear_relay_departure_op(deployment_incarnation, node_id)
            .await
    }

    async fn read_relay_presence(
        &self,
        deployment_incarnation: &str,
        node_id: &str,
    ) -> Result<crate::RelayPresence, CatalogError> {
        self.read_relay_presence_op(deployment_incarnation, node_id)
            .await
    }

    async fn device_changes(
        &self,
        after: Option<&crate::DeviceChangeMark>,
    ) -> Result<Option<crate::DeviceChanges>, CatalogError> {
        self.read_device_changes(after).await
    }

    async fn authority_time(&self) -> Result<Option<DateTime<Utc>>, CatalogError> {
        self.authority_time_op().await
    }
}
