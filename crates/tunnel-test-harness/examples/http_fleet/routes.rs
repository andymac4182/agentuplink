//! Verify every registered route using the same Redis reads as the relay.
//! No HTTP is dispatched. An offline fixture can check the index and grants
//! without opening a socket for every registration.

use std::{collections::BTreeSet, time::Instant};

use chrono::Utc;
use futures_util::stream::{self, StreamExt, TryStreamExt};
use serde_json::{Value, json};
use tunnel_catalog::{AuthenticatedConsumer, Catalog, DeviceSummary, RedisCatalog};
use tunnel_relay::{HTTP_FORWARD_OPERATION, HTTP_FORWARD_SERVICE_TYPE};
use uuid::Uuid;

use super::{Config, WorkerFailure, provision::HTTP_FORWARD_PROFILE};

const READ_CONCURRENCY: usize = 16;
const INVALID_ROUTE: &str = "fleet catalog route verification failed";

pub(super) struct RoutePlan {
    devices: Vec<(Uuid, Option<Uuid>)>,
    pairs: Vec<(Uuid, [Uuid; 2])>,
}

impl RoutePlan {
    // Derive the expected entries from the generated IDs, before reading
    // anything back. An SDK block has independent exits in slots 0 and 3.
    pub(super) fn new(
        cli: [Uuid; 2],
        primary: Uuid,
        ids: &[Uuid],
        groups: &[Option<Uuid>],
    ) -> Result<Self, &'static str> {
        if ids.len() != groups.len() {
            return Err(INVALID_ROUTE);
        }
        let mut devices = Vec::with_capacity(ids.len() + 2);
        devices.extend(cli.map(|id| (id, Some(primary))));
        let mut pairs = vec![(primary, cli)];
        let mut seen_groups = BTreeSet::from([primary]);
        for (block, labels) in ids.chunks(4).zip(groups.chunks(4)) {
            let group = if block.len() >= 3 {
                let group = labels[1].ok_or(INVALID_ROUTE)?;
                if !seen_groups.insert(group) {
                    return Err(INVALID_ROUTE);
                }
                pairs.push((group, [block[1], block[2]]));
                Some(group)
            } else {
                None
            };
            if labels != &[None, group, group, None][..block.len()] {
                return Err(INVALID_ROUTE);
            }
            devices.extend(block.iter().copied().zip(labels.iter().copied()));
        }
        if devices
            .iter()
            .map(|(id, _)| id)
            .collect::<BTreeSet<_>>()
            .len()
            != devices.len()
        {
            return Err(INVALID_ROUTE);
        }
        Ok(Self { devices, pairs })
    }

    pub(super) async fn verify(
        self,
        catalog: &RedisCatalog,
        config: &Config,
    ) -> Result<Value, WorkerFailure> {
        let start = Instant::now();
        let caller = &AuthenticatedConsumer {
            tenant_id: config.tenant_id,
            principal_id: config.user_id,
        };
        let service = config.service_id;
        let devices = self.devices.len();
        let groups = self.pairs.len();
        stream::iter(self.devices)
            .map(Ok)
            .try_for_each_concurrent(READ_CONCURRENCY, |(id, group)| async move {
                let (device, grant) = catalog
                    .visible_device_and_grant(caller, id, service, Utc::now())
                    .await
                    .map_err(|e| WorkerFailure::catalog(INVALID_ROUTE, &e))?;
                if !device.is_some_and(|d| matches_device(&d, config, id, group))
                    || !grant.is_some_and(|g| {
                        g.permits(caller, id, service, HTTP_FORWARD_OPERATION, Utc::now())
                    })
                {
                    return Err(WorkerFailure::from(INVALID_ROUTE));
                }
                Ok(())
            })
            .await?;
        stream::iter(self.pairs)
            .map(Ok)
            .try_for_each_concurrent(READ_CONCURRENCY, |(group, ids)| async move {
                let members = catalog
                    .exit_group_candidates(caller, service, group, Utc::now())
                    .await
                    .map_err(|e| WorkerFailure::catalog(INVALID_ROUTE, &e))?;
                if !matches_pair(&members, config, group, ids) {
                    return Err(WorkerFailure::from(INVALID_ROUTE));
                }
                Ok(())
            })
            .await?;
        Ok(json!({
            "devices": devices,
            "groups": groups,
            "members": 2 * groups,
            "elapsedMs": start.elapsed().as_millis()
        }))
    }
}

fn matches_device(d: &DeviceSummary, config: &Config, id: Uuid, group: Option<Uuid>) -> bool {
    if !d.active || d.tenant_id != config.tenant_id || d.device_id != id {
        return false;
    }
    let mut services = d
        .services
        .iter()
        .filter(|s| s.service_id == config.service_id);
    let Some(service) = services.next() else {
        return false;
    };
    let capabilities = &service.capabilities;
    services.next().is_none()
        && service.tenant_id == config.tenant_id
        && service.device_id == id
        && service.active
        && service.service_type == HTTP_FORWARD_SERVICE_TYPE
        && capabilities["http_forward_profile"] == HTTP_FORWARD_PROFILE
        && capabilities["operations"]
            .as_array()
            .is_some_and(|ops| ops.iter().any(|op| op == HTTP_FORWARD_OPERATION))
        && match (group, capabilities.get("exit_node_group_id")) {
            (None, None) => true,
            (Some(expected), Some(actual)) => actual == &expected.to_string(),
            _ => false,
        }
}

fn matches_pair(members: &[DeviceSummary], config: &Config, group: Uuid, ids: [Uuid; 2]) -> bool {
    members.len() == 2
        && ids.into_iter().all(|id| {
            members
                .iter()
                .any(|d| matches_device(d, config, id, Some(group)))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_catalog::ServiceRecord;

    fn member(config: &Config, id: Uuid) -> DeviceSummary {
        DeviceSummary {
            tenant_id: config.tenant_id,
            device_id: id,
            owner_user_id: Uuid::new_v4(),
            display_name: String::new(),
            active: true,
            last_seen_at: None,
            services: vec![ServiceRecord {
                tenant_id: config.tenant_id,
                device_id: id,
                service_id: config.service_id,
                service_type: HTTP_FORWARD_SERVICE_TYPE.into(),
                display_name: String::new(),
                capabilities: json!({
                    "http_forward_profile": HTTP_FORWARD_PROFILE,
                    "operations": [HTTP_FORWARD_OPERATION],
                    "exit_node_group_id": config.group_id,
                }),
                version: 1,
                active: true,
            }],
            grant_revision: 1,
        }
    }

    #[test]
    fn include_online_and_offline_ids_and_only_complete_pairs() {
        let config = Config::for_test();
        let pair = [Uuid::new_v4(), Uuid::new_v4()];
        let ids = config.probe_ids;
        let group = config.probe_group;
        for n in 1..=4 {
            let label = (n >= 3).then_some(group);
            let labels = [None, label, label, None];
            let plan = RoutePlan::new(pair, config.group_id, &ids[..n], &labels[..n]).unwrap();
            assert_eq!(plan.devices.len(), n + 2);
            assert_eq!(plan.pairs[0], (config.group_id, pair));
            assert_eq!(plan.pairs.len(), 1 + usize::from(n >= 3));
            if n >= 3 {
                assert_eq!(plan.pairs[1], (group, [ids[1], ids[2]]));
            }
        }
        for labels in [
            [None, Some(group), None, None],
            [None, Some(config.group_id), Some(config.group_id), None],
            [Some(group), Some(group), Some(group), None],
        ] {
            assert!(RoutePlan::new(pair, config.group_id, &ids, &labels).is_err());
        }
        assert!(RoutePlan::new(pair, config.group_id, &pair, &[None, None]).is_err());
    }

    #[test]
    fn require_both_expected_devices_regardless_of_order() {
        let config = Config::for_test();
        let [a, b, c, _] = config.probe_ids.map(|id| member(&config, id));
        let check = |members: &[DeviceSummary]| {
            matches_pair(
                members,
                &config,
                config.group_id,
                [a.device_id, b.device_id],
            )
        };
        assert!(check(&[b.clone(), a.clone()]));
        assert!(!check(std::slice::from_ref(&a)));
        assert!(!check(&[a.clone(), a.clone()]));
        assert!(!check(&[a.clone(), c.clone()]));
        assert!(!check(&[a.clone(), b.clone(), c]));
        let mut other = b.clone();
        other.tenant_id = Uuid::new_v4();
        assert!(!check(&[a.clone(), other]));
        let mut other = b.clone();
        other.services[0].device_id = a.device_id;
        assert!(!check(&[a.clone(), other]));
        let mut other = b.clone();
        other.services[0].capabilities["exit_node_group_id"] = json!(config.probe_group);
        assert!(!check(&[a.clone(), other]));
    }

    #[test]
    fn independent_route_requires_an_active_ungrouped_http_export() {
        let config = Config::for_test();
        let id = config.probe_ids[0];
        let mut d = member(&config, id);
        let valid = |d: &DeviceSummary| matches_device(d, &config, id, None);
        assert!(!valid(&d));
        d.services[0].capabilities["exit_node_group_id"] = Value::Null;
        assert!(!valid(&d));
        d.services[0]
            .capabilities
            .as_object_mut()
            .unwrap()
            .remove("exit_node_group_id");
        assert!(valid(&d));
        let mut wrong = d.clone();
        wrong.services[0].active = false;
        assert!(!valid(&wrong));
        let mut wrong = d.clone();
        wrong.services[0].capabilities["operations"] = json!([]);
        assert!(!valid(&wrong));
        let mut wrong = d.clone();
        wrong.services[0].capabilities["http_forward_profile"] = json!("another");
        assert!(!valid(&wrong));
        d.services.push(d.services[0].clone());
        assert!(!valid(&d));
    }
}
