//! What this program adds to the relay it starts: the edge of the public
//! addresses, and the metrics of those addresses and of T3 Connect.
//!
//! Both are compiled in by feature, not chosen by a configuration: a relay
//! without a `[public]` table still owns devices that the edge of another
//! relay calls, and reports what it counted.

use std::sync::Arc;

use crate::{RelayExtension, RelayOptions};
use tunnel_relay_engine::MetricsText;

/// Every start of this crate calls this, preserving a host extension alongside
/// the product's shared-user and metrics behaviour.
pub(crate) fn attach(options: &mut RelayOptions) {
    options.extension = with_product(Arc::clone(&options.extension));
}

fn with_product(host: Arc<dyn RelayExtension>) -> Arc<dyn RelayExtension> {
    Arc::new(CombinedExtension {
        host,
        product: Arc::new(ProductExtension),
    })
}

struct CombinedExtension {
    host: Arc<dyn RelayExtension>,
    product: Arc<dyn RelayExtension>,
}

impl RelayExtension for CombinedExtension {
    fn is_shared_user(&self, consumer: &tunnel_catalog::AuthenticatedConsumer) -> bool {
        self.host.is_shared_user(consumer) || self.product.is_shared_user(consumer)
    }

    fn write_metrics(&self, out: &mut MetricsText) {
        self.host.write_metrics(out);
        self.product.write_metrics(out);
    }

    fn write_closing_metrics(&self, out: &mut MetricsText) {
        self.host.write_closing_metrics(out);
        self.product.write_closing_metrics(out);
    }
}

struct ProductExtension;

impl RelayExtension for ProductExtension {
    #[cfg(feature = "public")]
    fn is_shared_user(&self, consumer: &tunnel_catalog::AuthenticatedConsumer) -> bool {
        consumer.principal_id == tunnel_public::edge_user(consumer.tenant_id)
    }

    #[cfg(feature = "public")]
    fn write_metrics(&self, out: &mut MetricsText) {
        write_public(
            out,
            &tunnel_public::edge::outcomes(),
            &tunnel_public::refusals::counts(),
            &tunnel_public::managed::outcomes(),
        );
    }

    #[cfg(feature = "t3-connect")]
    fn write_closing_metrics(&self, out: &mut MetricsText) {
        write_sealed_push(out, &t3_connect::sealed_push_metrics());
    }
}

/// Counters of the public addresses, all tenants together: `edge` and
/// `managed` by outcome, `refusals` by step and reason.  An empty list leaves
/// its family out.
#[cfg(feature = "public")]
fn write_public(
    out: &mut MetricsText,
    edge: &[(&'static str, u64)],
    refusals: &[(&'static str, &'static str, u64)],
    managed: &[(&'static str, u64)],
) {
    if !edge.is_empty() {
        out.family(
            "tunnel_relay_public_edge_total",
            "counter",
            "Requests to public addresses that the relay answered itself, by the agent-uplink-error it gave, or sent to the service again (process-wide).",
        );
        for (outcome, count) in edge {
            out.sample(
                "tunnel_relay_public_edge_total",
                &[("outcome", outcome)],
                *count,
            );
        }
    }

    if !refusals.is_empty() {
        out.family(
            "tunnel_relay_public_refusals_total",
            "counter",
            "Refused steps of signing in and joining at public tenants, by fixed step and reason (process-wide).",
        );
        for (step, reason, count) in refusals {
            out.sample(
                "tunnel_relay_public_refusals_total",
                &[("step", step), ("reason", reason)],
                *count,
            );
        }
    }

    if !managed.is_empty() {
        out.family(
            "tunnel_relay_public_managed_devices_total",
            "counter",
            "Managed device checks of public tenants by fixed outcome (process-wide).",
        );
        for (outcome, count) in managed {
            out.sample(
                "tunnel_relay_public_managed_devices_total",
                &[("outcome", outcome)],
                *count,
            );
        }
    }
}

/// Encrypted alerts that T3 Connect passed on (task row T3C-23), for all
/// tenants together.  Every label is a fixed word or a bucket's bound.
#[cfg(feature = "t3-connect")]
fn write_sealed_push(out: &mut MetricsText, metrics: &t3_connect::SealedPushMetrics) {
    const OUTCOMES: &str = "tunnel_relay_t3_connect_sealed_push_total";
    out.family(
        OUTCOMES,
        "counter",
        "Encrypted phone alerts from linked machines, by what became of them.",
    );
    for (outcome, count) in &metrics.outcomes {
        out.sample(OUTCOMES, &[("outcome", outcome)], *count);
    }
    out.family(
        "tunnel_relay_t3_connect_push_gateway_milliseconds",
        "histogram",
        "How long push gateways took to answer.",
    );
    for (bound, count) in &metrics.gateway_calls {
        out.sample(
            "tunnel_relay_t3_connect_push_gateway_milliseconds_bucket",
            &[("le", bound)],
            *count,
        );
    }
    out.sample(
        "tunnel_relay_t3_connect_push_gateway_milliseconds_sum",
        &[],
        metrics.gateway_milliseconds,
    );
    out.sample(
        "tunnel_relay_t3_connect_push_gateway_milliseconds_count",
        &[],
        metrics.gateway_calls.last().map_or(0, |(_, count)| *count),
    );
}

#[cfg(all(test, feature = "public"))]
mod tests {
    use super::*;

    #[test]
    fn public_addresses_are_counted_by_fixed_words() {
        let mut out = MetricsText::default();
        write_public(
            &mut out,
            &[("service_unreachable", 2), ("sent_again", 9)],
            &[("sign_in", "not_let_in", 3), ("join", "no_address", 4)],
            &[("enrolled", 3), ("token_used", 1)],
        );
        let samples: Vec<_> = out
            .as_str()
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(
            samples,
            [
                "tunnel_relay_public_edge_total{outcome=\"service_unreachable\"} 2",
                "tunnel_relay_public_edge_total{outcome=\"sent_again\"} 9",
                "tunnel_relay_public_refusals_total{step=\"sign_in\",reason=\"not_let_in\"} 3",
                "tunnel_relay_public_refusals_total{step=\"join\",reason=\"no_address\"} 4",
                "tunnel_relay_public_managed_devices_total{outcome=\"enrolled\"} 3",
                "tunnel_relay_public_managed_devices_total{outcome=\"token_used\"} 1",
            ]
        );
        let mut out = MetricsText::default();
        write_public(&mut out, &[], &[], &[]);
        assert_eq!(out.as_str(), "");
    }

    #[cfg(feature = "t3-connect")]
    #[test]
    fn encrypted_alerts_are_counted_by_outcome_and_timed() {
        let mut out = MetricsText::default();
        write_sealed_push(
            &mut out,
            &t3_connect::SealedPushMetrics {
                outcomes: vec![("delivered", 5), ("gateway_unavailable", 1)],
                gateway_calls: vec![("50", 4), ("+Inf", 6)],
                gateway_milliseconds: 9_000,
            },
        );
        let samples: Vec<_> = out
            .as_str()
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        assert_eq!(
            samples,
            [
                "tunnel_relay_t3_connect_sealed_push_total{outcome=\"delivered\"} 5",
                "tunnel_relay_t3_connect_sealed_push_total{outcome=\"gateway_unavailable\"} 1",
                "tunnel_relay_t3_connect_push_gateway_milliseconds_bucket{le=\"50\"} 4",
                "tunnel_relay_t3_connect_push_gateway_milliseconds_bucket{le=\"+Inf\"} 6",
                "tunnel_relay_t3_connect_push_gateway_milliseconds_sum 9000",
                "tunnel_relay_t3_connect_push_gateway_milliseconds_count 6",
            ]
        );
    }
}

#[cfg(test)]
mod host_extension_tests {
    use super::*;
    use crate::MetricsText;

    struct HostExtension;

    impl RelayExtension for HostExtension {
        fn is_shared_user(&self, _consumer: &tunnel_catalog::AuthenticatedConsumer) -> bool {
            true
        }

        fn write_metrics(&self, out: &mut MetricsText) {
            out.family("host_extension_total", "counter", "Host extension calls.");
            out.sample("host_extension_total", &[], 1);
        }

        fn write_closing_metrics(&self, out: &mut MetricsText) {
            out.family(
                "host_extension_closing_total",
                "counter",
                "Host extension shutdown calls.",
            );
            out.sample("host_extension_closing_total", &[], 1);
        }
    }

    #[test]
    fn product_attachment_preserves_host_metrics() {
        let extension = with_product(Arc::new(HostExtension));
        let consumer = tunnel_catalog::AuthenticatedConsumer {
            tenant_id: uuid::Uuid::from_u128(1),
            principal_id: uuid::Uuid::from_u128(2),
        };
        assert!(extension.is_shared_user(&consumer));

        let mut metrics = MetricsText::default();
        extension.write_metrics(&mut metrics);
        assert!(metrics.as_str().contains("host_extension_total 1"));

        let mut closing = MetricsText::default();
        extension.write_closing_metrics(&mut closing);
        assert!(closing.as_str().contains("host_extension_closing_total 1"));
    }
}
