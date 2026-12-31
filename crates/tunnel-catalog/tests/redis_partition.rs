//! Opt-in TLS integration with a disposable, caller-routed Redis Cluster.
//! The fixture chooses a fresh test namespace and supplies its primary and
//! a different primary. A standalone Redis instance cannot pass this test.
use tunnel_catalog::{Catalog, CatalogFixture, RedisCatalog, RedisTlsOptions, TenantRecord};
use uuid::Uuid;

#[tokio::test]
#[ignore = "requires two distinct TLS primaries in a disposable cluster"]
async fn partition_activation_and_reconnect_stay_on_the_chosen_slot() {
    let primary = std::env::var("TEST_PARTITION_PRIMARY").unwrap();
    let other = std::env::var("TEST_PARTITION_OTHER_PRIMARY").unwrap();
    let namespace = std::env::var("TEST_PARTITION_NAMESPACE").unwrap();
    assert!(namespace.starts_with("test-"));
    let tls = RedisTlsOptions::with_root_cert_pem(
        std::fs::read(std::env::var("TEST_PARTITION_CA").unwrap()).unwrap(),
    );
    let open = |url, incarnation| {
        RedisCatalog::reconnect_partition(url, &namespace, incarnation, tls.clone())
    };
    let catalog = RedisCatalog::connect_partition_for_first_activation(
        &primary,
        &namespace,
        "first",
        tls.clone(),
    )
    .await
    .unwrap();
    assert!(open(&primary, "first").await.is_err());
    catalog
        .activate_first_deployment_incarnation()
        .await
        .unwrap();
    catalog
        .seed_fixture(&CatalogFixture {
            tenants: vec![TenantRecord {
                tenant_id: Uuid::new_v4(),
                display_name: "partition test".into(),
                active: true,
            }],
            ..CatalogFixture::default()
        })
        .await
        .unwrap();
    assert!(open(&other, "first").await.is_err());
    assert!(open(&primary, "wrong").await.is_err());
    let recovery =
        RedisCatalog::connect_partition_for_recovery(&primary, &namespace, "next", tls.clone())
            .await
            .unwrap();
    assert!(
        recovery
            .activate_first_deployment_incarnation()
            .await
            .is_err()
    );
    let reconnected = open(&primary, "first").await.unwrap();
    reconnected.cleanup_fixture_namespace().await.unwrap();
}
