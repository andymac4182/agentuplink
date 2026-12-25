//! Which relays may serve T3 Connect.

use std::path::Path;

use tunnel_relay::ServeConfig;

const T3_CONNECT: &str = "\n[public]\ndomain = \"t3.example.test\"\nstate_dir = \"/state\"\n";

fn example(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(name);
    std::fs::read_to_string(path).expect("an example")
}

fn refusal(text: &str) -> String {
    ServeConfig::parse(text).expect_err("a refusal").to_string()
}

#[test]
fn a_relay_has_it_only_when_asked() {
    let relay = example("m1-relay.toml");
    let without = ServeConfig::parse(&relay).expect("the example");
    assert!(without.public.is_none() && without.has_own_listeners());
    let with = ServeConfig::parse(&(relay + T3_CONNECT)).expect("with T3 Connect");
    assert!(with.public.is_some() && with.has_own_listeners());
}

#[test]
fn a_clustered_relay_may_serve_it() {
    let config = example("m7-cluster-relay.toml") + T3_CONNECT;
    let config = ServeConfig::parse(&config).expect("with T3 Connect");
    assert!(config.public.is_some() && config.cluster.is_some());
}

#[test]
fn a_relay_may_serve_nothing_else() {
    let alone = example("public-relay.toml");
    let config = ServeConfig::parse(&alone).expect("the example");
    assert!(!config.has_own_listeners());
    // Its own listeners are there as a whole or not at all, and without them
    // there has to be something to serve.
    let half = format!("oidc_issuer = \"https://issuer.example.test\"\n{alone}");
    assert!(refusal(&half).contains("are required"));
    let (nothing, _) = alone.split_once("\n[public]\n").expect("the table");
    assert!(refusal(nothing).contains("are required"));
    for (setting, reason) in [
        ("device_masque = true", "device_masque"),
        (
            "[http_forward]\nprofiles = [\"http-proxy-v1\"]",
            "[http_forward]",
        ),
    ] {
        let text = format!("{setting}\n{alone}");
        let text = if setting.starts_with('[') {
            format!("{alone}\n{setting}")
        } else {
            text
        };
        assert!(refusal(&text).contains(reason), "{setting}");
    }
}

#[test]
fn what_it_cannot_be_combined_with_is_said_before_anything_starts() {
    let relay = example("m1-relay.toml");
    let embedded = format!("{relay}\n[embedded]\nrelay_hostnames = [\"relay.example.test\"]\n");
    assert!(refusal(&(embedded + T3_CONNECT)).contains("[embedded]"));
    let taken = ServeConfig::parse(&relay)
        .expect("the example")
        .consumer_bind;
    let same = format!("{relay}{T3_CONNECT}bind = \"{taken}\"\n");
    assert!(refusal(&same).contains("must differ"));
    let bad = format!("{relay}{}", T3_CONNECT.replace("t3.example.test", "T3"));
    assert!(refusal(&bad).contains("public.domain"));
    let never = format!("{relay}{T3_CONNECT}[public.http_forward]\nidle_timeout_seconds = 0\n");
    assert!(refusal(&never).contains("idle_timeout_seconds must be 1..=300"));
}
