use super::{Probe, array, bulk, bulks};
use redis_transport::Value;

const KEY: &str = "vector-set:main";
const MEMBERS: [&str; 3] = ["alpha", "bravo", "charlie"];

pub(super) async fn check(p: &mut Probe<'_>) {
    for (member, values, expected) in [
        ("alpha", ["1", "0", "0"], [1.0, 0.0, 0.0]),
        ("bravo", ["0", "1", "0"], [0.0, 1.0, 0.0]),
        ("charlie", ["0", "0", "1"], [0.0, 0.0, 1.0]),
    ] {
        p.integer(
            &[
                "VADD", KEY, "VALUES", "3", values[0], values[1], values[2], member,
            ],
            1,
        )
        .await;
        assert_embedding(p, member, expected).await;
    }

    p.integer(&["VCARD", KEY], 3).await;
    p.integer(&["VDIM", KEY], 3).await;
    p.integer(&["VISMEMBER", KEY, "alpha"], 1).await;
    p.integer(&["VISMEMBER", KEY, "missing"], 0).await;

    bulks(
        p.run(&["VRANGE", KEY, "[alpha", "[charlie"]).await.value(),
        "VRANGE",
        &MEMBERS,
    );
    bulks(
        p.run(&["VRANGE", KEY, "(alpha", "[charlie", "1"])
            .await
            .value(),
        "VRANGE",
        &["bravo"],
    );

    let attributes = r#"{"axis":"alpha","ordinal":0}"#;
    p.integer(&["VSETATTR", KEY, "alpha", attributes], 1).await;
    p.bulk(&["VGETATTR", KEY, "alpha"], attributes).await;
    let info = p.run(&["VINFO", KEY]).await;
    super::expect::info_counters(
        info.value(),
        "VINFO",
        &[("vector-dim", 3), ("size", 3), ("attributes-count", 1)],
    );

    let random_reply = p.run(&["VRANDMEMBER", KEY, "3"]).await;
    let random = array(random_reply.value(), "VRANDMEMBER");
    assert_eq!(random.len(), MEMBERS.len(), "VRANDMEMBER count");
    let mut random_members = Vec::with_capacity(random.len());
    for member in random {
        let member = bulk(member, "VRANDMEMBER");
        assert_known_member(member, "VRANDMEMBER");
        random_members.push(member);
    }
    random_members.sort_unstable();
    random_members.dedup();
    assert_eq!(
        random_members.len(),
        MEMBERS.len(),
        "VRANDMEMBER uniqueness"
    );

    check_links(p).await;

    let similar_reply = p
        .run(&["VSIM", KEY, "ELE", "alpha", "WITHSCORES", "COUNT", "1"])
        .await;
    let similar = array(similar_reply.value(), "VSIM");
    assert_eq!(similar.len(), 2, "VSIM WITHSCORES result shape");
    assert_eq!(bulk(similar[0], "VSIM member"), b"alpha");
    assert_float(similar[1], "VSIM score", 1.0);

    p.integer(&["VSETATTR", KEY, "alpha", ""], 1).await;
    p.null(&["VGETATTR", KEY, "alpha"]).await;
    p.integer(&["VSETATTR", KEY, "missing", r#"{"ignored":true}"#], 0)
        .await;
    p.null(&["VGETATTR", KEY, "missing"]).await;

    p.integer(&["VREM", KEY, "charlie"], 1).await;
    p.integer(&["VREM", KEY, "charlie"], 0).await;
    p.integer(&["VCARD", KEY], 2).await;
    p.integer(&["VISMEMBER", KEY, "charlie"], 0).await;
    p.null(&["VEMB", KEY, "charlie"]).await;
    p.null(&["VLINKS", KEY, "charlie"]).await;
    p.integer(&["VDIM", KEY], 3).await;
    bulks(
        p.run(&["VRANGE", KEY, "[alpha", "[charlie"]).await.value(),
        "VRANGE",
        &["alpha", "bravo"],
    );
}

async fn assert_embedding(p: &mut Probe<'_>, member: &str, expected: [f64; 3]) {
    let reply = p.run(&["VEMB", KEY, member]).await;
    let values = array(reply.value(), "VEMB");
    assert_eq!(values.len(), expected.len(), "VEMB dimension");
    for (actual, expected) in values.into_iter().zip(expected) {
        assert_float(actual, "VEMB value", expected);
    }
}

async fn check_links(p: &mut Probe<'_>) {
    let plain_reply = p.run(&["VLINKS", KEY, "alpha"]).await;
    let plain_layers = array(plain_reply.value(), "VLINKS");
    let scored_reply = p.run(&["VLINKS", KEY, "alpha", "WITHSCORES"]).await;
    let scored_layers = array(scored_reply.value(), "VLINKS WITHSCORES");
    assert!(
        !plain_layers.is_empty(),
        "VLINKS should include the base layer"
    );
    assert_eq!(
        plain_layers.len(),
        scored_layers.len(),
        "VLINKS layer count"
    );

    for (plain_layer, scored_layer) in plain_layers.into_iter().zip(scored_layers) {
        let plain_neighbors = array(plain_layer, "VLINKS layer");
        let scored_neighbors = array(scored_layer, "VLINKS WITHSCORES layer");
        assert_eq!(
            scored_neighbors.len(),
            plain_neighbors.len() * 2,
            "VLINKS WITHSCORES pairs"
        );

        let mut expected = Vec::with_capacity(plain_neighbors.len());
        for member in plain_neighbors {
            let member = bulk(member, "VLINKS neighbor");
            assert_known_member(member, "VLINKS");
            assert_ne!(
                member, b"alpha",
                "VLINKS must not include the element itself"
            );
            expected.push(member);
        }
        expected.sort_unstable();
        assert!(
            !expected.windows(2).any(|pair| pair[0] == pair[1]),
            "VLINKS returned a duplicate neighbor"
        );

        let (pairs, _) = scored_neighbors.as_chunks::<2>();
        let mut actual = Vec::with_capacity(pairs.len());
        for &[member, score] in pairs {
            let member = bulk(member, "VLINKS WITHSCORES neighbor");
            assert_known_member(member, "VLINKS WITHSCORES");
            assert_ne!(
                member, b"alpha",
                "VLINKS WITHSCORES must not include the element itself"
            );
            assert_float(score, "VLINKS score", 0.5);
            actual.push(member);
        }
        actual.sort_unstable();
        assert!(
            !actual.windows(2).any(|pair| pair[0] == pair[1]),
            "VLINKS WITHSCORES returned a duplicate neighbor"
        );
        assert_eq!(actual, expected, "VLINKS scored neighbor set");
    }
}

fn assert_known_member(member: &[u8], command: &str) {
    assert!(
        MEMBERS.iter().any(|expected| expected.as_bytes() == member),
        "{command} returned an unknown element"
    );
}

fn assert_float(value: Value<'_>, command: &str, expected: f64) {
    let actual = number(value, command);
    assert!(
        (actual - expected).abs() < 0.000_001,
        "{command} value {actual} differs from {expected}"
    );
}

fn number(value: Value<'_>, command: &str) -> f64 {
    std::str::from_utf8(bulk(value, command))
        .unwrap_or_else(|_| panic!("{command} should be UTF-8"))
        .parse::<f64>()
        .unwrap_or_else(|_| panic!("{command} should be a decimal number"))
}
