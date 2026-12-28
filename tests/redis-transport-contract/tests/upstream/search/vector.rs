use super::*;

const TYPES: [&str; 6] = ["FLOAT32", "FLOAT64", "BFLOAT16", "FLOAT16", "INT8", "UINT8"];
const METRICS: [&str; 3] = ["L2", "IP", "COSINE"];
const COMPRESSIONS: [&str; 6] = [
    "LVQ4",
    "LVQ8",
    "LVQ4x4",
    "LVQ4x8",
    "LeanVec4x8",
    "LeanVec8x8",
];

// The count includes exactly the attribute names and values between the
// algorithm and INDEXMISSING. Alias belongs before the VECTOR type.
fn variations(
    algorithm: &str,
    datatype: &str,
    metric: &str,
    modifiers: &[(&str, &str)],
) -> Vec<String> {
    let mut result = Vec::new();
    let mut add = |settings: &[(&str, &str)], alias: bool, missing: bool| {
        let name = if alias { "v AS embedding" } else { "v" };
        let tail = if missing { " INDEXMISSING" } else { "" };
        let count = 6 + 2 * settings.len();
        let mut fields = format!(
            "{name} VECTOR {algorithm} {count} TYPE {datatype} DIM 128 DISTANCE_METRIC {metric}"
        );
        for (option, value) in settings {
            fields.push(' ');
            fields.push_str(option);
            fields.push(' ');
            fields.push_str(value);
        }
        fields.push_str(tail);
        result.push(fields);
    };
    // Exercise each algorithm option on its own, including any required
    // compression, and again with all preceding modifiers.
    for (i, &setting) in modifiers.iter().enumerate() {
        if matches!(setting.0, "TRAINING_THRESHOLD" | "REDUCE") {
            assert_eq!(modifiers[0].0, "COMPRESSION");
            add(&[modifiers[0], setting], false, false);
        } else {
            add(&[setting], false, false);
        }
        add(&modifiers[..=i], false, false);
    }
    for (alias, missing) in [(true, false), (false, true)] {
        add(&[], alias, missing);
        add(modifiers, alias, missing);
    }
    add(modifiers, true, true);
    result
}

// The first isolated modifier equals the first cumulative prefix. In
// SVS-VAMANA the options without compression also repeat across codecs.
// Deduplicate across the entire algorithm before issuing any FT.CREATE.
fn distinct(cases: &mut Vec<String>, expected: usize) {
    cases.sort_unstable();
    cases.dedup();
    assert_eq!(cases.len(), expected);
}

#[test]
fn distinct_schemas() {
    use std::collections::{BTreeMap, BTreeSet};

    // Compare the actual lists passed to schemas(), including targeted
    // examples. Option order alone must not make a definition unique.
    let lists = [
        ("FLAT", flat_cases(), 108 + 1),
        ("HNSW", hnsw_cases(), 216 + 2),
        ("SVS-VAMANA", vamana_cases(), 420 + 1),
    ];
    let mut seen = BTreeSet::new();
    for (algorithm, cases, expected) in &lists {
        assert_eq!(cases.len(), *expected);
        for definition in cases {
            let (field, rest) = definition.split_once(" VECTOR ").unwrap();
            assert!(matches!(field, "v" | "v AS embedding"));
            let stripped = rest.strip_suffix(" INDEXMISSING");
            let mut words = stripped.unwrap_or(rest).split_ascii_whitespace();
            assert_eq!(words.next(), Some(*algorithm));
            let count = words.next().unwrap().parse::<usize>().unwrap();
            let args: Vec<_> = words.collect();
            assert_eq!(args.len(), count);
            let (pairs, rest) = args.as_chunks::<2>();
            assert!(rest.is_empty());
            let options: BTreeMap<_, _> = pairs.iter().map(|&[k, v]| (k, v)).collect();
            assert_eq!(options.len(), pairs.len());
            for required in ["TYPE", "DIM", "DISTANCE_METRIC"] {
                assert!(options.contains_key(required));
            }
            assert!(seen.insert((field, algorithm, stripped.is_some(), options)));
        }
    }
    assert_eq!(seen.len(), 748);
}

fn flat_cases() -> Vec<String> {
    let mut cases = Vec::new();
    for kind in TYPES {
        for metric in METRICS {
            cases.extend(variations("FLAT", kind, metric, &[("BLOCK_SIZE", "1000")]));
        }
    }
    distinct(&mut cases, 108);
    cases.push("v VECTOR FLAT 6 TYPE FLOAT32 DIM 1 DISTANCE_METRIC IP".into());
    cases
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn flat() {
    let server = Redis::modules(&["redisearch"]).await;
    let l = server.lane().await;
    let cases = flat_cases();
    schemas(&l, &cases).await;
    rejection(
        &l,
        args("FT.CREATE invalid SCHEMA v VECTOR FLAT 6 TYPE FLOAT32 DIM 0 DISTANCE_METRIC COSINE"),
        "SEARCH_PARSE_ARGS",
        "outside acceptable bounds",
    )
    .await;
    server.close().unwrap();
}

fn hnsw_cases() -> Vec<String> {
    let mut cases = Vec::new();
    for kind in TYPES {
        for metric in METRICS {
            cases.extend(variations(
                "HNSW",
                kind,
                metric,
                &[
                    ("M", "16"),
                    ("EF_CONSTRUCTION", "200"),
                    ("EF_RUNTIME", "20"),
                    ("EPSILON", "0.01"),
                ],
            ));
        }
    }
    distinct(&mut cases, 216);
    cases.push("v VECTOR HNSW 6 TYPE FLOAT32 DIM 2 DISTANCE_METRIC L2".into());
    cases.push("v VECTOR HNSW 12 TYPE FLOAT32 DIM 2 DISTANCE_METRIC L2 M 40 EF_CONSTRUCTION 250 EF_RUNTIME 20".into());
    cases
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn hnsw() {
    let server = Redis::modules(&["redisearch"]).await;
    let l = server.lane().await;
    let cases = hnsw_cases();
    schemas(&l, &cases).await;
    server.close().unwrap();
}

fn vamana_cases() -> Vec<String> {
    let mut cases = Vec::new();
    for kind in ["FLOAT16", "FLOAT32"] {
        for metric in METRICS {
            for compression in COMPRESSIONS {
                let mut options = vec![
                    ("COMPRESSION", compression),
                    ("CONSTRUCTION_WINDOW_SIZE", "300"),
                    ("GRAPH_MAX_DEGREE", "128"),
                    ("SEARCH_WINDOW_SIZE", "20"),
                    ("EPSILON", "0.02"),
                    ("TRAINING_THRESHOLD", "2048"),
                ];
                if compression.starts_with("LeanVec") {
                    options.push(("REDUCE", "64"));
                }
                cases.extend(variations("SVS-VAMANA", kind, metric, &options));
            }
        }
    }
    distinct(&mut cases, 420);
    cases.push("v VECTOR SVS-VAMANA 20 TYPE FLOAT32 DIM 1024 DISTANCE_METRIC COSINE COMPRESSION LeanVec4x8 CONSTRUCTION_WINDOW_SIZE 300 GRAPH_MAX_DEGREE 128 SEARCH_WINDOW_SIZE 20 EPSILON 0.02 TRAINING_THRESHOLD 2048 REDUCE 512".into());
    cases
}

#[tokio::test]
#[ignore = "requires disposable redis-server and trusted local modules"]
async fn vamana() {
    let server = Redis::modules(&["redisearch"]).await;
    let l = server.lane().await;
    let cases = vamana_cases();
    schemas(&l, &cases).await;
    for (count, parameters, detail) in [
        (
            8,
            "TRAINING_THRESHOLD 2048",
            "TRAINING_THRESHOLD is irrelevant",
        ),
        (10, "COMPRESSION LVQ8 REDUCE 64", "REDUCE is irrelevant"),
        (
            10,
            "TRAINING_THRESHOLD 200000 REDUCE 0",
            "outside acceptable bounds",
        ),
    ] {
        let cmd = format!(
            "FT.CREATE invalid SCHEMA v VECTOR SVS-VAMANA {count} TYPE FLOAT32 DIM 128 DISTANCE_METRIC L2 {parameters}"
        );
        rejection(&l, args(&cmd), "SEARCH_PARSE_ARGS", detail).await;
    }
    server.close().unwrap();
}
