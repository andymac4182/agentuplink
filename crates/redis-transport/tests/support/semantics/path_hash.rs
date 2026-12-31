//! Valkey path hashes on disposable servers with the full PH* command set.

use std::collections::HashMap;

use super::{Probe, array, bulk, optional_bulks, scan};

const KEY: &str = "path-hash:semantics";
const BRANCH: &str = "root/branch";
const LEAF: &str = "root/branch/leaf";

pub(super) async fn check(p: &mut Probe<'_>) {
    p.status(
        &["PHSET", KEY, "root", "FIELDS", "1", "label", "root"],
        "OK",
    )
    .await;
    p.status(
        &[
            "PHMSET",
            KEY,
            BRANCH,
            "FIELDS",
            "3",
            "meta:color",
            "blue",
            "meta:size",
            "small",
            "label",
            "branch",
            LEAF,
            "FIELDS",
            "2",
            "meta:color",
            "green",
            "meta:size",
            "large",
        ],
        "OK",
    )
    .await;
    let reply = p
        .run(&["PHGET", KEY, BRANCH, "meta:color", "missing", "label"])
        .await;
    optional_bulks(
        reply.value(),
        "PHGET",
        &[Some("blue"), None, Some("branch")],
    );
    let reply = p
        .run(&[
            "PHMGET",
            KEY,
            BRANCH,
            "FIELDS",
            "2",
            "meta:color",
            "missing",
            LEAF,
            "FIELDS",
            "2",
            "meta:size",
            "meta:color",
        ])
        .await;
    optional_bulks(
        reply.value(),
        "PHMGET",
        &[Some("blue"), None, Some("large"), Some("green")],
    );

    let reply = p.run(&["PHGETALL", KEY, BRANCH]).await;
    let all = array(reply.value(), "PHGETALL");
    assert_eq!(all.len(), 6);
    let (pairs, _) = all.as_chunks::<2>();
    let mut fields: Vec<_> = pairs
        .iter()
        .map(|&[name, value]| (bulk(name, "PHGETALL"), bulk(value, "PHGETALL")))
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            ("label", "branch"),
            ("meta:color", "blue"),
            ("meta:size", "small")
        ]
        .map(|(key, value)| (key.as_bytes(), value.as_bytes()))
    );

    p.integer(&["PHPATHCOUNT", KEY], 3).await;
    p.integer(&["PHPATHCOUNT", KEY, "PREFIX", BRANCH], 2).await;
    p.integer(&["PHPATHEXISTS", KEY, LEAF], 1).await;
    p.integer(&["PHPATHEXISTS", KEY, "root/missing"], 0).await;
    p.array(
        &["PHPREFIXES", KEY, "root/branch/leaf/child", "COUNT", "3"],
        &[LEAF, BRANCH, "root"],
    )
    .await;

    let mut paths = Vec::new();
    scan::pages(
        p,
        &["PHPATHSCAN", KEY],
        &["PREFIX", "root", "COUNT", "2"],
        |page| {
            assert!(page.len() <= 2, "PHPATHSCAN COUNT bound");
            paths.extend(page.into_iter().map(|v| bulk(v, "PHPATHSCAN").to_vec()));
        },
    )
    .await;
    assert_eq!(paths, ["root", BRANCH, LEAF].map(str::as_bytes));

    p.status(
        &["PHSET", KEY, BRANCH, "FIELDS", "1", "meta:shape", "round"],
        "OK",
    )
    .await;
    let fields = scan::pairs(
        p,
        &["PHSCAN", KEY, BRANCH],
        &["MATCH", "meta:*", "COUNT", "1"],
    )
    .await;
    assert_eq!(
        fields,
        HashMap::from([
            (b"meta:color".to_vec(), b"blue".to_vec()),
            (b"meta:size".to_vec(), b"small".to_vec()),
            (b"meta:shape".to_vec(), b"round".to_vec()),
        ])
    );
    p.integer(&["PHDEL", KEY, BRANCH, "meta:size", "missing"], 1)
        .await;
    let reply = p
        .run(&["PHGET", KEY, BRANCH, "meta:color", "meta:size", "label"])
        .await;
    optional_bulks(
        reply.value(),
        "PHGET after PHDEL",
        &[Some("blue"), None, Some("branch")],
    );

    p.integer(&["PHPATHDEL", KEY, BRANCH, "WITHSUBPATHS"], 2)
        .await;
    p.integer(&["PHPATHCOUNT", KEY], 1).await;
    p.integer(&["PHPATHEXISTS", KEY, BRANCH], 0).await;
    p.integer(&["PHPATHEXISTS", KEY, LEAF], 0).await;
    p.integer(&["PHPATHEXISTS", KEY, "root"], 1).await;
    p.integer(&["PHPATHDEL", KEY, "root"], 1).await;
    p.integer(&["PHPATHCOUNT", KEY], 0).await;
    p.integer(&["EXISTS", KEY], 0).await;
}
