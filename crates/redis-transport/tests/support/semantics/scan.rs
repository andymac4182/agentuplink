//! Bounded real-server scan probes. Empty pages and repeated items are
//! legal. Each page has to stand alone, including every field/value pair.

use std::collections::{HashMap, HashSet};

use redis_transport::Value;

use super::{Probe, array, bulk};

pub(super) async fn pages(
    p: &mut Probe<'_>,
    prefix: &[&str],
    options: &[&str],
    mut visit: impl FnMut(Vec<Value<'_>>),
) {
    let command = prefix[0];
    // Path-hash cursors are opaque strings. Only echo a bounded cursor in
    // its designated argument between two caller-chosen slices.
    let mut cursor = String::from("0");
    for _ in 0..64 {
        let mut words = Vec::with_capacity(prefix.len() + options.len() + 1);
        words.extend_from_slice(prefix);
        words.push(cursor.as_str());
        words.extend_from_slice(options);
        let reply = p.run(&words).await;
        let parts = array(reply.value(), command);
        assert_eq!(parts.len(), 2, "{command} result fields");
        let next = bulk(parts[0], command);
        assert!((1..=256).contains(&next.len()), "{command} cursor length");
        visit(array(parts[1], command));
        if next == b"0" {
            return;
        }
        cursor = std::str::from_utf8(next)
            .expect("scan cursor should be UTF-8")
            .to_owned();
    }
    panic!("{command} exceeded its fixed page bound");
}

pub(super) async fn members(
    p: &mut Probe<'_>,
    prefix: &[&str],
    options: &[&str],
) -> HashSet<Vec<u8>> {
    let mut members = HashSet::new();
    pages(p, prefix, options, |values| {
        members.extend(values.into_iter().map(|v| bulk(v, prefix[0]).to_vec()));
    })
    .await;
    members
}

pub(super) async fn pairs(
    p: &mut Probe<'_>,
    prefix: &[&str],
    options: &[&str],
) -> HashMap<Vec<u8>, Vec<u8>> {
    let command = prefix[0];
    let mut pairs = HashMap::new();
    pages(p, prefix, options, |values| {
        let (entries, remainder) = values.as_chunks::<2>();
        assert!(remainder.is_empty(), "{command} pair count");
        for &[key, value] in entries {
            let key = bulk(key, command).to_vec();
            let value = bulk(value, command);
            if let Some(previous) = pairs.insert(key, value.to_vec()) {
                assert_eq!(previous, value, "{command} repeated item changed");
            }
        }
    })
    .await;
    pairs
}
