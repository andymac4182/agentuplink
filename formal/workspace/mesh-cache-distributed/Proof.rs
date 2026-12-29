// BEGIN SOURCE: preferred_pair
pub fn preferred_pair<'a, P: Ord + ?Sized, S: Ord>(
    peers: impl IntoIterator<Item = &'a P>,
    mut score: impl FnMut(&P) -> S,
) -> [Option<&'a P>; 2] {
    let mut best: [Option<(S, &'a P)>; 2] = [None, None];
    for peer in peers {
        let candidate = (score(peer), peer);
        if best[1].as_ref().is_some_and(|second| &candidate >= second) {
            continue;
        }
        if best[0].as_ref().is_some_and(|first| first.1 == peer) {
            continue;
        }
        if best[0].as_ref().is_none_or(|first| &candidate < first) {
            let previous = best[0].replace(candidate);
            best[1] = previous;
        } else {
            best[1] = Some(candidate);
        }
    }
    best.map(|item| item.map(|(_, id)| id))
}
// END SOURCE: preferred_pair

// BEGIN SOURCE: prefer_discovered_peers
pub fn prefer_discovered_peers<P: Clone + Eq>(
    approved: &[P],
    observations: &[P],
    limit: usize,
) -> Vec<P> {
    let approved_len = approved.len().min(limit);
    let approved = &approved[..approved_len];
    let mut ordered = Vec::with_capacity(approved_len);

    for observed in observations.iter().take(limit) {
        if let Some(peer) = approved.iter().find(|peer| *peer == observed)
            && !ordered.contains(peer)
        {
            ordered.push(peer.clone());
        }
    }

    for peer in approved {
        if !ordered.contains(peer) {
            ordered.push(peer.clone());
        }
    }

    ordered
}
// END SOURCE: prefer_discovered_peers

#[kani::proof]
#[kani::unwind(8)]
fn preferred_pair_returns_distinct_lowest_ranked_peers() {
    let peers = kani::any::<[u8; 4]>();
    kani::assume(peers[0] < 4 && peers[1] < 4 && peers[2] < 4 && peers[3] < 4);
    kani::assume(
        peers[0] != peers[1]
            && peers[0] != peers[2]
            && peers[0] != peers[3]
            && peers[1] != peers[2]
            && peers[1] != peers[3]
            && peers[2] != peers[3],
    );
    let scores = kani::any::<[u8; 4]>();
    let selected = preferred_pair(peers.iter(), |peer| scores[*peer as usize]);

    let mut expected = [
        (scores[0], 0u8),
        (scores[1], 1u8),
        (scores[2], 2u8),
        (scores[3], 3u8),
    ];
    for first in 0..4 {
        for second in first + 1..4 {
            if expected[second] < expected[first] {
                expected.swap(first, second);
            }
        }
    }

    let first = selected[0].copied().unwrap();
    let second = selected[1].copied().unwrap();
    assert_eq!(first, expected[0].1);
    assert_eq!(second, expected[1].1);
    assert_ne!(first, second);
    assert!(
        (scores[first as usize], first) <= (scores[second as usize], second)
    );

    kani::cover!(scores[first as usize] == scores[second as usize]);
    kani::cover!(first != peers[0]);
    kani::cover!(scores[0] != scores[1]);
}

#[kani::proof]
#[kani::unwind(16)]
fn prefer_discovered_peers_only_reorders_bounded_approved_peers() {
    let approved = [0u8, 1, 2, 3];
    let observations = kani::any::<[u8; 6]>();
    for peer in &observations {
        kani::assume(*peer <= 4);
    }
    let limit = kani::any::<u8>();
    kani::assume(limit <= 4);
    let limit = limit as usize;
    let ordered = prefer_discovered_peers(&approved, &observations, limit);

    let allowed = &approved[..limit];
    assert!(ordered.len() <= limit);
    assert_eq!(ordered.len(), allowed.len());
    for (index, peer) in ordered.iter().enumerate() {
        assert!(allowed.contains(peer));
        assert!(!ordered[..index].contains(peer));
    }

    let mut expected_holders = Vec::new();
    for observed in observations.iter().take(limit) {
        if allowed.contains(observed) && !expected_holders.contains(observed) {
            expected_holders.push(*observed);
        }
    }
    assert_eq!(
        &ordered[..expected_holders.len()],
        expected_holders.as_slice()
    );

    kani::cover!(observations.iter().any(|peer| !approved.contains(peer)));
    kani::cover!(ordered.first().is_some_and(|peer| observations[..limit].contains(peer)));
    kani::cover!(limit < approved.len());
    kani::cover!(observations[0] == observations[1] && allowed.contains(&observations[0]));
}
