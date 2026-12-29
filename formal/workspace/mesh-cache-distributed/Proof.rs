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
