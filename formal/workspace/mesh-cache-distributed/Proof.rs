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

// BEGIN SOURCE: approved_holder
fn approved_holder<'a, P: AsRef<[u8]>>(
    approved: &'a [P],
    observation: &[u8],
    max_peer_id_bytes: usize,
) -> Option<&'a P> {
    if observation.len() > max_peer_id_bytes {
        return None;
    }
    approved.iter().find(|peer| peer.as_ref() == observation)
}
// END SOURCE: approved_holder

const INLINE_LIMIT: u64 = 64 * 1024;
const MAX_VALUE_BYTES: usize = 64 * 1024;
const REFERENCE_TAG: &[u8] = b"mesh-reference-v1\0";

// BEGIN SOURCE: reference_stage_bytes
fn reference_stage_bytes(expected: u64, maximum: u64) -> Option<usize> {
    if expected <= INLINE_LIMIT || expected > maximum {
        return None;
    }
    usize::try_from(expected).ok()
}
// END SOURCE: reference_stage_bytes

// BEGIN SOURCE: reference_payload_fits
fn reference_payload_fits(encoded_len: usize) -> bool {
    encoded_len <= MAX_VALUE_BYTES - REFERENCE_TAG.len()
}
// END SOURCE: reference_payload_fits

#[kani::proof]
#[kani::unwind(8)]
fn preferred_pair_returns_distinct_lowest_ranked_peers() {
    let peers = kani::any::<[u8; 4]>();
    kani::assume(peers[0] < 4 && peers[1] < 4 && peers[2] < 4 && peers[3] < 4);
    let scores = kani::any::<[u8; 4]>();
    let selected = preferred_pair(peers.iter(), |peer| scores[*peer as usize]);
    let rank = |id: u8| (scores[id as usize], id);
    let first = selected[0].copied().unwrap();
    let second = selected[1].copied();
    let mut saw_first = false;
    let mut saw_second = false;
    // Compare directly to every offered ID. This also covers duplicate inputs
    // without assuming a permutation or constructing a second sorting network.
    for peer in peers {
        saw_first |= peer == first;
        if peer != first {
            let runner_up = second.unwrap();
            saw_second |= peer == runner_up;
            assert!(rank(first) < rank(runner_up));
            assert!(rank(runner_up) <= rank(peer));
        }
    }
    assert!(saw_first);
    assert_eq!(second.is_some(), saw_second);

    kani::cover!(second.is_some_and(|id| scores[first as usize] == scores[id as usize]));
    kani::cover!(first != peers[0]);
    kani::cover!(second.is_some_and(|id| scores[first as usize] != scores[id as usize]));
    kani::cover!(second.is_none());
    kani::cover!(peers[0] == peers[1] && second.is_some());
}

#[kani::proof]
#[kani::unwind(5)]
fn holder_discovery_resolves_only_canonical_bounded_approved_peers() {
    struct Peer {
        id: [u8; 1],
        address: u8,
    }

    impl AsRef<[u8]> for Peer {
        fn as_ref(&self) -> &[u8] {
            &self.id
        }
    }

    let approved = [
        Peer { id: [0], address: 8 },
        Peer { id: [1], address: 9 },
    ];
    let observed = kani::any::<u8>();
    let max_peer_id_bytes = kani::any::<usize>();
    let holder = approved_holder(&approved, &[observed], max_peer_id_bytes);
    let expected = match (max_peer_id_bytes, observed) {
        (0, _) => None,
        (_, 0) => Some(8),
        (_, 1) => Some(9),
        _ => None,
    };
    assert_eq!(holder.map(|peer| peer.address), expected);

    kani::cover!(max_peer_id_bytes == 0 && observed == 0 && holder.is_none());
    kani::cover!(observed == 0 && holder.is_some());
    kani::cover!(observed == 1 && holder.is_some());
    kani::cover!(max_peer_id_bytes > 0 && observed > 1 && holder.is_none());
}

#[kani::proof]
#[kani::unwind(1)]
fn reference_stage_admission_excludes_inline_and_oversized_lengths() {
    let expected = kani::any::<u64>();
    let maximum = kani::any::<u64>();
    let admitted = reference_stage_bytes(expected, maximum);
    if let Some(bytes) = admitted {
        assert!(expected > INLINE_LIMIT);
        assert!(expected <= maximum);
        assert_eq!(bytes as u64, expected);
    } else {
        assert!(
            expected <= INLINE_LIMIT
                || expected > maximum
                || usize::try_from(expected).is_err()
        );
    }

    kani::cover!(expected == INLINE_LIMIT);
    kani::cover!(expected > INLINE_LIMIT && expected <= maximum);
    kani::cover!(expected > maximum);
}

#[kani::proof]
#[kani::unwind(1)]
fn encoded_reference_and_type_tag_never_exceed_inline_publication_limit() {
    let encoded_len = kani::any::<usize>();
    let fits = reference_payload_fits(encoded_len);
    assert_eq!(
        fits,
        encoded_len <= MAX_VALUE_BYTES - REFERENCE_TAG.len()
    );
    if fits {
        assert!(encoded_len + REFERENCE_TAG.len() <= MAX_VALUE_BYTES);
    }

    kani::cover!(fits);
    kani::cover!(!fits);
}
