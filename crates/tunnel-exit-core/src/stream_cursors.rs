//! Bounded progress of the active stream table or the frozen handover roster.

mod policy;
use policy::CursorCounts;
pub use policy::STREAM_CURSOR_ENTRIES_REPORTED;
pub(crate) use policy::confirmed_cursor;

/// Payload-free cursor and drain view for one logical stream direction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct StreamDirectionProgress {
    /// Highest sequence this endpoint emitted in this direction.
    pub last_emitted: u64,
    /// Highest cumulative ACK received from the peer.
    pub peer_acked: u64,
    /// Highest contiguous sequence received from the peer.
    pub recv_contiguous: u64,
    /// Highest contiguous sequence handed to the local adapter.
    pub delivered_contiguous: u64,
    /// The immutable per-direction handover fence, when one exists.
    pub immutable_fence: Option<u64>,
    /// The cumulative cursor in the matching drain proof, when one exists.
    pub drain_ack: Option<u64>,
}

impl StreamDirectionProgress {
    fn valid_drain(self) -> bool {
        policy::valid_drain(self.immutable_fence, self.drain_ack)
    }
}

/// Payload-free cursors and optional immutable fences for one stream.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct StreamCursorEntry {
    /// Protocol stream ID.
    pub stream_id: u64,
    /// Connector-originated logical direction.
    pub connector_to_relay: StreamDirectionProgress,
    /// Relay-originated logical direction.
    pub relay_to_connector: StreamDirectionProgress,
}

/// Bounded cursor view included in the local status IPC.
///
/// `entries` is fixed-size in memory, so adding the view to ordinary actor
/// status publication does not allocate. Its serde representation contains
/// only `reported` entries, with explicit total and omission counts.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamCursorReport {
    counts: CursorCounts,
    entries: [StreamCursorEntry; STREAM_CURSOR_ENTRIES_REPORTED],
}

impl StreamCursorReport {
    pub(crate) fn prefix(entries: impl ExactSizeIterator<Item = StreamCursorEntry>) -> Self {
        let mut report = Self {
            counts: CursorCounts {
                total: entries.len(),
            },
            ..Self::default()
        };
        for (i, entry) in entries.take(STREAM_CURSOR_ENTRIES_REPORTED).enumerate() {
            report.entries[i] = entry;
        }
        report
    }

    /// Build a report from an ordered prefix of nonzero stream IDs.
    /// Excess entries are omitted. Inconsistent counts and invalid IDs
    /// are refused before this report can be sent to a status client.
    #[must_use]
    pub fn from_ordered(total: usize, entries: &[StreamCursorEntry]) -> Option<Self> {
        let counts = CursorCounts { total };
        if entries.len() > total
            || entries.len() < counts.reported()
            || entries.first().is_some_and(|e| e.stream_id == 0)
            || entries
                .iter()
                .any(|e| !e.connector_to_relay.valid_drain() || !e.relay_to_connector.valid_drain())
            || entries.windows(2).any(|w| w[0].stream_id >= w[1].stream_id)
        {
            return None;
        }
        Some(Self {
            counts,
            ..Self::prefix(entries.iter().copied())
        })
    }

    /// Entries in stream ID order.
    pub fn iter(&self) -> std::slice::Iter<'_, StreamCursorEntry> {
        self.entries[..self.reported()].iter()
    }

    /// Total streams in the current roster or the live stream table.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.counts.total
    }
    /// Number of streams included in the report.
    #[must_use]
    pub fn reported(&self) -> usize {
        self.counts.reported()
    }
    /// Streams omitted by the fixed limit.
    #[must_use]
    pub fn omitted(&self) -> usize {
        self.counts.omitted()
    }
}

impl serde::Serialize for StreamCursorReport {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let mut state = serializer.serialize_struct("StreamCursorReport", 4)?;
        state.serialize_field("total", &self.total())?;
        state.serialize_field("reported", &self.reported())?;
        state.serialize_field("omitted", &self.omitted())?;
        state.serialize_field("entries", &self.entries[..self.reported()])?;
        state.end()
    }
}

impl<'de> serde::Deserialize<'de> for StreamCursorReport {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct WireReport {
            total: usize,
            reported: usize,
            omitted: usize,
            #[serde(deserialize_with = "deserialize_bounded_cursor_entries")]
            entries: Vec<StreamCursorEntry>,
        }

        use serde::de::Error as _;
        let wire = <WireReport as serde::Deserialize>::deserialize(deserializer)?;
        let report = Self::from_ordered(wire.total, &wire.entries)
            .ok_or_else(|| D::Error::custom("invalid stream cursor order or count"))?;
        if !report
            .counts
            .matches(wire.reported, wire.omitted, wire.entries.len())
        {
            return Err(D::Error::custom("inconsistent stream cursor counts"));
        }
        Ok(report)
    }
}

fn deserialize_bounded_cursor_entries<'de, D>(
    deserializer: D,
) -> Result<Vec<StreamCursorEntry>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct EntriesVisitor;
    impl<'de> serde::de::Visitor<'de> for EntriesVisitor {
        type Value = Vec<StreamCursorEntry>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                formatter,
                "at most {STREAM_CURSOR_ENTRIES_REPORTED} stream cursor entries"
            )
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> Result<Self::Value, A::Error> {
            use serde::de::Error as _;

            let mut entries = Vec::with_capacity(STREAM_CURSOR_ENTRIES_REPORTED);
            while let Some(entry) = sequence.next_element::<StreamCursorEntry>()? {
                if entries.len() == STREAM_CURSOR_ENTRIES_REPORTED {
                    return Err(A::Error::custom("too many stream cursor entries"));
                }
                entries.push(entry);
            }
            Ok(entries)
        }
    }

    deserializer.deserialize_seq(EntriesVisitor)
}
