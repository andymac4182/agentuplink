//! Comparator using the public redis-transport API. No parser internals.
use crate::duplex::Client;
use redis_transport::{Reply, Request, Shared, Value, share_verified};
use std::{hint::black_box, time::Duration};
use tokio::{io::DuplexStream, time::Instant};

pub struct Transport<const PROJECT: bool>(pub(crate) Shared);

pub enum Data {
    Owned(Vec<u8>),
    View(Reply),
}

fn bulk(value: Value<'_>) -> &[u8] {
    let Value::Bulk(bytes) = value else {
        panic!("GET did not return a bulk value")
    };
    bytes
}

impl AsRef<[u8]> for Data {
    fn as_ref(&self) -> &[u8] {
        match self {
            Data::Owned(data) => data,
            Data::View(reply) => bulk(reply.value()),
        }
    }
}

impl<const PROJECT: bool> Client for Transport<PROJECT> {
    const LABEL: &'static str = "transport";
    const GATE: bool = false;
    type Data = Data;
    async fn open(io: DuplexStream) -> Self {
        Self(share_verified(io, Default::default()))
    }
    async fn get(&self, args: &[Vec<u8>]) -> Data {
        let end = Instant::now() + Duration::from_secs(2);
        let request = Request::new(std::str::from_utf8(&args[0]).unwrap()).arg(&args[1]);
        let reply = self.0.run(request, end).await.unwrap();
        if PROJECT {
            Data::View(reply)
        } else {
            Data::Owned(black_box(bulk(reply.value()).to_vec()))
        }
    }
    async fn pipeline_check(&self, queries: &[Vec<Vec<u8>>]) {
        let end = Instant::now() + Duration::from_secs(2);
        let name = std::str::from_utf8(&queries[0][0]).unwrap();
        let mut request = Request::new(name).arg(&queries[0][1]);
        for args in &queries[1..] {
            request = request
                .and(std::str::from_utf8(&args[0]).unwrap())
                .arg(&args[1]);
        }
        let reply = self.0.run(request, end).await.unwrap();
        assert_eq!(reply.values().len(), queries.len());
        if PROJECT {
            let mut checked = 0;
            for (id, value) in reply.values().enumerate() {
                assert_eq!(black_box(bulk(value)), &[id as u8; 256]);
                checked += 1;
            }
            assert_eq!(checked, queries.len());
        } else {
            let mut owned = Vec::with_capacity(queries.len());
            owned.extend(reply.values().map(|value| bulk(value).to_vec()));
            drop(reply);
            assert_eq!(owned.len(), queries.len());
            for (id, bytes) in black_box(owned).into_iter().enumerate() {
                assert_eq!(bytes.as_slice(), &[id as u8; 256]);
            }
        }
    }
}
