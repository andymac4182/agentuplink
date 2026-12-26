//! What tasks say to each other in the lanes with tasks.
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU32, Ordering::Relaxed},
};

use bytes::Bytes;
use rustls::ServerConfig;
use tokio::sync::mpsc::UnboundedSender;

pub struct Event {
    pub call: u32,
    pub what: What,
}

pub enum What {
    Head(u64),
    Data(Bytes),
    /// The exit went away.
    Lost,
}

pub enum Order {
    Open {
        call: u32,
        kind: u8,
        body: Bytes,
        back: UnboundedSender<Event>,
    },
    Credit {
        call: u32,
        bytes: u64,
    },
    Cancel {
        call: u32,
    },
}

/// For the lane with one task that owns every call.
pub enum ToOwner {
    Order(usize, Order),
    Event(Event),
}

pub struct Shared {
    pub tls: Arc<ServerConfig>,
    pub exits: Vec<OnceLock<UnboundedSender<Order>>>,
    pub owner: Option<UnboundedSender<ToOwner>>,
    next: AtomicU32,
}

impl Shared {
    pub fn new(tls: Arc<ServerConfig>, owner: Option<UnboundedSender<ToOwner>>) -> Arc<Self> {
        let exits = (0..64).map(|_| OnceLock::new()).collect();
        Arc::new(Self {
            tls,
            exits,
            owner,
            next: AtomicU32::new(1),
        })
    }

    pub fn call(&self) -> u32 {
        self.next.fetch_add(1, Relaxed)
    }

    /// False when the exit isn't there.
    pub fn order(&self, exit: usize, order: Order) -> bool {
        if let Some(owner) = &self.owner {
            return owner.send(ToOwner::Order(exit, order)).is_ok();
        }
        self.exits
            .get(exit)
            .and_then(OnceLock::get)
            .is_some_and(|it| it.send(order).is_ok())
    }
}
