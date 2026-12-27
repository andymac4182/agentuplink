//! What the app shows a relay that has no place left at a machine
//! (docs/sealed-crowds.md).  It says that some app comes which the machine
//! knows, and opens nothing.
//!
//! Tickets outlast the app, because one that starts in the middle of an
//! attack has no other way in.  An app without them still works, so a file
//! that cannot be used is no error.

use std::{collections::HashMap, path::PathBuf};

use tokio::sync::{mpsc, oneshot};

/// A machine gives eight with each connection.
const MOST: usize = 16;

enum Ask {
    Take(String, oneshot::Sender<Option<String>>),
    Put(String, Vec<String>),
    Forget(String),
}

#[derive(Clone)]
pub(crate) struct Tickets(mpsc::Sender<Ask>);

impl Tickets {
    pub(crate) fn kept_in(path: Option<PathBuf>) -> Self {
        let (ask, asks) = mpsc::channel(16);
        tokio::spawn(keep(path, asks));
        Self(ask)
    }

    /// The newest, for one use.
    pub(crate) async fn take(&self, machine: &str) -> Option<String> {
        let (tell, told) = oneshot::channel();
        let ask = Ask::Take(machine.to_owned(), tell);
        self.0.send(ask).await.ok()?;
        told.await.ok()?
    }

    pub(crate) async fn put(&self, machine: &str, tickets: &[String]) {
        if !tickets.is_empty() {
            let ask = Ask::Put(machine.to_owned(), tickets.to_vec());
            let _ = self.0.send(ask).await;
        }
    }

    pub(crate) async fn forget(&self, machine: &str) {
        let _ = self.0.send(Ask::Forget(machine.to_owned())).await;
    }
}

type Kept = HashMap<String, Vec<String>>;

async fn keep(path: Option<PathBuf>, mut asks: mpsc::Receiver<Ask>) {
    let mut kept = match &path {
        Some(path) => tokio::fs::read(path).await.ok(),
        None => None,
    }
    .and_then(|text| serde_json::from_slice::<Kept>(&text).ok())
    .unwrap_or_default();
    while let Some(ask) = asks.recv().await {
        match ask {
            Ask::Take(machine, tell) => {
                let tickets = kept.get_mut(&machine).filter(|it| !it.is_empty());
                let ticket = tickets.map(|it| it.remove(0));
                // First, so that not even an app that ends here shows one twice.
                if ticket.is_some() {
                    save(path.as_ref(), &kept).await;
                }
                let _ = tell.send(ticket);
            }
            Ask::Put(machine, mut tickets) => {
                // Older ones may be worth nothing: they all are once the
                // machine removes an app.
                let all = kept.entry(machine).or_default();
                tickets.append(all);
                tickets.truncate(MOST);
                *all = tickets;
                save(path.as_ref(), &kept).await;
            }
            Ask::Forget(machine) => {
                if kept.remove(&machine).is_some() {
                    save(path.as_ref(), &kept).await;
                }
            }
        }
    }
}

async fn save(path: Option<&PathBuf>, kept: &Kept) {
    let Some(path) = path else { return };
    let written = path.with_extension("new");
    let Ok(text) = serde_json::to_vec(kept) else {
        return;
    };
    // They are still in memory if this fails.
    if tokio::fs::write(&written, text).await.is_ok() {
        let _ = tokio::fs::rename(&written, path).await;
    }
}
