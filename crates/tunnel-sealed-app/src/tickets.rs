//! What the app shows a relay that has no place left at a machine
//! (docs/sealed-crowds.md).  It says that some app comes which the machine
//! knows, and opens nothing.
//!
//! Tickets outlast the app, because one that starts in the middle of an
//! attack has no other way in.  An app without them still works, so a file
//! that cannot be used is no error.

use std::{collections::HashMap, path::PathBuf};

use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

/// A machine gives eight with each connection.
const MOST: usize = 16;

enum Ask {
    Take(String, oneshot::Sender<Option<String>>),
    Put(String, Vec<String>, CancellationToken),
    Forget(String, oneshot::Sender<()>),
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

    pub(crate) async fn put(&self, machine: &str, tickets: &[String], stop: CancellationToken) {
        if !tickets.is_empty() {
            let ask = Ask::Put(machine.to_owned(), tickets.to_vec(), stop);
            let _ = self.0.send(ask).await;
        }
    }

    pub(crate) async fn forget(&self, machine: &str) {
        let (tell, told) = oneshot::channel();
        if self
            .0
            .send(Ask::Forget(machine.to_owned(), tell))
            .await
            .is_ok()
        {
            let _ = told.await;
        }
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
            Ask::Put(machine, mut tickets, stop) => {
                // A welcome on the other connection can arrive after Close.
                if stop.is_cancelled() {
                    continue;
                }
                // Older ones may be worth nothing: they all are once the
                // machine removes an app.
                let all = kept.entry(machine).or_default();
                tickets.append(all);
                tickets.truncate(MOST);
                *all = tickets;
                save(path.as_ref(), &kept).await;
            }
            Ask::Forget(machine, tell) => {
                if kept.remove(&machine).is_some() {
                    save(path.as_ref(), &kept).await;
                }
                let _ = tell.send(());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn closing_forgets_saved_tickets_even_if_a_welcome_arrives_late() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("tickets.json");
        let tickets = Tickets::kept_in(Some(file.clone()));
        let stop = CancellationToken::new();
        tickets
            .put("home", &["one".into(), "two".into()], stop.clone())
            .await;
        assert_eq!(tickets.take("home").await.as_deref(), Some("one"));

        stop.cancel();
        tickets.forget("home").await;
        let saved: Kept = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert!(!saved.contains_key("home"));
        tickets.put("home", &["late".into()], stop).await;
        assert!(tickets.take("home").await.is_none());
    }
}
