//! What the program around a relay may add to it.
//!
//! The engine serves devices, consumers and peers, and knows no product built
//! on top.  Two places in it still depend on one: which callers stand for
//! many people at once, and what else one metrics scrape reports.  A program
//! answers both through [`RelayExtension`] in [`crate::RelayOptions`].

use tunnel_catalog::AuthenticatedConsumer;

pub use crate::metrics::MetricsText;

/// Answers the engine asks of the program around it.  Every default is a
/// relay with nothing added.
///
/// The actor calls [`Self::is_shared_user`] while it admits a stream, so an
/// answer must come from memory at once.
pub trait RelayExtension: Send + Sync {
    /// Whether one catalog user stands for all clients of a tenant, here or
    /// on the relay that sent the call.  Such a user may fill an exit, because
    /// the calls it stands for already had their places shared out.
    fn is_shared_user(&self, _consumer: &AuthenticatedConsumer) -> bool {
        false
    }

    /// Families of this program that stand among the relay's own.
    ///
    /// As in the rest of a scrape, a value is a count and a label a fixed
    /// word: never an identifier, a name or an error's text.
    fn write_metrics(&self, _out: &mut MetricsText) {}

    /// Families of this program that end the scrape.
    fn write_closing_metrics(&self, _out: &mut MetricsText) {}
}

/// A relay with nothing added.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoExtension;

impl RelayExtension for NoExtension {}
