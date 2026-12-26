//! What each device said that it makes its apps' tickets with
//! (docs/sealed-crowds.md).

use tunnel_connector::{DoorKey, Ticket};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{Store, StoreError};

/// Twice as long as a ticket is good for.  A device says it again each time
/// that it connects, and every week.
const KEPT: i64 = 60 * 24 * 60 * 60;

impl Store {
    fn door_at(&self, device: Uuid) -> String {
        self.key("door", &[&device.to_string()])
    }

    pub async fn set_door(&self, device: Uuid, key: &DoorKey) -> Result<(), StoreError> {
        let mut command = redis::cmd("SET");
        command.arg(self.door_at(device)).arg(&*key.encode());
        self.query(command.arg("EX").arg(KEPT)).await
    }

    /// Whether the device made this ticket.  Not one that cannot be checked.
    pub async fn made_by(&self, device: Uuid, ticket: &Ticket) -> bool {
        let mut command = redis::cmd("GET");
        command.arg(self.door_at(device));
        let Ok(Some(text)) = self.query::<Option<String>>(&command).await else {
            return false;
        };
        let text = Zeroizing::new(text);
        DoorKey::decode(&text).is_some_and(|key| key.made(ticket))
    }
}
