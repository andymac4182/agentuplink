//! What each device said that it makes its apps' tickets with
//! (docs/sealed-crowds.md).

use tunnel_connector::{Door, Ticket};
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

    pub async fn set_door(&self, device: Uuid, door: &Door) -> Result<(), StoreError> {
        let text =
            Zeroizing::new(serde_json::to_string(door).map_err(|_| StoreError::Corrupt("door"))?);
        let mut command = redis::cmd("SET");
        command.arg(self.door_at(device)).arg(&*text);
        self.query(command.arg("EX").arg(KEPT)).await
    }

    /// Whether the device made this ticket, for an app that it still knows.  Not one that cannot be checked.
    pub async fn made_by(&self, device: Uuid, ticket: &Ticket) -> bool {
        let mut command = redis::cmd("GET");
        command.arg(self.door_at(device));
        let Ok(Some(text)) = self.query::<Option<String>>(&command).await else {
            return false;
        };
        let text = Zeroizing::new(text);
        serde_json::from_str::<Door>(&text).is_ok_and(|door| door.knows(ticket))
    }
}
