//! A session's datagram lanes (decision 0018 §7). A channel that may gain one (the VPN packet
//! channel, a datagram flow) opens its slot, by the lane's name, before the channel is
//! confirmed, so a lane asked for at once is taken. A lane the session's own QUIC connection asks
//! for goes to the open slot of that name, and is refused without one, or once the channel has
//! ended and dropped its end.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use chisel_tunnel::quic_flows::Lane;
use tokio::sync::mpsc;

/// One session's lane slots, by the lanes' names. Generic over what a slot carries only so its
/// tests need no QUIC connection.
pub struct Lanes<T = Lane>(Arc<Mutex<HashMap<String, mpsc::Sender<T>>>>);

impl<T> Clone for Lanes<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T> Default for Lanes<T> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<T> Lanes<T> {
    /// Opens the slot `name`: the lanes it takes, one at a time, each replacing the one
    /// before. The slot closes when the receiver is dropped. A slot already open under `name`
    /// is replaced: a peer that reuses one of its own channel numbers takes its own flow's
    /// slot, and only in its own session, as each session has its own `Lanes`.
    pub fn open(&self, name: String) -> mpsc::Receiver<T> {
        let (tx, rx) = mpsc::channel(1);
        let mut slots = self.0.lock().unwrap();
        // The slots of channels that have ended go as new ones open, so they stay bounded by
        // the channels open at once.
        slots.retain(|_, tx| !tx.is_closed());
        slots.insert(name, tx);
        rx
    }

    /// Where the lane `name` goes, while its slot is open.
    pub fn sender(&self, name: &str) -> Option<mpsc::Sender<T>> {
        let slots = self.0.lock().unwrap();
        slots.get(name).filter(|tx| !tx.is_closed()).cloned()
    }

    /// Room in the slot `name` for one lane, once it has taken the one before; `None` if the
    /// slot is not open or closes first. Reserved before a lane is accepted, so a peer cannot
    /// stack accepted lanes on a channel that is not taking them.
    pub async fn room(&self, name: &str) -> Option<mpsc::OwnedPermit<T>> {
        self.sender(name)?.reserve_owned().await.ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A peer cannot stack lanes on a slot whose channel has not taken the last one: room for
    /// the next is given only once the slot has taken it, so a lane is never accepted before
    /// it has somewhere to go (review of crs-c9ye).
    #[tokio::test]
    async fn room_for_a_lane_waits_until_the_slot_has_taken_the_last() {
        let lanes = Lanes::<u32>::default();
        let mut slot = lanes.open("flow/1".into());
        lanes.room("flow/1").await.unwrap().send(1);
        let next = tokio::time::timeout(Duration::from_millis(100), lanes.room("flow/1")).await;
        assert!(
            next.is_err(),
            "room for a second lane while the first waits"
        );
        assert_eq!(slot.recv().await, Some(1));
        let next = tokio::time::timeout(Duration::from_secs(5), lanes.room("flow/1")).await;
        next.expect("room once the slot took the first")
            .unwrap()
            .send(2);
        assert_eq!(slot.recv().await, Some(2));
    }

    /// No room in a slot that is not open, or that closes while a lane waits for room.
    #[tokio::test]
    async fn there_is_no_room_in_a_closed_slot() {
        let lanes = Lanes::<u32>::default();
        assert!(lanes.room("flow/1").await.is_none());
        let slot = lanes.open("flow/1".into());
        lanes.room("flow/1").await.unwrap().send(1);
        let waiting = lanes.room("flow/1");
        drop(slot);
        let room = tokio::time::timeout(Duration::from_secs(5), waiting).await;
        assert!(room.expect("in time").is_none());
    }
}
