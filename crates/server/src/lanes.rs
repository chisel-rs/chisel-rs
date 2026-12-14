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
    /// before. The slot closes when the receiver is dropped.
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
}
