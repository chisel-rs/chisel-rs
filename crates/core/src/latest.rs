//! A value its owner changes and any number of readers follow: the status the client and the
//! server publish (decision 0010 §4).

use tokio::sync::watch;

/// The latest value of a `T`, read now or followed.
#[derive(Debug)]
pub struct Latest<T>(watch::Sender<T>);

impl<T: Clone + PartialEq> Latest<T> {
    pub fn new(value: T) -> Self {
        Latest(watch::Sender::new(value))
    }

    /// The value now.
    pub fn now(&self) -> T {
        self.0.borrow().clone()
    }

    /// A reader that gets the value now first, then each change.
    pub fn follow(&self) -> Follower<T> {
        let mut rx = self.0.subscribe();
        rx.mark_changed();
        Follower(rx)
    }

    /// Change the value to `value`; readers hear of it unless it is the value already.
    pub fn set(&self, value: T) {
        self.0.send_if_modified(|now| {
            let changed = *now != value;
            if changed {
                *now = value;
            }
            changed
        });
    }
}

/// A reader of a [`Latest`].
#[derive(Debug)]
pub struct Follower<T>(watch::Receiver<T>);

impl<T: Clone> Follower<T> {
    /// The next value: the one at [`Latest::follow`] first, then each change. A reader that
    /// falls behind skips to the latest. `None` once the [`Latest`] is dropped.
    pub async fn next(&mut self) -> Option<T> {
        self.0.changed().await.ok()?;
        Some(self.0.borrow_and_update().clone())
    }
}
