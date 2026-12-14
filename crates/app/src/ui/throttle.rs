//! The per-listener bucket of failed tokens.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A bucket of `burst` failures, refilled by one every `refill`. While it is empty, no token is
/// tried at all.
#[derive(Debug)]
pub(crate) struct Throttle {
    burst: u32,
    refill: Duration,
    state: Mutex<(u32, Instant)>,
}

impl Throttle {
    pub(crate) fn new(burst: u32, refill: Duration) -> Throttle {
        let burst = burst.max(1);
        Throttle {
            burst,
            refill: refill.max(Duration::from_millis(1)),
            state: Mutex::new((burst, Instant::now())),
        }
    }

    /// How long until a token is tried again, if the bucket is empty now.
    pub(crate) fn wait(&self) -> Option<Duration> {
        self.wait_at(Instant::now())
    }

    /// Takes one failure from the bucket.
    pub(crate) fn failed(&self) {
        self.failed_at(Instant::now());
    }

    /// [`Throttle::wait`] as of `now`.
    fn wait_at(&self, now: Instant) -> Option<Duration> {
        let mut state = self.state.lock().unwrap();
        self.top_up(&mut state, now);
        let (left, since) = *state;
        (left == 0).then(|| {
            self.refill
                .saturating_sub(now.saturating_duration_since(since))
        })
    }

    /// [`Throttle::failed`] as of `now`.
    fn failed_at(&self, now: Instant) {
        let mut state = self.state.lock().unwrap();
        self.top_up(&mut state, now);
        state.0 = state.0.saturating_sub(1);
    }

    fn top_up(&self, state: &mut (u32, Instant), now: Instant) {
        let (left, since) = *state;
        let earned = now.saturating_duration_since(since).as_nanos() / self.refill.as_nanos();
        if earned == 0 {
            return;
        }
        if left.saturating_add(u32::try_from(earned).unwrap_or(u32::MAX)) >= self.burst {
            *state = (self.burst, now);
        } else {
            let earned = earned as u32;
            *state = (left + earned, since + self.refill * earned);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bucket_empties_after_burst_failures_and_refills() {
        let throttle = Throttle::new(2, Duration::from_millis(50));
        let start = throttle.state.lock().unwrap().1;
        let at = |ms| start + Duration::from_millis(ms);
        assert!(throttle.wait_at(at(0)).is_none());
        throttle.failed_at(at(0));
        assert!(throttle.wait_at(at(0)).is_none());
        throttle.failed_at(at(0));
        assert_eq!(throttle.wait_at(at(10)), Some(Duration::from_millis(40)));
        assert!(throttle.wait_at(at(60)).is_none(), "one came back");
        throttle.failed_at(at(60));
        assert!(throttle.wait_at(at(60)).is_some(), "and only one");
        assert!(
            throttle.wait_at(at(500)).is_none(),
            "a long pause refills it"
        );
    }
}
