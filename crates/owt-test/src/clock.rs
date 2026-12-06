//! [`ManualClock`]: a clock a test sets and advances.

use std::sync::{Arc, Mutex, PoisonError};

use owt_time::{Clock, Zone};
use time::{Date, Duration, OffsetDateTime, PrimitiveDateTime, Time};

/// A [`Clock`] that stands still until the test moves it.
///
/// Clones share one instant, so a test keeps a clone and moves the clock the app
/// under test holds (as an `Arc<dyn Clock>`).
///
/// ```
/// use owt_test::clock::ManualClock;
/// use owt_test::zones::{dst, CHICAGO};
/// use owt_time::{today, Clock};
///
/// let clock = ManualClock::at_local(dst::CHICAGO_SPRING_2027.date, 23, 59, &CHICAGO);
/// assert_eq!(today(&clock, &CHICAGO), dst::CHICAGO_SPRING_2027.date);
/// clock.advance(time::Duration::minutes(1));
/// assert_eq!(today(&clock, &CHICAGO), dst::CHICAGO_SPRING_2027.date.next_day().unwrap());
/// ```
#[derive(Debug, Clone)]
pub struct ManualClock {
    now: Arc<Mutex<OffsetDateTime>>,
}

impl ManualClock {
    /// A clock standing at `instant`.
    #[must_use]
    pub fn new(instant: OffsetDateTime) -> Self {
        Self {
            now: Arc::new(Mutex::new(instant)),
        }
    }

    /// A clock standing at `hour:minute` on `date` in `zone` (the first occurrence
    /// in a fold; see [`local`]).
    #[must_use]
    pub fn at_local(date: Date, hour: u8, minute: u8, zone: &Zone) -> Self {
        Self::new(local(date, hour, minute, zone))
    }

    /// Moves the clock to `instant`, forwards or backwards.
    pub fn set(&self, instant: OffsetDateTime) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) = instant;
    }

    /// Moves the clock to `hour:minute` on `date` in `zone`.
    pub fn set_local(&self, date: Date, hour: u8, minute: u8, zone: &Zone) {
        self.set(local(date, hour, minute, zone));
    }

    /// Moves the clock forward by `by` (backward when negative).
    pub fn advance(&self, by: Duration) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        *now += by;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> OffsetDateTime {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The instant that shows `hour:minute` on `date` in `zone`, such as the evening of
/// a due date: `local(due, 23, 59, &zone)`. A time in a fold is its first
/// occurrence.
///
/// # Panics
///
/// If the time is not a valid time of day, or does not exist on that date in that
/// zone (a daylight-saving gap): a fixture that asks for one is a mistake.
#[must_use]
pub fn local(date: Date, hour: u8, minute: u8, zone: &Zone) -> OffsetDateTime {
    let wall = PrimitiveDateTime::new(
        date,
        Time::from_hms(hour, minute, 0).expect("a valid time of day"),
    );
    owt_time::resolve(wall, zone)
        .choose(owt_time::Occurrence::Earlier)
        .unwrap_or_else(|| panic!("{wall} does not exist in {zone}"))
}
