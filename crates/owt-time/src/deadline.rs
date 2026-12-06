//! [`Deadline`]: a civil due date and the rule for when it is missed.
//!
//! "Due on D" means on time through the end of D in the owner's zone and overdue
//! from the first instant of D + 1 there. Periods are calendar days counted from a
//! civil start date (a request received on the 1st with 30 days is due on the
//! 31st), so daylight saving never moves a deadline.

use time::{Date, Duration, OffsetDateTime};

use crate::{Zone, day_bounds, local_date};

/// A civil due date.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Deadline {
    due: Date,
}

/// Where a [`Deadline`] stands on a given civil date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineStatus {
    /// Due on a later date, `days_left` calendar days away (1 means due tomorrow).
    OnTime {
        /// Calendar days until the due date.
        days_left: u32,
    },
    /// Due today: still on time until the zone's next midnight.
    DueToday,
    /// Missed: the due date was `days` calendar days ago (1 means it was yesterday).
    Overdue {
        /// Calendar days since the due date.
        days: u32,
    },
}

impl Deadline {
    /// Due on `due`.
    #[must_use]
    pub fn on(due: Date) -> Self {
        Self { due }
    }

    /// Due `days` calendar days after `start`: received on the 1st with 30 days,
    /// due on the 31st.
    #[must_use]
    pub fn after(start: Date, days: u32) -> Self {
        Self::on(start.saturating_add(Duration::days(i64::from(days))))
    }

    /// The same deadline moved `days` calendar days later (an extension).
    #[must_use]
    pub fn extended(self, days: u32) -> Self {
        Self::after(self.due, days)
    }

    /// The due date.
    #[must_use]
    pub fn due(self) -> Date {
        self.due
    }

    /// Where the deadline stands on civil date `today` (from [`crate::today`]).
    #[must_use]
    pub fn status(self, today: Date) -> DeadlineStatus {
        let diff = (self.due - today).whole_days();
        let days = u32::try_from(diff.unsigned_abs()).unwrap_or(u32::MAX);
        match diff {
            0 => DeadlineStatus::DueToday,
            d if d > 0 => DeadlineStatus::OnTime { days_left: days },
            _ => DeadlineStatus::Overdue { days },
        }
    }

    /// Where the deadline stands at `instant` for an owner in `zone`.
    #[must_use]
    pub fn status_at(self, instant: OffsetDateTime, zone: &Zone) -> DeadlineStatus {
        self.status(local_date(instant, zone))
    }

    /// Whether the deadline is missed on civil date `today`.
    #[must_use]
    pub fn is_overdue(self, today: Date) -> bool {
        today > self.due
    }

    /// The first instant at which the deadline is missed: the start of the day after
    /// the due date in `zone`. For a query, `now() >= $overdue_from`.
    #[must_use]
    pub fn overdue_from(self, zone: &Zone) -> OffsetDateTime {
        day_bounds(self.due, zone).end
    }
}

#[cfg(test)]
mod tests {
    use time::macros::{date, datetime};

    use super::*;

    #[test]
    fn calendar_days_from_the_start_date() {
        assert_eq!(
            Deadline::after(date!(2027 - 01 - 01), 30).due(),
            date!(2027 - 01 - 31)
        );
        assert_eq!(
            Deadline::after(date!(2027 - 02 - 20), 30).due(),
            date!(2027 - 03 - 22)
        );
        // Across the spring change: still whole days.
        assert_eq!(
            Deadline::after(date!(2027 - 03 - 01), 30).due(),
            date!(2027 - 03 - 31)
        );
        assert_eq!(
            Deadline::after(date!(2027 - 01 - 01), 30)
                .extended(30)
                .due(),
            date!(2027 - 03 - 02)
        );
    }

    #[test]
    fn status_counts_days_either_side() {
        let d = Deadline::on(date!(2027 - 03 - 14));
        assert_eq!(
            d.status(date!(2027 - 03 - 12)),
            DeadlineStatus::OnTime { days_left: 2 }
        );
        assert_eq!(d.status(date!(2027 - 03 - 14)), DeadlineStatus::DueToday);
        assert_eq!(
            d.status(date!(2027 - 03 - 15)),
            DeadlineStatus::Overdue { days: 1 }
        );
        assert!(!d.is_overdue(date!(2027 - 03 - 14)));
        assert!(d.is_overdue(date!(2027 - 03 - 15)));
    }

    #[test]
    fn due_through_23_59_local_and_overdue_from_00_00() {
        let chicago = Zone::parse("America/Chicago").unwrap();
        // Due on the 23-hour spring day.
        let d = Deadline::on(date!(2027 - 03 - 14));
        // 23:59 CDT on the 14th is 04:59 UTC on the 15th.
        assert_eq!(
            d.status_at(datetime!(2027-03-15 04:59 UTC), &chicago),
            DeadlineStatus::DueToday
        );
        assert_eq!(
            d.status_at(datetime!(2027-03-15 05:00 UTC), &chicago),
            DeadlineStatus::Overdue { days: 1 }
        );
        assert_eq!(d.overdue_from(&chicago), datetime!(2027-03-15 05:00 UTC));
        // The same instant is already overdue in UTC: the zone decides.
        assert!(d.is_overdue(local_date(datetime!(2027-03-15 04:59 UTC), &Zone::utc())));
    }
}
