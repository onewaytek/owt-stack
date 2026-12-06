//! Civil time for apps on owt-stack.
//!
//! One rule governs the crate: **an instant becomes a date only through an explicit
//! zone, and "now" becomes "today" only through an explicit zone.** Instants are
//! `time::OffsetDateTime` (stored as `timestamptz`), civil dates are `time::Date`
//! (stored as `date`), and every conversion between them names a [`Zone`]. Rules
//! stated in days (a deadline, a validity window, a business day, an age) are
//! computed on civil dates in that zone, never by adding hours to an instant.
//!
//! * [`Zone`]: a validated IANA zone name, with sqlx (`sqlx` feature) and serde
//!   (`serde` feature) support as text.
//! * [`Clock`] and [`SystemClock`]: the one source of "now", injected where a rule
//!   depends on the day, so a test can stand at 23:59 local on a due date.
//! * [`today`], [`local_date`], [`local_date_time`], [`in_zone`]: instant to civil.
//! * [`day_bounds`], [`range_bounds`]: civil dates to half-open instant ranges for
//!   index-friendly `ts >= $1 AND ts < $2` queries. A day is 23, 24 or 25 hours.
//! * [`resolve`] and [`Resolved`]: civil date-time to instant, with daylight-saving
//!   gaps and folds made explicit and two named policies.
//! * [`Deadline`]: "due on" a date, overdue from the next local midnight.
//! * [`Calendar`]: open weekdays minus closures; business-day counts and
//!   arithmetic, and [`calendar::us_federal_holidays`] to seed closures.
//! * [`week_of`], [`age_on`]: calendar helpers.
//! * [`sql`]: the canonical Postgres fragments for "today" and day bounds in a zone.
//! * [`fmt`]: zone-labelled renderings and RFC 3339.
//!
//! The zone rules are jiff's bundled copy of the tz database, compiled into the
//! binary, so they do not depend on the container image; a test checks that they
//! agree with Postgres.

pub mod calendar;
mod convert;
pub mod deadline;
pub mod fmt;
pub mod sql;
mod zone;

use std::ops::Range;
use std::sync::Arc;

use jiff::tz::AmbiguousOffset;
use time::{Date, Duration, OffsetDateTime, PrimitiveDateTime, UtcOffset, Weekday};

pub use calendar::Calendar;
pub use deadline::{Deadline, DeadlineStatus};
pub use zone::{Zone, ZoneError};

/// The source of the current instant.
///
/// Code whose answer depends on the day (deadlines, validity windows, "today"
/// pages) takes a clock instead of reading the system's, so a test can put it at
/// any instant, such as one minute before local midnight on a daylight-saving day.
/// Bookkeeping instants a database records itself (`DEFAULT now()`) stay on the
/// database's clock.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// The current instant.
    fn now(&self) -> OffsetDateTime;
}

/// The operating system's clock: the only reader of it on owt-stack.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

impl<C: Clock + ?Sized> Clock for &C {
    fn now(&self) -> OffsetDateTime {
        (**self).now()
    }
}

impl<C: Clock + ?Sized> Clock for Arc<C> {
    fn now(&self) -> OffsetDateTime {
        (**self).now()
    }
}

impl<C: Clock + ?Sized> Clock for Box<C> {
    fn now(&self) -> OffsetDateTime {
        (**self).now()
    }
}

/// The civil date it is now in `zone`: "the practice's today".
pub fn today(clock: &(impl Clock + ?Sized), zone: &Zone) -> Date {
    local_date(clock.now(), zone)
}

/// The same instant as `instant`, with its offset set to `zone`'s offset at that
/// instant, so its date, hour and minute are `zone`'s wall clock.
#[must_use]
pub fn in_zone(instant: OffsetDateTime, zone: &Zone) -> OffsetDateTime {
    instant
        .checked_to_offset(zone.offset_at(instant))
        .unwrap_or(instant)
}

/// The civil date `instant` falls on in `zone`.
#[must_use]
pub fn local_date(instant: OffsetDateTime, zone: &Zone) -> Date {
    in_zone(instant, zone).date()
}

/// The wall-clock date and time `instant` shows in `zone`.
#[must_use]
pub fn local_date_time(instant: OffsetDateTime, zone: &Zone) -> PrimitiveDateTime {
    let local = in_zone(instant, zone);
    PrimitiveDateTime::new(local.date(), local.time())
}

/// The instants of civil date `date` in `zone`, half-open: `start` is the first
/// instant of the day, `end` the first of the next.
///
/// The span is 23, 24 or 25 hours on daylight-saving days (other lengths in the few
/// zones with half-hour shifts), so never compute `end` as `start + 24 h`. Where a
/// transition skips midnight itself, `start` is the first instant that exists on
/// the day, as Postgres's `date::timestamp AT TIME ZONE zone` gives. Both bounds
/// carry the UTC offset.
#[must_use]
pub fn day_bounds(date: Date, zone: &Zone) -> Range<OffsetDateTime> {
    range_bounds(date, date, zone)
}

/// The instants from the start of `from` to the end of `to_inclusive` in `zone`,
/// half-open. Empty (at the start of `from`) when `to_inclusive` is before `from`.
#[must_use]
pub fn range_bounds(from: Date, to_inclusive: Date, zone: &Zone) -> Range<OffsetDateTime> {
    let start = day_start(from, zone);
    if to_inclusive < from {
        return start..start;
    }
    let end = to_inclusive
        .next_day()
        .map_or(PrimitiveDateTime::MAX.assume_utc(), |next| {
            day_start(next, zone)
        });
    start..end
}

fn day_start(date: Date, zone: &Zone) -> OffsetDateTime {
    resolve(convert::midnight(date), zone).compatible()
}

/// What a wall-clock date and time names in a zone.
///
/// Every instant carries the UTC offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolved {
    /// One instant shows this wall time: the case on every day but two a year.
    Unique(OffsetDateTime),
    /// The wall time never happens: clocks jumped over it (spring forward;
    /// 2027-03-14 02:30 in America/Chicago). The two candidates read the wall time
    /// with each offset: `earlier` with the offset after the jump (01:30 on the
    /// clock), `later` with the offset before it (03:30 on the clock).
    Gap {
        /// The wall time read with the offset in force after the jump.
        earlier: OffsetDateTime,
        /// The wall time read with the offset in force before the jump: what jiff,
        /// Postgres and RFC 5545 choose.
        later: OffsetDateTime,
    },
    /// The wall time happens twice: clocks were set back over it (fall back;
    /// 2027-11-07 01:30 in America/Chicago, first CDT then CST).
    Fold {
        /// The first occurrence, at the offset before the change.
        earlier: OffsetDateTime,
        /// The second occurrence, at the offset after the change.
        later: OffsetDateTime,
    },
}

impl Resolved {
    /// The instant if exactly one exists; `None` for a gap or a fold.
    #[must_use]
    pub fn unique(self) -> Option<OffsetDateTime> {
        match self {
            Self::Unique(at) => Some(at),
            Self::Gap { .. } | Self::Fold { .. } => None,
        }
    }

    /// The policy for a time a person enters (a booking, a scheduled send): a gap is
    /// refused (`None`, so the form says the time does not exist that day) and a
    /// fold takes its first occurrence (the form may say so).
    ///
    /// Postgres disagrees on folds: `'2027-11-07 01:30'::timestamp AT TIME ZONE
    /// 'America/Chicago'` is the *second* 01:30 (CST), this is the first (CDT). Resolve
    /// typed times here and bind the instant; never let SQL resolve them.
    #[must_use]
    pub fn for_entry(self) -> Option<OffsetDateTime> {
        match self {
            Self::Unique(at) | Self::Fold { earlier: at, .. } => Some(at),
            Self::Gap { .. } => None,
        }
    }

    /// The policy for a computed time (a day boundary, the next run of a local-time
    /// job): never fails. A gap moves forward by its length (02:30 becomes 03:30); a
    /// fold takes its first occurrence. This is jiff's and RFC 5545's "compatible"
    /// choice, and Postgres's for a gap.
    #[must_use]
    pub fn compatible(self) -> OffsetDateTime {
        match self {
            Self::Unique(at) | Self::Gap { later: at, .. } | Self::Fold { earlier: at, .. } => at,
        }
    }
}

/// What wall-clock time `local` names in `zone`; see [`Resolved`] for the gap and
/// fold cases and the two policies.
#[must_use]
pub fn resolve(local: PrimitiveDateTime, zone: &Zone) -> Resolved {
    let read = |offset: jiff::tz::Offset| -> OffsetDateTime {
        let utc = convert::utc_offset(offset);
        local
            .assume_offset(utc)
            .checked_to_offset(UtcOffset::UTC)
            .unwrap_or_else(|| local.assume_utc())
    };
    let Some(civil) = convert::civil(local) else {
        return Resolved::Unique(read(jiff::tz::Offset::UTC));
    };
    match zone.tz().to_ambiguous_timestamp(civil).offset() {
        AmbiguousOffset::Unambiguous { offset } => Resolved::Unique(read(offset)),
        AmbiguousOffset::Gap { before, after } => Resolved::Gap {
            earlier: read(after),
            later: read(before),
        },
        AmbiguousOffset::Fold { before, after } => Resolved::Fold {
            earlier: read(before),
            later: read(after),
        },
    }
}

/// The week that contains `date`, as the seven civil dates from the last
/// `first_weekday` on or before it, half-open.
#[must_use]
pub fn week_of(date: Date, first_weekday: Weekday) -> Range<Date> {
    let back = (7 + date.weekday().number_days_from_monday()
        - first_weekday.number_days_from_monday())
        % 7;
    let start = date.saturating_sub(Duration::days(i64::from(back)));
    start..start.saturating_add(Duration::days(7))
}

/// Age in whole years on `on` for someone born on `dob`: the count rises on the
/// birthday itself. Someone born on 29 February turns a year older on 1 March in a
/// common year. Zero when `on` is before `dob`.
#[must_use]
pub fn age_on(dob: Date, on: Date) -> u8 {
    let mut years = on.year() - dob.year();
    if (u8::from(on.month()), on.day()) < (u8::from(dob.month()), dob.day()) {
        years -= 1;
    }
    u8::try_from(years.max(0)).unwrap_or(u8::MAX)
}

#[cfg(test)]
mod tests {
    use time::macros::{date, datetime};

    use super::*;

    fn chicago() -> Zone {
        Zone::parse("America/Chicago").unwrap()
    }

    #[derive(Debug)]
    struct At(OffsetDateTime);
    impl Clock for At {
        fn now(&self) -> OffsetDateTime {
            self.0
        }
    }

    #[test]
    fn today_is_the_zones_date_not_utcs() {
        // 23:30 in Chicago on 2027-03-13 is already 2027-03-14 in UTC.
        let clock = At(datetime!(2027-03-14 05:30 UTC));
        assert_eq!(today(&clock, &chicago()), date!(2027 - 03 - 13));
        assert_eq!(today(&clock, &Zone::utc()), date!(2027 - 03 - 14));
        let ahead = Zone::parse("Pacific/Kiritimati").unwrap();
        assert_eq!(today(&clock, &ahead), date!(2027 - 03 - 14));
        let dyn_clock: Arc<dyn Clock> = Arc::new(At(datetime!(2027-03-14 05:30 UTC)));
        assert_eq!(today(&dyn_clock, &chicago()), date!(2027 - 03 - 13));
    }

    #[test]
    fn day_bounds_are_23_24_and_25_hours() {
        let z = chicago();
        let spring = day_bounds(date!(2027 - 03 - 14), &z);
        assert_eq!(spring.start, datetime!(2027-03-14 06:00 UTC));
        assert_eq!(spring.end, datetime!(2027-03-15 05:00 UTC));
        assert_eq!(spring.end - spring.start, Duration::hours(23));
        let fall = day_bounds(date!(2027 - 11 - 07), &z);
        assert_eq!(fall.start, datetime!(2027-11-07 05:00 UTC));
        assert_eq!(fall.end - fall.start, Duration::hours(25));
        let plain = day_bounds(date!(2027 - 06 - 01), &z);
        assert_eq!(plain.end - plain.start, Duration::hours(24));
    }

    #[test]
    fn a_skipped_midnight_starts_the_day_when_clocks_resume() {
        // Santiago springs forward at midnight: 2027-09-05 00:00 does not exist and
        // the day starts at 01:00 -03.
        let santiago = Zone::parse("America/Santiago").unwrap();
        assert!(matches!(
            resolve(datetime!(2027-09-05 00:00), &santiago),
            Resolved::Gap { .. }
        ));
        let day = day_bounds(date!(2027 - 09 - 05), &santiago);
        assert_eq!(day.start, datetime!(2027-09-05 04:00 UTC));
        assert_eq!(
            local_date_time(day.start, &santiago),
            datetime!(2027-09-05 01:00)
        );
        assert_eq!(day.end - day.start, Duration::hours(23));
    }

    #[test]
    fn a_repeated_midnight_starts_the_day_at_its_first_occurrence() {
        // The Azores fall back from 01:00 to 00:00: 2027-10-31 00:00 happens twice,
        // and the day starts at the first (00:00 UTC, still on summer time).
        let azores = Zone::parse("Atlantic/Azores").unwrap();
        assert!(matches!(
            resolve(datetime!(2027-10-31 00:00), &azores),
            Resolved::Fold { .. }
        ));
        let day = day_bounds(date!(2027 - 10 - 31), &azores);
        assert_eq!(day.start, datetime!(2027-10-31 00:00 UTC));
        assert_eq!(day.end - day.start, Duration::hours(25));
        let before = day_bounds(date!(2027 - 10 - 30), &azores);
        assert_eq!(before.end, day.start);
        assert_eq!(before.end - before.start, Duration::hours(24));
    }

    #[test]
    fn range_bounds_span_whole_days_and_empty_when_reversed() {
        let z = chicago();
        let r = range_bounds(date!(2027 - 03 - 01), date!(2027 - 03 - 31), &z);
        assert_eq!(r.start, datetime!(2027-03-01 06:00 UTC));
        assert_eq!(r.end, datetime!(2027-04-01 05:00 UTC));
        let empty = range_bounds(date!(2027 - 03 - 02), date!(2027 - 03 - 01), &z);
        assert!(empty.is_empty());
    }

    #[test]
    fn gaps_and_folds_are_explicit() {
        let z = chicago();
        assert_eq!(
            resolve(datetime!(2027-03-14 02:30), &z),
            Resolved::Gap {
                earlier: datetime!(2027-03-14 07:30 UTC),
                later: datetime!(2027-03-14 08:30 UTC),
            }
        );
        assert_eq!(resolve(datetime!(2027-03-14 02:30), &z).for_entry(), None);
        assert_eq!(
            local_date_time(resolve(datetime!(2027-03-14 02:30), &z).compatible(), &z),
            datetime!(2027-03-14 03:30)
        );
        let fold = resolve(datetime!(2027-11-07 01:30), &z);
        assert_eq!(
            fold,
            Resolved::Fold {
                earlier: datetime!(2027-11-07 06:30 UTC),
                later: datetime!(2027-11-07 07:30 UTC),
            }
        );
        assert_eq!(fold.for_entry(), Some(datetime!(2027-11-07 06:30 UTC)));
        assert_eq!(fold.unique(), None);
        assert_eq!(
            resolve(datetime!(2027-07-04 15:00), &z).unique(),
            Some(datetime!(2027-07-04 20:00 UTC))
        );
    }

    #[test]
    fn weeks_start_on_the_chosen_day() {
        // 2027-03-17 is a Wednesday.
        let w = week_of(date!(2027 - 03 - 17), Weekday::Monday);
        assert_eq!(w, date!(2027 - 03 - 15)..date!(2027 - 03 - 22));
        let w = week_of(date!(2027 - 03 - 17), Weekday::Sunday);
        assert_eq!(w, date!(2027 - 03 - 14)..date!(2027 - 03 - 21));
        let w = week_of(date!(2027 - 03 - 14), Weekday::Sunday);
        assert_eq!(w.start, date!(2027 - 03 - 14));
    }

    #[test]
    fn age_rises_on_the_birthday() {
        let dob = date!(2010 - 06 - 15);
        assert_eq!(age_on(dob, date!(2027 - 06 - 14)), 16);
        assert_eq!(age_on(dob, date!(2027 - 06 - 15)), 17);
        assert_eq!(age_on(date!(2008 - 02 - 29), date!(2027 - 02 - 28)), 18);
        assert_eq!(age_on(date!(2008 - 02 - 29), date!(2027 - 03 - 01)), 19);
        assert_eq!(age_on(dob, date!(2000 - 01 - 01)), 0);
    }
}
