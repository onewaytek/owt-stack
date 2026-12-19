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
//!   gaps and folds made explicit and named policies: [`Resolved::for_entry`] for
//!   typed times (refuses both, with a message naming the offsets),
//!   [`Resolved::choose`] once a person picks, [`Resolved::compatible`] for computed
//!   times. A wall time `time` cannot represent is [`Resolved::OutOfRange`], never an
//!   instant read as UTC.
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
#![expect(
    clippy::disallowed_methods,
    reason = "owt-time is where an instant meets a zone: the calls the stack disallows elsewhere are its own"
)]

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
    // A day whose start is outside `time`'s range saturates to the end of the range
    // the date is nearest, rather than reading the wall time as UTC.
    resolve(convert::midnight(date), zone)
        .compatible()
        .unwrap_or(if date.year() < 0 {
            PrimitiveDateTime::MIN.assume_utc()
        } else {
            PrimitiveDateTime::MAX.assume_utc()
        })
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
    /// The wall time names an instant that `time` cannot represent: a year beyond
    /// ±9999, or a wall time within a zone's offset of either end of that range
    /// (`9999-12-31 23:30` in America/Chicago is `10000-01-01 05:30` UTC). No instant
    /// is given and none is guessed: the wall time is never read as UTC.
    OutOfRange {
        /// The wall time that was resolved.
        wall: PrimitiveDateTime,
    },
}

impl Resolved {
    /// The instant if exactly one exists; `None` for a gap, a fold or a wall time out
    /// of range.
    #[must_use]
    pub fn unique(self) -> Option<OffsetDateTime> {
        match self {
            Self::Unique(at) => Some(at),
            Self::Gap { .. } | Self::Fold { .. } | Self::OutOfRange { .. } => None,
        }
    }

    /// The policy for a time a person enters (a booking, an appointment, a scheduled
    /// send): only a wall time that happens exactly once is accepted.
    ///
    /// A gap is refused because the time never happens that day, and a fold because
    /// it happens twice and only the person knows which they meant. The error names
    /// both offsets (`2027-11-07 01:30 happens twice in America/Chicago: CDT (-05:00)
    /// or CST (-06:00)`), so the form can ask; once they answer, take that occurrence
    /// with [`Resolved::choose`].
    ///
    /// Postgres would not ask: `'2027-11-07 01:30'::timestamp AT TIME ZONE
    /// 'America/Chicago'` silently takes the *second* 01:30 (CST). Resolve typed times
    /// here and bind the instant; never let SQL resolve them.
    ///
    /// # Errors
    ///
    /// [`EntryError::Gap`] or [`EntryError::Fold`] when the wall time does not happen
    /// exactly once in `zone`; [`EntryError::OutOfRange`] when its instant is outside
    /// `time`'s range (see [`Resolved::OutOfRange`]). `zone` must be the zone the time was resolved in; it
    /// supplies the abbreviations and the wall time for the message.
    pub fn for_entry(self, zone: &Zone) -> Result<OffsetDateTime, EntryError> {
        match self {
            Self::Unique(at) => Ok(at),
            Self::Gap { earlier, later } => {
                // `earlier` reads the wall time with the offset after the jump, which is
                // the offset in force at `later`.
                let after = zone.offset_at(later);
                let wall = earlier.checked_to_offset(after).unwrap_or(earlier);
                Err(EntryError::Gap {
                    wall: PrimitiveDateTime::new(wall.date(), wall.time()),
                    zone: zone.clone(),
                    before: Label::at(zone, earlier),
                    after: Label::at(zone, later),
                })
            }
            Self::Fold { earlier, later } => Err(EntryError::Fold {
                wall: local_date_time(earlier, zone),
                zone: zone.clone(),
                earlier_label: Label::at(zone, earlier),
                later_label: Label::at(zone, later),
            }),
            Self::OutOfRange { wall } => Err(EntryError::OutOfRange {
                wall,
                zone: zone.clone(),
            }),
        }
    }

    /// The instant for an occurrence the person chose: the wall time itself when it
    /// happens once, the chosen one of a fold, and `None` for a gap (there is nothing
    /// to choose; ask for another time) or a wall time out of range.
    #[must_use]
    pub fn choose(self, occurrence: Occurrence) -> Option<OffsetDateTime> {
        match (self, occurrence) {
            (Self::Unique(at), _)
            | (Self::Fold { earlier: at, .. }, Occurrence::Earlier)
            | (Self::Fold { later: at, .. }, Occurrence::Later) => Some(at),
            (Self::Gap { .. } | Self::OutOfRange { .. }, _) => None,
        }
    }

    /// The policy for a computed time (a day boundary, the next run of a local-time
    /// job): fails only for a wall time out of range. A gap moves forward by its length
    /// (02:30 becomes 03:30); a fold takes its first occurrence. This is jiff's and
    /// RFC 5545's "compatible" choice, and Postgres's for a gap.
    ///
    /// `None` only for [`Resolved::OutOfRange`], where no instant exists to choose.
    #[must_use]
    pub fn compatible(self) -> Option<OffsetDateTime> {
        match self {
            Self::Unique(at) | Self::Gap { later: at, .. } | Self::Fold { earlier: at, .. } => {
                Some(at)
            }
            Self::OutOfRange { .. } => None,
        }
    }
}

/// Which occurrence of a repeated wall time a person chose; see [`Resolved::choose`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Occurrence {
    /// The first, at the offset before clocks were set back (`CDT`).
    Earlier,
    /// The second, at the offset after (`CST`).
    Later,
}

/// A zone's abbreviation and UTC offset at an instant, as a form shows them:
/// `CDT (-05:00)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label {
    /// The abbreviation (`CDT`), or a numeric one (`-03`) where the database has none.
    pub abbreviation: String,
    /// The UTC offset.
    pub offset: UtcOffset,
}

impl Label {
    fn at(zone: &Zone, instant: OffsetDateTime) -> Self {
        Self {
            abbreviation: zone.abbreviation_at(instant),
            offset: zone.offset_at(instant),
        }
    }
}

impl std::fmt::Display for Label {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (h, m, _) = self.offset.as_hms();
        let sign = if self.offset.is_negative() { '-' } else { '+' };
        write!(
            f,
            "{} ({sign}{:02}:{:02})",
            self.abbreviation,
            h.unsigned_abs(),
            m.unsigned_abs()
        )
    }
}

/// `2027-11-07 01:30` (seconds shown only when not zero).
struct Wall(PrimitiveDateTime);

impl std::fmt::Display for Wall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let t = self.0.time();
        write!(
            f,
            "{} {:02}:{:02}",
            fmt::date(self.0.date()),
            t.hour(),
            t.minute()
        )?;
        if t.second() != 0 {
            write!(f, ":{:02}", t.second())?;
        }
        Ok(())
    }
}

/// A wall time a person entered that does not name exactly one instant; see
/// [`Resolved::for_entry`]. The message is fit to show on the form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EntryError {
    /// The time never happens that day: clocks jumped over it.
    #[error(
        "{} does not exist in {zone}: clocks move forward from {before} to {after}",
        Wall(*wall)
    )]
    Gap {
        /// The wall time entered.
        wall: PrimitiveDateTime,
        /// The zone it was read in.
        zone: Zone,
        /// The zone's abbreviation and offset before the jump.
        before: Label,
        /// The zone's abbreviation and offset after the jump.
        after: Label,
    },
    /// The time happens twice: clocks were set back over it. Ask which.
    #[error(
        "{} happens twice in {zone}: {earlier_label} or {later_label}",
        Wall(*wall)
    )]
    Fold {
        /// The wall time entered.
        wall: PrimitiveDateTime,
        /// The zone it was read in.
        zone: Zone,
        /// The zone's abbreviation and offset at the first occurrence.
        earlier_label: Label,
        /// The zone's abbreviation and offset at the second occurrence.
        later_label: Label,
    },
    /// The time's instant is outside the range `time` represents (years ±9999).
    #[error(
        "{} in {zone} is outside the supported range of dates (years -9999 to 9999)",
        Wall(*wall)
    )]
    OutOfRange {
        /// The wall time entered.
        wall: PrimitiveDateTime,
        /// The zone it was read in.
        zone: Zone,
    },
}

/// What wall-clock time `local` names in `zone`; see [`Resolved`] for the gap and
/// fold cases and the two policies.
///
/// A wall time whose instant `time` cannot represent (a year beyond ±9999, or within a
/// zone's offset of either end of that range) is [`Resolved::OutOfRange`], never an
/// instant read as UTC.
#[must_use]
pub fn resolve(local: PrimitiveDateTime, zone: &Zone) -> Resolved {
    let read = |offset: jiff::tz::Offset| -> Option<OffsetDateTime> {
        local
            .assume_offset(convert::utc_offset(offset))
            .checked_to_offset(UtcOffset::UTC)
    };
    let Some(civil) = convert::civil(local) else {
        return Resolved::OutOfRange { wall: local };
    };
    let resolved = match zone.tz().to_ambiguous_timestamp(civil).offset() {
        AmbiguousOffset::Unambiguous { offset } => read(offset).map(Resolved::Unique),
        AmbiguousOffset::Gap { before, after } => read(after)
            .zip(read(before))
            .map(|(earlier, later)| Resolved::Gap { earlier, later }),
        AmbiguousOffset::Fold { before, after } => read(before)
            .zip(read(after))
            .map(|(earlier, later)| Resolved::Fold { earlier, later }),
    };
    resolved.unwrap_or(Resolved::OutOfRange { wall: local })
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
        let gap = resolve(datetime!(2027-03-14 02:30), &z)
            .for_entry(&z)
            .unwrap_err();
        assert_eq!(
            gap.to_string(),
            "2027-03-14 02:30 does not exist in America/Chicago: \
             clocks move forward from CST (-06:00) to CDT (-05:00)"
        );
        assert_eq!(
            resolve(datetime!(2027-03-14 02:30), &z).choose(Occurrence::Earlier),
            None
        );
        assert_eq!(
            local_date_time(
                resolve(datetime!(2027-03-14 02:30), &z)
                    .compatible()
                    .unwrap(),
                &z
            ),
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
        let err = fold.for_entry(&z).unwrap_err();
        assert_eq!(
            err.to_string(),
            "2027-11-07 01:30 happens twice in America/Chicago: CDT (-05:00) or CST (-06:00)"
        );
        let EntryError::Fold {
            earlier_label,
            later_label,
            ..
        } = err
        else {
            panic!("a fold");
        };
        assert_eq!(
            (
                earlier_label.abbreviation.as_str(),
                later_label.abbreviation.as_str()
            ),
            ("CDT", "CST")
        );
        let earlier = datetime!(2027-11-07 06:30 UTC);
        assert_eq!(fold.choose(Occurrence::Earlier), Some(earlier));
        assert_eq!(
            fold.choose(Occurrence::Later),
            Some(datetime!(2027-11-07 07:30 UTC))
        );
        assert_eq!(fold.compatible(), Some(earlier));
        let plain = resolve(datetime!(2027-07-04 15:00), &z);
        assert_eq!(plain.for_entry(&z), Ok(datetime!(2027-07-04 20:00 UTC)));
        assert_eq!(plain.choose(Occurrence::Later), plain.unique());
        assert_eq!(fold.unique(), None);
        assert_eq!(
            resolve(datetime!(2027-07-04 15:00), &z).unique(),
            Some(datetime!(2027-07-04 20:00 UTC))
        );
    }

    #[test]
    fn a_wall_time_past_the_high_end_is_out_of_range_not_utc() {
        // 9999-12-31 23:30 in Chicago is 10000-01-01 05:30 UTC, past `time`'s range.
        let z = chicago();
        let wall = datetime!(9999-12-31 23:30);
        let resolved = resolve(wall, &z);
        assert_eq!(resolved, Resolved::OutOfRange { wall });
        assert_eq!(resolved.unique(), None);
        assert_eq!(resolved.compatible(), None);
        assert_eq!(resolved.choose(Occurrence::Earlier), None);
        assert_eq!(resolved.choose(Occurrence::Later), None);
        let err = resolved.for_entry(&z).unwrap_err();
        assert!(matches!(err, EntryError::OutOfRange { wall: w, .. } if w == wall));
        // Six hours earlier still fits.
        assert_eq!(
            resolve(datetime!(9999-12-31 17:30), &z).unique(),
            Some(datetime!(9999-12-31 23:30 UTC))
        );
    }

    #[test]
    fn a_wall_time_before_the_low_end_is_out_of_range_not_utc() {
        // Tokyo is ahead of UTC (+09:18:59 before 1888): the start of year -9999 there
        // is before `time`'s first instant.
        let tokyo = Zone::parse("Asia/Tokyo").unwrap();
        let wall = datetime!(-9999-01-01 00:30);
        assert_eq!(resolve(wall, &tokyo), Resolved::OutOfRange { wall });
        assert!(matches!(
            resolve(wall, &tokyo).for_entry(&tokyo),
            Err(EntryError::OutOfRange { .. })
        ));
        // The same wall time in a zone behind UTC is an ordinary instant.
        let behind = resolve(wall, &chicago()).unique().unwrap();
        assert!(behind > PrimitiveDateTime::MIN.assume_utc());
    }

    #[test]
    fn day_bounds_saturate_at_the_ends_of_the_range() {
        let tokyo = Zone::parse("Asia/Tokyo").unwrap();
        let first = day_bounds(date!(-9999 - 01 - 01), &tokyo);
        assert_eq!(first.start, PrimitiveDateTime::MIN.assume_utc());
        let last = day_bounds(date!(9999 - 12 - 31), &chicago());
        assert_eq!(last.start, datetime!(9999-12-31 06:00 UTC));
        assert_eq!(last.end, PrimitiveDateTime::MAX.assume_utc());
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
