//! [`Calendar`]: which civil dates are business days.
//!
//! A calendar is the owner's open weekdays minus explicit closures. It holds no
//! implicit holidays: an app builds it from its own tables (opening hours,
//! closures), and [`us_federal_holidays`] is a convenience for seeding closures, not
//! a rule applied behind the app's back.

use std::collections::BTreeSet;
use std::ops::{Bound, RangeInclusive};

use time::{Date, Duration, Month, Weekday};

/// Open weekdays and closed dates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Calendar {
    open: u8,
    closures: BTreeSet<Date>,
}

fn bit(day: Weekday) -> u8 {
    1 << day.number_days_from_monday()
}

impl Calendar {
    /// A calendar open on `open_weekdays`, with no closures.
    ///
    /// # Panics
    ///
    /// If `open_weekdays` is empty: no date would be a business day, and adding
    /// business days could never finish.
    #[must_use]
    pub fn new(open_weekdays: impl IntoIterator<Item = Weekday>) -> Self {
        let open = open_weekdays.into_iter().fold(0, |acc, d| acc | bit(d));
        assert!(open != 0, "a calendar needs at least one open weekday");
        Self {
            open,
            closures: BTreeSet::new(),
        }
    }

    /// Monday to Friday, with no closures.
    #[must_use]
    pub fn weekdays() -> Self {
        use Weekday::{Friday, Monday, Thursday, Tuesday, Wednesday};
        Self::new([Monday, Tuesday, Wednesday, Thursday, Friday])
    }

    /// This calendar with `dates` closed as well.
    #[must_use]
    pub fn with_closures(mut self, dates: impl IntoIterator<Item = Date>) -> Self {
        self.closures.extend(dates);
        self
    }

    /// This calendar with every observed US federal holiday that falls in `years`
    /// closed (see [`us_federal_holidays`]), including 31 December of the last year
    /// when it observes the next New Year's Day (a Saturday).
    #[must_use]
    pub fn with_us_federal_holidays(self, years: RangeInclusive<i32>) -> Self {
        let (first, last) = (*years.start(), *years.end());
        let observed = (first..=last.saturating_add(1))
            .flat_map(us_federal_holidays)
            .map(|h| h.observed)
            .filter(|d| (first..=last).contains(&d.year()));
        self.with_closures(observed)
    }

    /// Closes `date`.
    pub fn close(&mut self, date: Date) {
        self.closures.insert(date);
    }

    /// The closed dates.
    #[must_use]
    pub fn closures(&self) -> &BTreeSet<Date> {
        &self.closures
    }

    /// Whether `weekday` is an open weekday.
    #[must_use]
    pub fn is_open_weekday(&self, weekday: Weekday) -> bool {
        self.open & bit(weekday) != 0
    }

    /// Whether `date` is open: an open weekday and not closed.
    #[must_use]
    pub fn is_business_day(&self, date: Date) -> bool {
        self.is_open_weekday(date.weekday()) && !self.closures.contains(&date)
    }

    /// Business days after `from` up to and including `to`: exclusive of the start
    /// day, inclusive of the end day, so a request received on a Friday and answered
    /// the next Monday took one business day. Negative when `to` is before `from`.
    #[must_use]
    pub fn business_days_between(&self, from: Date, to: Date) -> i64 {
        if to < from {
            return -self.business_days_between(to, from);
        }
        let days = (to - from).whole_days();
        let open_per_week = i64::from(self.open.count_ones());
        let start = from.weekday();
        let rest = (1..=days % 7)
            .filter(|&k| self.is_open_weekday(start.nth_next(u8::try_from(k).unwrap_or(0))))
            .count();
        let closed = self
            .closures
            .range((Bound::Excluded(from), Bound::Included(to)))
            .filter(|d| self.is_open_weekday(d.weekday()))
            .count();
        (days / 7) * open_per_week + count(rest) - count(closed)
    }

    /// The date `n` business days after `date` (before it when `n` is negative);
    /// `date` itself when `n` is zero, open or not. Day by day, so meant for the
    /// spans deadlines use (days to months), not centuries.
    #[must_use]
    pub fn add_business_days(&self, date: Date, n: i64) -> Date {
        let step = |d: Date| {
            if n > 0 {
                d.next_day()
            } else {
                d.previous_day()
            }
        };
        let mut at = date;
        let mut left = n.unsigned_abs();
        while left > 0 {
            let Some(next) = step(at) else { return at };
            at = next;
            if self.is_business_day(at) {
                left -= 1;
            }
        }
        at
    }

    /// The first business day on or after `date`.
    #[must_use]
    pub fn next_business_day_from(&self, date: Date) -> Date {
        if self.is_business_day(date) {
            date
        } else {
            self.add_business_days(date, 1)
        }
    }
}

fn count(n: usize) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// A US federal holiday in a given year.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Holiday {
    /// Its name in 5 U.S.C. 6103(a).
    pub name: &'static str,
    /// The date the statute names.
    pub date: Date,
    /// The day federal offices close: the Friday before when `date` is a Saturday,
    /// the Monday after when it is a Sunday. New Year's Day on a Saturday is
    /// observed on 31 December of the year before.
    pub observed: Date,
}

/// The eleven US federal holidays of `year` (5 U.S.C. 6103(a)) under the current
/// statute, with their observed dates.
///
/// The current rules are applied to every year, including years before a holiday
/// existed (Juneteenth was added in 2021). Inauguration Day, a holiday only around
/// Washington, D.C., is not included.
#[must_use]
pub fn us_federal_holidays(year: i32) -> Vec<Holiday> {
    use Month::{December, February, January, July, June, May, November, October, September};
    use Weekday::{Monday, Thursday};
    let fixed = |m, d| Date::from_calendar_date(year, m, d).ok();
    let days = [
        ("New Year's Day", fixed(January, 1)),
        (
            "Birthday of Martin Luther King, Jr.",
            nth(year, January, Monday, 3),
        ),
        ("Washington's Birthday", nth(year, February, Monday, 3)),
        ("Memorial Day", last(year, May, Monday)),
        ("Juneteenth National Independence Day", fixed(June, 19)),
        ("Independence Day", fixed(July, 4)),
        ("Labor Day", nth(year, September, Monday, 1)),
        ("Columbus Day", nth(year, October, Monday, 2)),
        ("Veterans Day", fixed(November, 11)),
        ("Thanksgiving Day", nth(year, November, Thursday, 4)),
        ("Christmas Day", fixed(December, 25)),
    ];
    days.into_iter()
        .filter_map(|(name, date)| {
            let date = date?;
            let observed = match date.weekday() {
                Weekday::Saturday => date.previous_day()?,
                Weekday::Sunday => date.next_day()?,
                _ => date,
            };
            Some(Holiday {
                name,
                date,
                observed,
            })
        })
        .collect()
}

/// The `n`th `weekday` of `month` (1-based).
fn nth(year: i32, month: Month, weekday: Weekday, n: u8) -> Option<Date> {
    let first = Date::from_calendar_date(year, month, 1).ok()?;
    let ahead =
        (7 + weekday.number_days_from_monday() - first.weekday().number_days_from_monday()) % 7;
    first.checked_add(Duration::days(i64::from(ahead + 7 * (n - 1))))
}

/// The last `weekday` of `month`.
fn last(year: i32, month: Month, weekday: Weekday) -> Option<Date> {
    let end = Date::from_calendar_date(year, month, month.length(year)).ok()?;
    let back =
        (7 + end.weekday().number_days_from_monday() - weekday.number_days_from_monday()) % 7;
    end.checked_sub(Duration::days(i64::from(back)))
}

#[cfg(test)]
mod tests {
    use time::macros::date;

    use super::*;

    #[test]
    fn weekdays_skip_weekends_and_closures() {
        let cal = Calendar::weekdays().with_closures([date!(2027 - 03 - 17)]);
        // 2027-03-12 is a Friday.
        assert!(cal.is_business_day(date!(2027 - 03 - 12)));
        assert!(!cal.is_business_day(date!(2027 - 03 - 13)));
        assert!(!cal.is_business_day(date!(2027 - 03 - 17)));
        assert_eq!(
            cal.business_days_between(date!(2027 - 03 - 12), date!(2027 - 03 - 15)),
            1
        );
        assert_eq!(
            cal.business_days_between(date!(2027 - 03 - 12), date!(2027 - 03 - 19)),
            4
        );
        assert_eq!(
            cal.business_days_between(date!(2027 - 03 - 19), date!(2027 - 03 - 12)),
            -4
        );
        assert_eq!(
            cal.business_days_between(date!(2027 - 03 - 12), date!(2027 - 03 - 12)),
            0
        );
        assert_eq!(
            cal.add_business_days(date!(2027 - 03 - 12), 1),
            date!(2027 - 03 - 15)
        );
        assert_eq!(
            cal.add_business_days(date!(2027 - 03 - 16), 1),
            date!(2027 - 03 - 18)
        );
        assert_eq!(
            cal.add_business_days(date!(2027 - 03 - 15), -1),
            date!(2027 - 03 - 12)
        );
        assert_eq!(
            cal.add_business_days(date!(2027 - 03 - 13), 0),
            date!(2027 - 03 - 13)
        );
        assert_eq!(
            cal.next_business_day_from(date!(2027 - 03 - 13)),
            date!(2027 - 03 - 15)
        );
    }

    #[test]
    fn custom_open_days() {
        let cal = Calendar::new([Weekday::Tuesday, Weekday::Saturday]);
        assert!(cal.is_business_day(date!(2027 - 03 - 13)));
        assert!(!cal.is_business_day(date!(2027 - 03 - 15)));
        assert_eq!(
            cal.business_days_between(date!(2027 - 03 - 01), date!(2027 - 03 - 31)),
            9
        );
    }

    #[test]
    #[should_panic(expected = "at least one open weekday")]
    fn a_calendar_with_no_open_day_is_refused() {
        let _ = Calendar::new([]);
    }

    #[test]
    fn federal_holidays_2027() {
        let h = us_federal_holidays(2027);
        let observed: Vec<Date> = h.iter().map(|h| h.observed).collect();
        assert_eq!(
            observed,
            [
                date!(2027 - 01 - 01),
                date!(2027 - 01 - 18),
                date!(2027 - 02 - 15),
                date!(2027 - 05 - 31),
                date!(2027 - 06 - 18), // Saturday the 19th
                date!(2027 - 07 - 05), // Sunday the 4th
                date!(2027 - 09 - 06),
                date!(2027 - 10 - 11),
                date!(2027 - 11 - 11),
                date!(2027 - 11 - 25),
                date!(2027 - 12 - 24), // Saturday the 25th
            ]
        );
        // 2028-01-01 is a Saturday: observed on Friday 2027-12-31.
        assert_eq!(us_federal_holidays(2028)[0].observed, date!(2027 - 12 - 31));
        let cal = Calendar::weekdays().with_us_federal_holidays(2027..=2027);
        assert!(!cal.is_business_day(date!(2027 - 12 - 31)));
        assert!(!cal.is_business_day(date!(2027 - 11 - 25)));
        assert!(!cal.closures().iter().any(|d| d.year() != 2027));
        // 2022-01-01 was a Saturday: observed on Friday 2021-12-31, which belongs to a
        // 2021 calendar, not a 2022 one.
        let cal = Calendar::weekdays().with_us_federal_holidays(2022..=2022);
        assert!(cal.is_business_day(date!(2021 - 12 - 31)));
        assert!(!cal.is_business_day(date!(2022 - 12 - 26)));
    }
}
