//! Properties of day bounds, deadlines and calendars over many zones and dates.

use owt_time::{
    Calendar, Deadline, DeadlineStatus, Occurrence, Resolved, Zone, day_bounds, local_date, resolve,
};
use proptest::prelude::*;
use time::{Date, Duration, OffsetDateTime, Weekday};

const ZONES: &[&str] = &[
    "UTC",
    "America/Chicago",
    "America/New_York",
    "America/Santiago",
    "Pacific/Kiritimati",
    "Pacific/Pago_Pago",
    "Europe/London",
    "Asia/Kolkata",
    "Australia/Lord_Howe",
];

fn zone() -> impl Strategy<Value = Zone> {
    prop::sample::select(ZONES).prop_map(|z| Zone::parse(z).unwrap())
}

/// 1971 to 2099.
fn instant() -> impl Strategy<Value = OffsetDateTime> {
    (31_536_000_i64..4_102_444_800).prop_map(|s| OffsetDateTime::from_unix_timestamp(s).unwrap())
}

fn date() -> impl Strategy<Value = Date> {
    (2_441_318_i32..2_488_069).prop_map(|jd| Date::from_julian_day(jd).unwrap())
}

proptest! {
    // A fixed case count, so `PROPTEST_CASES` cannot stretch a CI run.
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn an_instant_lies_in_the_bounds_of_its_local_date(at in instant(), zone in zone()) {
        let bounds = day_bounds(local_date(at, &zone), &zone);
        prop_assert!(bounds.contains(&at), "{at} not in {bounds:?} ({zone})");
    }

    #[test]
    fn days_tile_the_timeline(d in date(), zone in zone()) {
        let today = day_bounds(d, &zone);
        let tomorrow = day_bounds(d.next_day().unwrap(), &zone);
        prop_assert_eq!(today.end, tomorrow.start);
        prop_assert_eq!(local_date(today.start, &zone), d);
        prop_assert_eq!(local_date(today.end - Duration::nanoseconds(1), &zone), d);
        let hours = (today.end - today.start).whole_minutes();
        prop_assert!((22 * 60..=26 * 60).contains(&hours), "{d} in {zone}: {hours} min");
    }

    #[test]
    fn compatible_resolution_round_trips_existing_wall_times(at in instant(), zone in zone()) {
        let local = owt_time::local_date_time(at, &zone);
        let resolved = resolve(local, &zone);
        // An existing wall time resolves to an instant that shows it: `at` itself, or
        // the other occurrence in a fold.
        prop_assert_eq!(owt_time::local_date_time(resolved.compatible().unwrap(), &zone), local);
        // Typed, it is accepted unless it happens twice; then `at` is one of the two
        // choices.
        if let Resolved::Fold { .. } = resolved {
            prop_assert!(resolved.for_entry(&zone).is_err());
            prop_assert!(
                resolved.choose(Occurrence::Earlier) == Some(at)
                    || resolved.choose(Occurrence::Later) == Some(at)
            );
        } else {
            prop_assert_eq!(resolved.for_entry(&zone), Ok(at));
        }
    }

    #[test]
    fn deadline_status_is_consistent(start in date(), days in 0_u32..400, offset in -500_i64..500) {
        let deadline = Deadline::after(start, days);
        prop_assert_eq!((deadline.due() - start).whole_days(), i64::from(days));
        let today = deadline.due() + Duration::days(offset);
        let status = deadline.status(today);
        prop_assert_eq!(deadline.is_overdue(today), matches!(status, DeadlineStatus::Overdue { .. }));
        match status {
            DeadlineStatus::DueToday => prop_assert_eq!(offset, 0),
            DeadlineStatus::OnTime { days_left } => prop_assert_eq!(-offset, i64::from(days_left)),
            DeadlineStatus::Overdue { days } => prop_assert_eq!(offset, i64::from(days)),
        }
    }

    #[test]
    fn business_day_counts_match_a_day_by_day_walk(
        from in date(),
        span in -120_i64..120,
        open in prop::collection::btree_set(0_u8..7, 1..=7),
        closed in prop::collection::vec(0_i64..120, 0..10),
    ) {
        let weekdays = open.iter().map(|&n| Weekday::Monday.nth_next(n));
        let cal = Calendar::new(weekdays)
            .with_closures(closed.iter().map(|&k| from + Duration::days(k - 60)));
        let to = from + Duration::days(span);
        let (lo, hi, sign) = if to < from { (to, from, -1) } else { (from, to, 1) };
        let mut walk = 0;
        let mut d = lo;
        while d < hi {
            d = d.next_day().unwrap();
            if cal.is_business_day(d) {
                walk += 1;
            }
        }
        prop_assert_eq!(cal.business_days_between(from, to), sign * walk);
    }

    #[test]
    fn adding_business_days_inverts_the_count(
        from in date(),
        n in 1_i64..60,
    ) {
        let cal = Calendar::weekdays().with_us_federal_holidays(1971..=2100);
        let to = cal.add_business_days(from, n);
        prop_assert!(cal.is_business_day(to));
        prop_assert_eq!(cal.business_days_between(from, to), n);
        let back = cal.add_business_days(to, -n);
        prop_assert_eq!(cal.business_days_between(back, to), n);
    }
}
