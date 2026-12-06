//! The time fixtures: the manual clock, the zones and DST days, and the time-column
//! check.

use std::sync::Arc;

use owt_test::clock::{ManualClock, local};
use owt_test::schema::TestSchema;
use owt_test::time_columns::time_column_violations;
use owt_test::zones::{AHEAD, BEHIND, CHICAGO, dst, for_each_zone};
use owt_time::{Clock, Deadline, DeadlineStatus, Resolved, Zone, day_bounds, resolve, today};
use time::Duration;
use time::macros::{date, datetime};

#[test]
fn clones_share_one_instant() {
    let clock = ManualClock::new(datetime!(2027-01-01 00:00 UTC));
    let app: Arc<dyn Clock> = Arc::new(clock.clone());
    clock.advance(Duration::hours(36));
    assert_eq!(app.now(), datetime!(2027-01-02 12:00 UTC));
    clock.set(datetime!(2026-12-31 23:00 UTC));
    assert_eq!(app.now(), datetime!(2026-12-31 23:00 UTC));
}

#[test]
fn ahead_and_behind_never_share_a_date() {
    let clock = ManualClock::new(datetime!(2027-06-01 00:00 UTC));
    for hour in 0..24 {
        assert_ne!(
            today(&clock, &AHEAD),
            today(&clock, &BEHIND),
            "{hour}:00 UTC"
        );
        clock.advance(Duration::hours(1));
    }
}

#[test]
fn dst_fixtures_are_23_and_25_hour_days() {
    for t in [dst::CHICAGO_SPRING_2027, dst::CHICAGO_FALL_2027] {
        let zone = Zone::parse(t.zone).unwrap();
        let day = day_bounds(t.date, &zone);
        assert_eq!(day.end - day.start, Duration::hours(t.hours), "{t:?}");
        assert!(!matches!(
            resolve(t.date.with_time(t.at), &zone),
            Resolved::Unique(_)
        ));
    }
}

#[test]
#[should_panic(expected = "does not exist")]
fn local_refuses_a_time_in_the_gap() {
    let _ = local(dst::CHICAGO_SPRING_2027.date, 2, 30, &CHICAGO);
}

#[test]
fn a_deadline_holds_until_local_midnight_in_every_zone() {
    for_each_zone(|zone| {
        let due = date!(2027 - 03 - 14);
        let clock = ManualClock::at_local(due, 23, 59, zone);
        let deadline = Deadline::on(due);
        assert_eq!(
            deadline.status(today(&clock, zone)),
            DeadlineStatus::DueToday,
            "{zone}"
        );
        clock.advance(Duration::minutes(1));
        assert!(deadline.is_overdue(today(&clock, zone)), "{zone}");
    });
}

#[tokio::test]
async fn naive_timestamp_and_timetz_columns_are_found() {
    let Some(schema) = TestSchema::create(env!("CARGO_MANIFEST_DIR")).await else {
        return;
    };
    sqlx::raw_sql(
        "CREATE TABLE visits (id int, at timestamptz, on_day date, opens time, \
         starts_local timestamp, legacy timestamp, bad timetz)",
    )
    .execute(schema.pool())
    .await
    .unwrap();
    let found = time_column_violations(schema.pool(), &["visits.starts_local"]).await;
    assert_eq!(
        found,
        [
            "visits.bad (time with time zone)",
            "visits.legacy (timestamp without time zone)",
        ]
    );
    let allowed = ["visits.starts_local", "visits.legacy"];
    let rest = time_column_violations(schema.pool(), &allowed).await;
    assert_eq!(rest, ["visits.bad (time with time zone)"]);
    schema.close().await;
}
