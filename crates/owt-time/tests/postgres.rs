//! The bundled tz database agrees with Postgres's on the zones and dates apps use.
//!
//! Needs a server at `DATABASE_URL`; skipped when it is unset. The queries read
//! nothing and create nothing, so no schema of their own is needed.

use owt_time::{Resolved, Zone, day_bounds, local_date, local_date_time, resolve, sql};
use sqlx::PgPool;
use time::macros::{date, datetime};
use time::{Date, Duration, OffsetDateTime, PrimitiveDateTime};

const ZONES: &[&str] = &[
    "UTC",
    "America/Chicago",
    "America/New_York",
    "America/Denver",
    "America/Phoenix",
    "America/Los_Angeles",
    "America/Anchorage",
    "America/Santiago",
    "Atlantic/Azores",
    "Pacific/Honolulu",
    "Pacific/Kiritimati",
    "Pacific/Pago_Pago",
    "Europe/London",
    "Europe/Berlin",
    "Asia/Kolkata",
    "Australia/Sydney",
    "Australia/Lord_Howe",
];

/// Daylight-saving days, and the days either side, across the zones above.
const DST_DAYS: &[Date] = &[
    date!(2026 - 03 - 08),
    date!(2026 - 11 - 01),
    date!(2027 - 03 - 13),
    date!(2027 - 03 - 14),
    date!(2027 - 03 - 15),
    date!(2027 - 03 - 28),
    date!(2027 - 04 - 04),
    date!(2027 - 09 - 05),
    date!(2027 - 10 - 03),
    date!(2027 - 10 - 31),
    date!(2027 - 11 - 06),
    date!(2027 - 11 - 07),
    date!(2027 - 11 - 08),
];

async fn pool() -> Option<PgPool> {
    let url = std::env::var("DATABASE_URL").ok()?;
    Some(PgPool::connect(&url).await.expect("DATABASE_URL connects"))
}

fn zones() -> Vec<String> {
    ZONES.iter().map(|z| (*z).to_owned()).collect()
}

#[tokio::test]
async fn offsets_agree_with_postgres() {
    let Some(pool) = pool().await else { return };
    // Every 5 days and 7 hours from 2020 to 2031: each hour of the day and every
    // season, in every zone.
    let mut instants = Vec::new();
    let mut at = datetime!(2020-01-01 00:00 UTC);
    while at < datetime!(2031-01-01 00:00 UTC) {
        instants.push(at);
        at += Duration::days(5) + Duration::hours(7);
    }
    let rows: Vec<(String, OffsetDateTime, PrimitiveDateTime)> = sqlx::query_as(
        "SELECT z, t, t AT TIME ZONE z FROM unnest($1::text[]) z, unnest($2::timestamptz[]) t",
    )
    .bind(zones())
    .bind(&instants)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), ZONES.len() * instants.len());
    let mismatches: Vec<_> = rows
        .iter()
        .filter_map(|(z, t, pg)| {
            let ours = local_date_time(*t, &Zone::parse(z).unwrap());
            (ours != *pg).then(|| format!("{z} at {t}: ours {ours}, postgres {pg}"))
        })
        .collect();
    assert!(
        mismatches.is_empty(),
        "{} mismatches: {mismatches:#?}",
        mismatches.len()
    );
}

#[tokio::test]
async fn day_bounds_agree_with_postgres() {
    let Some(pool) = pool().await else { return };
    let mut dates: Vec<Date> = DST_DAYS.to_vec();
    let mut d = date!(2025 - 01 - 01);
    while d < date!(2030 - 01 - 01) {
        dates.push(d);
        d += Duration::days(3);
    }
    let query = format!(
        "SELECT z, d, {}, {} FROM unnest($1::text[]) z, unnest($2::date[]) d",
        sql::day_start("d", "z"),
        sql::day_end("d", "z"),
    );
    let rows: Vec<(String, Date, OffsetDateTime, OffsetDateTime)> =
        sqlx::query_as(sqlx::AssertSqlSafe(query))
            .bind(zones())
            .bind(&dates)
            .fetch_all(&pool)
            .await
            .unwrap();
    let mut mismatches = Vec::new();
    for (z, d, start, end) in rows {
        let ours = day_bounds(d, &Zone::parse(&z).unwrap());
        if ours != (start..end) {
            mismatches.push(format!("{z} {d}: ours {ours:?}, postgres {start}..{end}"));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} mismatches: {mismatches:#?}",
        mismatches.len()
    );
}

#[tokio::test]
async fn today_agrees_with_postgres() {
    let Some(pool) = pool().await else { return };
    for name in ZONES {
        let zone = Zone::parse(name).unwrap();
        // One statement reads now() once, so both answers are for the same instant.
        let (now, pg_today, back): (OffsetDateTime, Date, Zone) =
            sqlx::query_as("SELECT now(), (now() AT TIME ZONE $1)::date, $1")
                .bind(&zone)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(local_date(now, &zone), pg_today, "{name}");
        assert_eq!(back, zone);
    }
}

#[tokio::test]
async fn sql_fragments_match_the_rust_bounds() {
    let Some(pool) = pool().await else { return };
    let zone = Zone::parse("America/Chicago").unwrap();
    let day = date!(2027 - 11 - 07);
    let sql = format!(
        "SELECT {}, {}, {}",
        sql::day_start("$1", "$2"),
        sql::day_end("$1", "$2"),
        sql::local_date("$3", "$2"),
    );
    let (start, end, local): (OffsetDateTime, OffsetDateTime, Date) =
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .bind(day)
            .bind(&zone)
            .bind(datetime!(2027-11-08 05:59 UTC))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(start..end, day_bounds(day, &zone));
    assert_eq!(local, day);
}

#[tokio::test]
async fn a_zone_column_refuses_what_is_not_a_zone() {
    let Some(pool) = pool().await else { return };
    let bad: Result<(Zone,), _> = sqlx::query_as("SELECT 'CST'::text").fetch_one(&pool).await;
    assert!(bad.is_err());
}

/// Postgres resolves a nonexistent or repeated wall time silently. This records its
/// choice beside ours, so the difference is known: for a gap it takes
/// [`Resolved::Gap`]'s `later` (our `compatible`); for a fold, the second occurrence
/// (`later`), where `compatible` takes the first and `for_entry` refuses it. Times a person types
/// are therefore resolved in Rust, never by `AT TIME ZONE` on the input.
#[tokio::test]
async fn postgres_gap_and_fold_choices_are_recorded() {
    let Some(pool) = pool().await else { return };
    let zone = Zone::parse("America/Chicago").unwrap();
    let (gap, fold): (OffsetDateTime, OffsetDateTime) = sqlx::query_as(
        "SELECT '2027-03-14 02:30'::timestamp AT TIME ZONE $1, \
                '2027-11-07 01:30'::timestamp AT TIME ZONE $1",
    )
    .bind(&zone)
    .fetch_one(&pool)
    .await
    .unwrap();
    let Resolved::Gap { later, .. } = resolve(datetime!(2027-03-14 02:30), &zone) else {
        panic!("2027-03-14 02:30 is in Chicago's spring gap");
    };
    assert_eq!(gap, later);
    let Resolved::Fold { later, .. } = resolve(datetime!(2027-11-07 01:30), &zone) else {
        panic!("2027-11-07 01:30 is in Chicago's fall fold");
    };
    assert_eq!(fold, later);
}

/// Where clocks fall back onto midnight, plain `date::timestamp AT TIME ZONE` takes the
/// second midnight and drops the day's first hour; [`sql::day_start`] and
/// [`day_bounds`] start at the first.
#[tokio::test]
async fn a_repeated_midnight_starts_the_day_at_its_first_occurrence() {
    let Some(pool) = pool().await else { return };
    let zone = Zone::parse("Atlantic/Azores").unwrap();
    let day = date!(2027 - 10 - 31);
    let query = format!(
        "SELECT $1::date::timestamp AT TIME ZONE $2, {}",
        sql::day_start("$1", "$2")
    );
    let (plain, fragment): (OffsetDateTime, OffsetDateTime) =
        sqlx::query_as(sqlx::AssertSqlSafe(query))
            .bind(day)
            .bind(&zone)
            .fetch_one(&pool)
            .await
            .unwrap();
    let bounds = day_bounds(day, &zone);
    assert_eq!(bounds.start, datetime!(2027-10-31 00:00 UTC));
    assert_eq!(fragment, bounds.start);
    assert_eq!(plain, datetime!(2027-10-31 01:00 UTC));
}
