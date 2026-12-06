//! The canonical Postgres fragments for civil time, so apps stop hand-writing
//! `AT TIME ZONE`.
//!
//! Each function takes SQL expressions (a bind parameter such as `$1`, a column
//! such as `p.timezone`) and returns a fragment to splice into a statement written
//! by the developer. The arguments are SQL, not data: never pass user input to
//! them; bind a zone name as a parameter and pass the parameter's placeholder.
//!
//! Prefer computing "today" in Rust with [`crate::today`] and binding it; [`today`]
//! is for set-based statements that span owners in several zones. One statement
//! uses one or the other, never both. None of these reads the session's
//! `TimeZone`.
//!
//! Never resolve a wall time a person typed with `'…'::timestamp AT TIME ZONE z`:
//! where the time happens twice (the repeated hour when clocks fall back), Postgres
//! silently takes the **second** occurrence, while [`crate::Resolved::compatible`]
//! takes the first and [`crate::Resolved::for_entry`] refuses it so the person can
//! choose; the same input would name instants an hour apart in SQL and in Rust.
//! Where the time never happens, Postgres moves it forward like `compatible`. Resolve input in Rust with [`crate::resolve`] and bind the
//! instant.

/// The civil date it is now in zone `zone`: `(now() AT TIME ZONE zone)::date`.
#[must_use]
pub fn today(zone: &str) -> String {
    format!("(now() AT TIME ZONE {zone})::date")
}

/// The civil date the instant `instant` falls on in `zone`.
///
/// Fine in a projection or `GROUP BY`; in a `WHERE` it defeats an index on the
/// instant column, so filter with [`day_start`] and [`day_end`] instead.
#[must_use]
pub fn local_date(instant: &str, zone: &str) -> String {
    format!("(({instant}) AT TIME ZONE {zone})::date")
}

/// The first instant of civil date `date` in `zone`, as `timestamptz`; equal to
/// [`crate::day_bounds`]'s `start`.
///
/// Plain `date::timestamp AT TIME ZONE zone` is not enough: where clocks fall back
/// onto midnight (Atlantic/Azores every October, America/Havana), local midnight
/// happens twice and Postgres takes the second, so a day would lose its first hour
/// to the day before. The fragment reads midnight with the offset in force a day
/// earlier as well, and keeps that reading when it is a real, earlier occurrence.
#[must_use]
pub fn day_start(date: &str, zone: &str) -> String {
    let wall = format!("({date})::date::timestamp");
    let second = format!("({wall} AT TIME ZONE {zone})");
    let before = format!("({second} - interval '24 hours')");
    let offset_before = format!("(({before} AT TIME ZONE {zone}) - ({before} AT TIME ZONE 'UTC'))");
    let first = format!("(({wall} - {offset_before}) AT TIME ZONE 'UTC')");
    format!(
        "(CASE WHEN ({first} AT TIME ZONE {zone}) = {wall} THEN LEAST({first}, {second}) ELSE {second} END)"
    )
}

/// The first instant after civil date `date` in `zone` (the exclusive end), as
/// `timestamptz`; equal to [`crate::day_bounds`]'s `end`. Never `start + 24 h`.
#[must_use]
pub fn day_end(date: &str, zone: &str) -> String {
    day_start(&format!("({date})::date + 1"), zone)
}

/// A half-open filter: `instant` falls on civil date `date` in `zone`.
#[must_use]
pub fn on_day(instant: &str, date: &str, zone: &str) -> String {
    format!(
        "({instant} >= {} AND {instant} < {})",
        day_start(date, zone),
        day_end(date, zone)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_read_no_session_zone() {
        assert_eq!(today("p.timezone"), "(now() AT TIME ZONE p.timezone)::date");
        assert_eq!(local_date("e.at", "$1"), "((e.at) AT TIME ZONE $1)::date");
        for fragment in [day_start("$2", "$1"), day_end("$2", "$1")] {
            assert!(fragment.contains("($2)::date"), "{fragment}");
            assert!(fragment.contains("AT TIME ZONE $1"), "{fragment}");
            let named = fragment.matches("AT TIME ZONE").count();
            let utc = fragment.matches("AT TIME ZONE 'UTC'").count();
            assert!(named > utc, "{fragment}");
        }
        assert!(day_end("$2", "$1").contains("(($2)::date + 1)::date::timestamp"));
        assert_eq!(
            on_day("e.at", "$2", "$1"),
            format!(
                "(e.at >= {} AND e.at < {})",
                day_start("$2", "$1"),
                day_end("$2", "$1")
            )
        );
    }
}
