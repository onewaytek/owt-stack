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

/// The first instant of civil date `date` in `zone`, as `timestamptz`; pairs with
/// [`crate::day_bounds`]'s `start`.
#[must_use]
pub fn day_start(date: &str, zone: &str) -> String {
    format!("(({date})::timestamp AT TIME ZONE {zone})")
}

/// The first instant after civil date `date` in `zone` (the exclusive end), as
/// `timestamptz`; pairs with [`crate::day_bounds`]'s `end`. Never `start + 24 h`.
#[must_use]
pub fn day_end(date: &str, zone: &str) -> String {
    format!("((({date})::date + 1)::timestamp AT TIME ZONE {zone})")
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
        assert_eq!(day_start("$2", "$1"), "(($2)::timestamp AT TIME ZONE $1)");
        assert_eq!(
            day_end("$2", "$1"),
            "((($2)::date + 1)::timestamp AT TIME ZONE $1)"
        );
        assert_eq!(
            on_day("e.at", "$2", "$1"),
            "(e.at >= (($2)::timestamp AT TIME ZONE $1) \
             AND e.at < ((($2)::date + 1)::timestamp AT TIME ZONE $1))"
        );
    }
}
