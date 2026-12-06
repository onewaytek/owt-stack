//! Zone-labelled renderings of instants, and RFC 3339 for machines.
//!
//! An instant shown to a person names its zone; a civil date is shown as it is,
//! with no conversion.

use time::{Date, OffsetDateTime, UtcOffset};

use crate::{Zone, in_zone};

/// `2027-03-14 3:05 PM CDT`: the wall clock in `zone` to the minute (rounded down),
/// with the zone's abbreviation.
#[must_use]
pub fn minute(instant: OffsetDateTime, zone: &Zone) -> String {
    let local = in_zone(instant, zone);
    let (hour, meridiem) = match local.hour() {
        0 => (12, "AM"),
        h @ 1..=11 => (h, "AM"),
        12 => (12, "PM"),
        h => (h - 12, "PM"),
    };
    format!(
        "{} {hour}:{:02} {meridiem} {}",
        date(local.date()),
        local.minute(),
        zone.abbreviation_at(instant)
    )
}

/// `2027-03-14`: a civil date in ISO 8601.
#[must_use]
pub fn date(date: Date) -> String {
    format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    )
}

/// `2027-03-14T20:05:00.123456Z`: the instant in UTC, RFC 3339, microsecond
/// precision (what `timestamptz` stores), for logs, exports and APIs.
#[must_use]
pub fn rfc3339(instant: OffsetDateTime) -> String {
    let utc = instant.checked_to_offset(UtcOffset::UTC).unwrap_or(instant);
    format!(
        "{}T{:02}:{:02}:{:02}.{:06}Z",
        date(utc.date()),
        utc.hour(),
        utc.minute(),
        utc.second(),
        utc.microsecond()
    )
}

#[cfg(test)]
mod tests {
    use time::macros::{date, datetime};

    use super::*;

    #[test]
    fn labelled_wall_clock() {
        let chicago = Zone::parse("America/Chicago").unwrap();
        assert_eq!(
            minute(datetime!(2027-03-14 20:05:59 UTC), &chicago),
            "2027-03-14 3:05 PM CDT"
        );
        assert_eq!(
            minute(datetime!(2027-01-15 06:00 UTC), &chicago),
            "2027-01-15 12:00 AM CST"
        );
        assert_eq!(
            minute(datetime!(2027-01-15 18:00 UTC), &chicago),
            "2027-01-15 12:00 PM CST"
        );
        assert_eq!(
            minute(datetime!(2027-01-15 18:00 UTC), &Zone::utc()),
            "2027-01-15 6:00 PM UTC"
        );
    }

    #[test]
    fn machine_formats() {
        assert_eq!(date(date!(2027 - 03 - 04)), "2027-03-04");
        assert_eq!(
            rfc3339(datetime!(2027-03-14 15:05:00.123456789 -5)),
            "2027-03-14T20:05:00.123456Z"
        );
    }
}
