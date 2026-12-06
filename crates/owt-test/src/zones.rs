//! Zone and daylight-saving fixtures.
//!
//! [`AHEAD`] (UTC+14) and [`BEHIND`] (UTC-11) are the zones furthest apart: at any
//! instant their dates differ, and at most hours of the day one of them differs from
//! UTC's, so a rule that takes UTC's date for a zone's fails in one of them.
//! [`for_each_zone`] runs one assertion in each of the fixture zones.

use std::sync::LazyLock;

use owt_time::Zone;

fn zone(name: &str) -> Zone {
    Zone::parse(name).expect("a fixture zone is in the tz database")
}

/// `Pacific/Kiritimati`, UTC+14 all year.
pub static AHEAD: LazyLock<Zone> = LazyLock::new(|| zone("Pacific/Kiritimati"));
/// `Pacific/Pago_Pago`, UTC-11 all year.
pub static BEHIND: LazyLock<Zone> = LazyLock::new(|| zone("Pacific/Pago_Pago"));
/// `America/Chicago`: US daylight saving, UTC-6 and UTC-5.
pub static CHICAGO: LazyLock<Zone> = LazyLock::new(|| zone("America/Chicago"));
/// `America/New_York`: US daylight saving, UTC-5 and UTC-4.
pub static NEW_YORK: LazyLock<Zone> = LazyLock::new(|| zone("America/New_York"));
/// `UTC`.
pub static UTC: LazyLock<Zone> = LazyLock::new(Zone::utc);

/// Runs `check` once in each fixture zone: [`AHEAD`], [`BEHIND`], [`CHICAGO`],
/// [`NEW_YORK`] and [`UTC`].
pub fn for_each_zone(mut check: impl FnMut(&Zone)) {
    for zone in [&*AHEAD, &*BEHIND, &*CHICAGO, &*NEW_YORK, &*UTC] {
        check(zone);
    }
}

/// Daylight-saving days.
pub mod dst {
    use time::macros::{date, time};
    use time::{Date, Time};

    /// A day on which a zone's clocks change.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Transition {
        /// The zone's IANA name.
        pub zone: &'static str,
        /// The civil date of the change.
        pub date: Date,
        /// The first wall time of the skipped hour (spring) or of the repeated hour
        /// (fall).
        pub at: Time,
        /// The day's length in hours: 23 in spring, 25 in fall.
        pub hours: i64,
    }

    /// 2027-03-14 in Chicago: 02:00 to 02:59 never happens; a 23-hour day.
    pub const CHICAGO_SPRING_2027: Transition = Transition {
        zone: "America/Chicago",
        date: date!(2027 - 03 - 14),
        at: time!(02:00),
        hours: 23,
    };

    /// 2027-11-07 in Chicago: 01:00 to 01:59 happens twice; a 25-hour day.
    pub const CHICAGO_FALL_2027: Transition = Transition {
        zone: "America/Chicago",
        date: date!(2027 - 11 - 07),
        at: time!(01:00),
        hours: 25,
    };
}
