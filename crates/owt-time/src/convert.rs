//! Between `time`'s types, which the crate takes and returns, and jiff's, which do the
//! zone arithmetic inside it.

use time::{Date, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

/// `at` as a jiff instant, clamped to jiff's range (a day narrower than `time`'s at
/// years ±9999).
pub(crate) fn timestamp(at: OffsetDateTime) -> jiff::Timestamp {
    let nanos = i32::try_from(at.nanosecond()).unwrap_or(0);
    jiff::Timestamp::new(at.unix_timestamp(), nanos).unwrap_or(if at.unix_timestamp() < 0 {
        jiff::Timestamp::MIN
    } else {
        jiff::Timestamp::MAX
    })
}

/// A jiff offset as `time`'s. Every tz database offset is within `time`'s ±25 h.
pub(crate) fn utc_offset(offset: jiff::tz::Offset) -> UtcOffset {
    UtcOffset::from_whole_seconds(offset.seconds()).unwrap_or(UtcOffset::UTC)
}

/// A wall-clock date and time as jiff's, or `None` outside jiff's years ±9999.
pub(crate) fn civil(local: PrimitiveDateTime) -> Option<jiff::civil::DateTime> {
    let narrow = |v: u8| i8::try_from(v).ok();
    jiff::civil::DateTime::new(
        i16::try_from(local.year()).ok()?,
        narrow(u8::from(local.month()))?,
        narrow(local.day())?,
        narrow(local.hour())?,
        narrow(local.minute())?,
        narrow(local.second())?,
        i32::try_from(local.nanosecond()).ok()?,
    )
    .ok()
}

/// The midnight that starts `date`, as a wall-clock time.
pub(crate) fn midnight(date: Date) -> PrimitiveDateTime {
    PrimitiveDateTime::new(date, Time::MIDNIGHT)
}
