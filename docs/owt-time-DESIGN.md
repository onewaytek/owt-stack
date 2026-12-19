# owt-time: design

Civil time for apps on owt-stack: which zone a rule is computed in, what "today"
means, where a day starts and ends, what a typed wall time names on a
daylight-saving day, and when a deadline is missed. Before this crate each app
answered these questions itself, and the common answer, "compute in UTC", is wrong
for every rule stated in days: a request due on the 14th is overdue at 18:00 on the
14th in Chicago if "today" is UTC's date. This document records the model the crate
implements, the decisions behind it, and what stays in the apps.

## The rule

> An instant becomes a date only through an explicit zone, and "now" becomes "today"
> only through an explicit zone. Nothing else may produce a date from a clock.

"Store in UTC, log in UTC, display in the owner's zone" holds for instants. It is
silent or wrong about calendar semantics, which is where the defects are.

## Kinds of time value

| Kind | Examples | Postgres | Rust | Rule |
|---|---|---|---|---|
| Instant | `created_at`, `signed_at`, token expiry | `timestamptz` | `OffsetDateTime` | Compare and subtract freely. Never `timestamp` without zone. |
| Civil date | `due_on`, a date of birth, `valid_until` | `date` | `Date` | Store what a person entered; derive from an instant only in the owner's zone. Arithmetic in whole days, immune to DST. |
| Civil time of day | opening hours | `time` + the owner's zone | `Time` | Meaningless without the zone; never `timetz`. |
| Civil date-time at a place | a future appointment | wall time + zone, plus a derived `timestamptz` | `PrimitiveDateTime` + `Zone`, via `resolve` | If zone rules change, the wall time stands and the instant moves. |
| Zone | an owner's `timezone` | `text` | `Zone` | A geographic IANA name or UTC; never an offset or abbreviation. |
| Elapsed duration | idle timeout, backoff | `interval` (h/m/s) or seconds | `Duration` | Exact seconds on instants. |
| Calendar span | "30 days to act" | integer days on a `date` | `u32` days | Applied to a civil date, never to an instant. |
| Range | a day, a period | two bounds | `Range<_>` | Half-open; no `BETWEEN` on instants. |

## Decisions

1. **jiff inside, `time` at the edges.** sqlx maps Postgres through `time` (and
   `chrono`), not jiff, and the apps hold `time` values in hundreds of places. `time`
   has fixed offsets only, so it cannot know that Chicago is −6 h in January and −5 h
   in July. The crate takes and returns `time` types and uses jiff internally for zone
   rules and gap/fold detection. Apps never import jiff.
2. **Bundled tz database.** jiff's `tzdb-bundle-always` compiles the database into the
   binary, so the rules do not vary with the base image's `/usr/share/zoneinfo` (or its
   absence in a distroless image). It is refreshed by dependency updates. Postgres keeps
   its own copy; `tests/postgres.rs` checks that the two agree on the wall time of
   sixteen zones at about 800 instants from 2020 to 2030, on day bounds for five years of
   dates including the DST days, and on "today".
3. **`Zone` is strict.** Accepted: names in the database with an `Area/Location` shape,
   and `UTC` (`Etc/UTC` and `Etc/Universal` normalise to it). Refused: abbreviations
   (`CST` names no rules and is ambiguous), POSIX strings (`CST6CDT`), fixed offsets
   (`+05:00`, `Etc/GMT+5`). Case is normalised to the database's spelling, so a column
   holds one spelling per zone. Legacy names of a place parse to its current name
   (`US/Central` to `America/Chicago`, `Australia/NSW` to `Australia/Sydney`,
   `Asia/Calcutta` to `Asia/Kolkata`), from a table
   in `zone.rs` that a test checks against the database (same rules; every `US/`,
   `Canada/`, `Mexico/`, `Brazil/`, `Chile/` name covered), so equality holds across
   spellings. jiff exposes no link targets, and links that merge distinct places
   (`Europe/Amsterdam` to `Europe/Brussels`) keep their spelling. `Zone::all()` lists
   every name that parses to itself, for a select box or a CHECK list.
4. **The clock is injected for civil-date logic only.** `Clock::now` is what a rule in
   days reads, so a test can stand at 23:59 local on a due date or on a 23-hour day with
   `owt_test::clock::ManualClock`. Bookkeeping instants (`DEFAULT now()`,
   `SET decided_at = now()`) stay on the database clock: faking those would need a
   settable SQL clock, which in a regulated app is a way to forge audit time.
   `SystemClock` is the stack's only reader of the OS clock.
5. **Gaps and folds are a value, with named policies.** `resolve` returns
   `Unique`, `Gap { earlier, later }` or `Fold { earlier, later }` rather than picking
   silently.
   - `for_entry(&zone)` is the policy for a time a person types (an appointment, a
     scheduled send): only a time that happens exactly once is accepted. A gap is
     refused (the time does not exist that day), and so is a fold: the time happens
     twice, only the person knows which they meant, and in a clinical record a silent
     guess an hour off is worse than a question. The `EntryError` names both offsets
     (`2027-11-07 01:30 happens twice in America/Chicago: CDT (-05:00) or CST
     (-06:00)` and their labels as fields), so the form asks; `choose(Occurrence)` then
     takes the one picked.
   - `compatible()` fails only out of range (`None`): a gap moves forward by its length, a fold takes the
     first occurrence (jiff's, Temporal's and RFC 5545's default). Day bounds use it, so
     a day whose midnight is skipped (Santiago in September) starts at the first instant
     that exists.
   - A wall time whose instant `time` cannot represent (`9999-12-31 23:30` in
     America/Chicago) is `Resolved::OutOfRange`, never an instant read as UTC; `for_entry`
     refuses it with `EntryError::OutOfRange`, and day bounds saturate at the range's ends.
   - Postgres's `timestamp AT TIME ZONE` moves a gap forward like `compatible()` and
     silently takes the **second** occurrence of a fold (`tests/postgres.rs` records
     it), where `compatible()` takes the first and `for_entry` asks. So a typed wall
     time is resolved in Rust, once, and the instant bound; SQL never resolves input.
6. **Day bounds, not dates, in `WHERE`.** `day_bounds(d, zone)` is the half-open
   instant range of a local day, 23, 24 or 25 hours long. Filtering
   `at >= $start AND at < $end` uses a plain b-tree on `at`;
   `(at AT TIME ZONE z)::date = d` cannot, and is for projections and `GROUP BY`.
7. **Deadlines are civil.** `Deadline::after(start, days)` adds calendar days to a civil
   start date. "Due on D" is on time through the end of D in the owner's zone and
   overdue from the first instant of D + 1 (`overdue_from`). A count of days left or
   overdue is a difference of civil dates.
8. **Calendars are explicit.** A `Calendar` is open weekdays minus closure dates the app
   loads from its own tables. Counts are exclusive of the start day and inclusive of the
   end day. `us_federal_holidays(year)` returns the eleven holidays of 5 U.S.C. 6103(a)
   with their observed dates (Saturday to Friday, Sunday to Monday, New Year's Day on a
   Saturday observed on 31 December before); `with_us_federal_holidays` adds them only
   when asked. Whether an owner closes on them is the owner's decision, so the crate
   applies no holiday by default.
9. **SQL fragments, not a query builder.** `sql::today`, `day_start`, `day_end`,
   `local_date`, `on_day` return the canonical `AT TIME ZONE` forms for expressions the
   developer writes (placeholders, columns). Computing today in Rust and binding it is
   preferred; `sql::today` is for set-based statements over owners in several zones. One
   statement uses one or the other, never both, so a statement cannot straddle midnight.
   `day_start` and `day_end` equal `day_bounds` in every zone, including where clocks
   fall back onto midnight (Atlantic/Azores): there plain `d::timestamp AT TIME ZONE z`
   is the second midnight and would give the day's first hour to the day before, so the
   fragment also reads midnight with the previous day's offset and keeps the earlier
   occurrence.
10. **Formatting labels the zone.** `fmt::minute` renders `2027-03-14 3:05 PM CDT`; a
    civil date renders as itself (converting a `date` is a bug); `fmt::rfc3339` is UTC
    with `Z` and microseconds, what `timestamptz` stores, for logs and exports.

## What stays in the apps

- Which zone governs which rule (the owner's for legal deadlines and ages, a location's
  for opening hours and in-person visits, the viewer's in apps with no owner).
- The zone columns, their defaults and CHECK constraints.
- The closures table and how a `Calendar` is built from it.
- Whether a computed rule is a business-day or calendar-day count.

## The rest of the plan

This crate and the test kit (`ManualClock`, zone and DST fixtures,
`assert_time_columns`) come first. The runtime follows: the clock in app state, the
job scheduler on it, `TimeZone=UTC` pinned on every pooled connection and asserted at
start-up, a local-time daily schedule, and a test that log timestamps are UTC
RFC 3339. Then zone-aware text rendering in `owt-web` and a viewer-zone script for
apps with no owner. Last, the lints: a `clippy.toml` that disallows
`OffsetDateTime::now_utc`, `SystemTime::now` and zone-less `OffsetDateTime::date`
outside this crate, and a `time-lint` script for session-zone SQL, rolled out as a
ratchet whose baseline may only fall.
