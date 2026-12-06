//! [`Zone`]: a validated IANA time zone.

use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, LazyLock};

use jiff::tz::{TimeZone, TimeZoneDatabase};
use time::{OffsetDateTime, UtcOffset};

use crate::convert;

static DB: LazyLock<TimeZoneDatabase> = LazyLock::new(TimeZoneDatabase::bundled);

/// Legacy names of a place, lower-case, and the place's current name: every name in
/// the alias-only areas (`US/`, `Canada/`, `Mexico/`, `Brazil/`, `Chile/`), the
/// Australian state and territory names (`Australia/NSW`), and locations renamed or
/// respelled. Links that merge
/// distinct places are not here.
const ALIASES: &[(&str, &str)] = &[
    ("brazil/acre", "America/Rio_Branco"),
    ("brazil/denoronha", "America/Noronha"),
    ("brazil/east", "America/Sao_Paulo"),
    ("brazil/west", "America/Manaus"),
    ("canada/atlantic", "America/Halifax"),
    ("canada/central", "America/Winnipeg"),
    ("canada/eastern", "America/Toronto"),
    ("canada/mountain", "America/Edmonton"),
    ("canada/newfoundland", "America/St_Johns"),
    ("canada/pacific", "America/Vancouver"),
    ("canada/saskatchewan", "America/Regina"),
    ("canada/yukon", "America/Whitehorse"),
    ("chile/continental", "America/Santiago"),
    ("chile/easterisland", "Pacific/Easter"),
    ("mexico/bajanorte", "America/Tijuana"),
    ("mexico/bajasur", "America/Mazatlan"),
    ("mexico/general", "America/Mexico_City"),
    ("us/alaska", "America/Anchorage"),
    ("us/aleutian", "America/Adak"),
    ("us/arizona", "America/Phoenix"),
    ("us/central", "America/Chicago"),
    ("us/east-indiana", "America/Indiana/Indianapolis"),
    ("us/eastern", "America/New_York"),
    ("us/hawaii", "Pacific/Honolulu"),
    ("us/indiana-starke", "America/Indiana/Knox"),
    ("us/michigan", "America/Detroit"),
    ("us/mountain", "America/Denver"),
    ("us/pacific", "America/Los_Angeles"),
    ("us/samoa", "Pacific/Pago_Pago"),
    ("australia/act", "Australia/Sydney"),
    ("australia/lhi", "Australia/Lord_Howe"),
    ("australia/nsw", "Australia/Sydney"),
    ("australia/north", "Australia/Darwin"),
    ("australia/queensland", "Australia/Brisbane"),
    ("australia/south", "Australia/Adelaide"),
    ("australia/tasmania", "Australia/Hobart"),
    ("australia/victoria", "Australia/Melbourne"),
    ("australia/west", "Australia/Perth"),
    ("australia/yancowinna", "Australia/Broken_Hill"),
    ("america/atka", "America/Adak"),
    ("america/buenos_aires", "America/Argentina/Buenos_Aires"),
    ("america/catamarca", "America/Argentina/Catamarca"),
    ("america/cordoba", "America/Argentina/Cordoba"),
    ("america/fort_wayne", "America/Indiana/Indianapolis"),
    ("america/godthab", "America/Nuuk"),
    ("america/indianapolis", "America/Indiana/Indianapolis"),
    ("america/jujuy", "America/Argentina/Jujuy"),
    ("america/knox_in", "America/Indiana/Knox"),
    ("america/louisville", "America/Kentucky/Louisville"),
    ("america/mendoza", "America/Argentina/Mendoza"),
    ("asia/ashkhabad", "Asia/Ashgabat"),
    ("asia/calcutta", "Asia/Kolkata"),
    ("asia/dacca", "Asia/Dhaka"),
    ("asia/katmandu", "Asia/Kathmandu"),
    ("asia/macao", "Asia/Macau"),
    ("asia/rangoon", "Asia/Yangon"),
    ("asia/saigon", "Asia/Ho_Chi_Minh"),
    ("asia/tel_aviv", "Asia/Jerusalem"),
    ("asia/thimbu", "Asia/Thimphu"),
    ("asia/ujung_pandang", "Asia/Makassar"),
    ("asia/ulan_bator", "Asia/Ulaanbaatar"),
    ("atlantic/faeroe", "Atlantic/Faroe"),
    ("europe/kiev", "Europe/Kyiv"),
    ("pacific/enderbury", "Pacific/Kanton"),
    ("pacific/samoa", "Pacific/Pago_Pago"),
];

/// A geographic IANA time zone (`America/Chicago`), or `UTC`.
///
/// Parsing accepts a name from the tz database compiled into the binary, in any
/// case, and keeps the database's spelling (`america/chicago` becomes
/// `America/Chicago`). It refuses what is not a place's rules:
///
/// - fixed offsets (`+05:00`, `Etc/GMT+5`) and POSIX strings (`CST6CDT`);
/// - abbreviations (`CST`, `EST`, `HST`), which name no rules and are ambiguous;
/// - anything outside the database.
///
/// `UTC`, `Etc/UTC` and `Etc/Universal` all parse to `UTC`. Legacy names for the
/// same place parse to the current one: the `US/`, `Canada/`, `Mexico/`, `Brazil/`
/// and `Chile/` aliases (`US/Central` becomes `America/Chicago`), the Australian
/// state names (`Australia/NSW` becomes `Australia/Sydney`) and renamed
/// locations (`Asia/Calcutta` becomes `Asia/Kolkata`, `America/Indianapolis`
/// becomes `America/Indiana/Indianapolis`). Other links keep their spelling, because
/// the database also links distinct places that share rules today
/// (`Europe/Amsterdam` to `Europe/Brussels`), and a Dutch practice is not in
/// Brussels.
///
/// Two zones are equal when their names are, so `US/Central` equals
/// `America/Chicago`. Cloning is cheap.
#[derive(Clone)]
pub struct Zone {
    name: Arc<str>,
    tz: TimeZone,
}

/// A string that is not a geographic IANA zone name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{name:?} is not an IANA time zone: {reason}")]
pub struct ZoneError {
    name: String,
    reason: &'static str,
}

impl ZoneError {
    /// The string that was refused.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Zone {
    /// Coordinated Universal Time.
    #[must_use]
    pub fn utc() -> Self {
        static UTC: LazyLock<Zone> = LazyLock::new(|| Zone {
            name: Arc::from("UTC"),
            tz: TimeZone::UTC,
        });
        UTC.clone()
    }

    /// The zone named `name`; see the type's documentation for what is accepted.
    pub fn parse(name: &str) -> Result<Self, ZoneError> {
        let refuse = |reason| ZoneError {
            name: name.to_owned(),
            reason,
        };
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(refuse("not a zone name"));
        }
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "utc" | "etc/utc" | "etc/universal") {
            return Ok(Self::utc());
        }
        let Some((area, _)) = lower.split_once('/') else {
            return Err(refuse(
                "an abbreviation or POSIX rule, not an Area/Location name",
            ));
        };
        if matches!(area, "etc" | "systemv" | "posix" | "right") {
            return Err(refuse("a fixed offset or legacy alias, not a place"));
        }
        let lookup = ALIASES
            .iter()
            .find(|(alias, _)| *alias == lower)
            .map_or(name, |(_, current)| current);
        let tz = DB
            .get(lookup)
            .map_err(|_| refuse("not in the tz database"))?;
        let canonical = tz
            .iana_name()
            .map_or_else(|| lookup.to_owned(), str::to_owned);
        Ok(Self {
            name: Arc::from(canonical),
            tz,
        })
    }

    /// The zone's name as the tz database spells it.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The offset from UTC in force in this zone at `instant`.
    #[must_use]
    pub fn offset_at(&self, instant: OffsetDateTime) -> UtcOffset {
        convert::utc_offset(self.tz.to_offset(convert::timestamp(instant)))
    }

    /// The zone's abbreviation at `instant` (`CST`, `CDT`), or a numeric one
    /// (`+14`) where the database has no letters.
    #[must_use]
    pub fn abbreviation_at(&self, instant: OffsetDateTime) -> String {
        self.tz
            .to_offset_info(convert::timestamp(instant))
            .abbreviation()
            .to_owned()
    }

    /// Every zone name [`Zone::parse`] accepts, sorted, `UTC` among them.
    #[must_use]
    pub fn all() -> Vec<String> {
        let mut names: Vec<String> = DB
            .available()
            .map(|n| n.as_str().to_owned())
            .filter(|n| Self::parse(n).is_ok_and(|z| z.name() == n))
            .collect();
        names.push("UTC".to_owned());
        names.sort();
        names.dedup();
        names
    }

    pub(crate) fn tz(&self) -> &TimeZone {
        &self.tz
    }
}

impl PartialEq for Zone {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}

impl Eq for Zone {}

impl std::hash::Hash for Zone {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
    }
}

impl PartialOrd for Zone {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Zone {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.name.cmp(&other.name)
    }
}

impl fmt::Debug for Zone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Zone").field(&&*self.name).finish()
    }
}

impl fmt::Display for Zone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

impl FromStr for Zone {
    type Err = ZoneError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<&str> for Zone {
    type Error = ZoneError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::parse(s)
    }
}

impl TryFrom<String> for Zone {
    type Error = ZoneError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<Zone> for String {
    fn from(zone: Zone) -> Self {
        zone.name.to_string()
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Zone {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.name)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Zone {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        Self::parse(&name).map_err(serde::de::Error::custom)
    }
}

#[cfg(feature = "sqlx")]
mod sql_impls {
    use sqlx::encode::IsNull;
    use sqlx::error::BoxDynError;
    use sqlx::postgres::{PgArgumentBuffer, PgHasArrayType, PgTypeInfo, PgValueRef};
    use sqlx::{Decode, Encode, Postgres, Type};

    use super::Zone;

    impl Type<Postgres> for Zone {
        fn type_info() -> PgTypeInfo {
            <String as Type<Postgres>>::type_info()
        }

        fn compatible(ty: &PgTypeInfo) -> bool {
            <String as Type<Postgres>>::compatible(ty)
        }
    }

    impl PgHasArrayType for Zone {
        fn array_type_info() -> PgTypeInfo {
            <String as PgHasArrayType>::array_type_info()
        }
    }

    impl Encode<'_, Postgres> for Zone {
        fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
            <&str as Encode<Postgres>>::encode(self.name(), buf)
        }
    }

    impl<'r> Decode<'r, Postgres> for Zone {
        fn decode(value: PgValueRef<'r>) -> Result<Self, BoxDynError> {
            let name = <&str as Decode<Postgres>>::decode(value)?;
            Ok(Zone::parse(name)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use time::macros::{datetime, offset};

    use super::*;

    #[test]
    fn parses_places_and_keeps_the_database_spelling() {
        assert_eq!(
            Zone::parse("America/Chicago").unwrap().name(),
            "America/Chicago"
        );
        assert_eq!(
            Zone::parse("america/chicago").unwrap().name(),
            "America/Chicago"
        );
        assert_eq!(
            Zone::parse("Pacific/Kiritimati").unwrap().name(),
            "Pacific/Kiritimati"
        );
        assert_eq!(Zone::parse("Etc/UTC").unwrap(), Zone::utc());
        assert_eq!(Zone::parse("utc").unwrap().name(), "UTC");
    }

    #[test]
    fn refuses_offsets_abbreviations_and_unknowns() {
        for bad in [
            "",
            "CST",
            "EST",
            "HST",
            "CST6CDT",
            "+05:00",
            "Etc/GMT+5",
            "America/Atlantis",
            " America/Chicago",
            "America/Chicago\n",
            "GMT",
        ] {
            assert!(Zone::parse(bad).is_err(), "{bad:?} parsed");
        }
        assert_eq!(Zone::parse("CST").unwrap_err().name(), "CST");
    }

    #[test]
    fn offsets_follow_daylight_saving() {
        let chicago = Zone::parse("America/Chicago").unwrap();
        assert_eq!(
            chicago.offset_at(datetime!(2027-07-01 12:00 UTC)),
            offset!(-5)
        );
        assert_eq!(
            chicago.offset_at(datetime!(2027-01-15 12:00 UTC)),
            offset!(-6)
        );
        assert_eq!(
            chicago.abbreviation_at(datetime!(2027-07-01 12:00 UTC)),
            "CDT"
        );
        assert_eq!(
            chicago.abbreviation_at(datetime!(2027-01-15 12:00 UTC)),
            "CST"
        );
    }

    #[test]
    fn all_lists_parseable_names() {
        let all = Zone::all();
        assert!(all.len() > 300, "{}", all.len());
        assert!(all.iter().any(|n| n == "UTC"));
        assert!(all.iter().any(|n| n == "America/Chicago"));
        assert!(!all.iter().any(|n| n.starts_with("Etc/") || n == "EST"));
        for name in &all {
            assert_eq!(Zone::parse(name).unwrap().name(), name);
        }
    }

    #[test]
    fn legacy_names_parse_to_the_current_name_with_the_same_rules() {
        assert_eq!(
            Zone::parse("US/Central").unwrap(),
            Zone::parse("America/Chicago").unwrap()
        );
        assert_eq!(Zone::parse("asia/calcutta").unwrap().name(), "Asia/Kolkata");
        assert_eq!(
            Zone::parse("Australia/ACT").unwrap().name(),
            "Australia/Sydney"
        );
        // A link between distinct places keeps its spelling.
        assert_eq!(
            Zone::parse("Europe/Amsterdam").unwrap().name(),
            "Europe/Amsterdam"
        );
        let instants: Vec<OffsetDateTime> = (0..400)
            .map(|k| datetime!(2020-01-01 00:00 UTC) + time::Duration::hours(k * 263))
            .collect();
        for (alias, current) in ALIASES {
            assert_eq!(alias.to_ascii_lowercase(), *alias);
            let old = DB
                .get(alias)
                .unwrap_or_else(|_| panic!("{alias} not in the database"));
            let zone = Zone::parse(alias).unwrap();
            assert_eq!(zone.name(), *current, "{alias}");
            for &at in &instants {
                let ts = convert::timestamp(at);
                assert_eq!(
                    old.to_offset(ts),
                    zone.tz().to_offset(ts),
                    "{alias} at {at}"
                );
            }
        }
        // Every name in an alias-only area has an entry, so none keeps its old spelling.
        let legacy_areas = ["us", "canada", "mexico", "brazil", "chile"];
        for name in DB.available() {
            let name = name.as_str();
            let area = name.split_once('/').map(|(a, _)| a.to_ascii_lowercase());
            if area.is_some_and(|a| legacy_areas.contains(&a.as_str())) {
                assert_ne!(
                    Zone::parse(name).unwrap().name(),
                    name,
                    "{name} has no alias entry"
                );
            }
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serde_is_the_name_and_validates() {
        let z = Zone::parse("Asia/Kolkata").unwrap();
        assert_eq!(serde_json::to_string(&z).unwrap(), "\"Asia/Kolkata\"");
        assert_eq!(serde_json::from_str::<Zone>("\"asia/kolkata\"").unwrap(), z);
        assert!(serde_json::from_str::<Zone>("\"IST\"").is_err());
    }

    #[test]
    fn equality_and_display_are_by_name() {
        let a = Zone::parse("America/New_York").unwrap();
        assert_eq!(a, Zone::parse("AMERICA/NEW_YORK").unwrap());
        assert_eq!(a.to_string(), "America/New_York");
        assert_eq!(format!("{a:?}"), "Zone(\"America/New_York\")");
    }
}
