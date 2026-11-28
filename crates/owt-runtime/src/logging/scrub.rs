//! An error as it may be logged: the database's text left out.

use std::error::Error as StdError;
use std::fmt;

use sqlx::postgres::PgDatabaseError;

/// Wraps an error for a log field: `tracing::error!(error = %scrub(&e), "…")`.
///
/// [`Display`](fmt::Display) prints the error and its causes, joined by `": "` (as
/// `anyhow`'s `{:#}` does), except what a database error carries:
///
/// * a Postgres error prints its kind, SQLSTATE code, constraint, schema, table and
///   column, never its message, detail, hint or where (a unique violation's detail is
///   `Key (email)=(…)`, a check violation's `Failing row contains (…)`, and a message
///   such as `invalid input syntax for type uuid: "…"` quotes the value);
/// * a decode, encode, protocol or configuration error prints its class only;
/// * a cause whose own text repeats a database message further down the chain (a
///   `#[error(transparent)]` wrapper) prints with that message replaced;
/// * text holding a `sqlx::Error` formatted into a string (`anyhow!("…: {e}")`, where
///   the error is no longer a cause) prints only up to sqlx's
///   `error returned from database: ` prefix.
///
/// Every other error prints as its `Display` does, so this is the right wrapper for an
/// error of unknown origin too.
#[must_use]
pub fn scrub<'a>(e: &'a (dyn StdError + 'static)) -> Scrubbed<'a> {
    Scrubbed(e)
}

/// See [`scrub`].
#[derive(Clone, Copy)]
pub struct Scrubbed<'a>(&'a (dyn StdError + 'static));

impl fmt::Debug for Scrubbed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

const WITHHELD: &str = "[database message withheld]";

/// How `sqlx::Error::Database` starts its `Display`; its message follows.
const SQLX_DATABASE: &str = "error returned from database: ";

impl fmt::Display for Scrubbed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let messages: Vec<&str> = chain(self.0).filter_map(database_message).collect();
        for (i, e) in chain(self.0).enumerate() {
            if i > 0 {
                f.write_str(": ")?;
            }
            if let Some(s) = e.downcast_ref::<sqlx::Error>() {
                return sqlx_error(f, s);
            }
            if let Some(pg) = e.downcast_ref::<PgDatabaseError>() {
                return database_error(f, pg);
            }
            let mut text = e.to_string();
            for m in &messages {
                if !m.is_empty() {
                    text = text.replace(m, WITHHELD);
                }
            }
            if let Some(at) = text.find(SQLX_DATABASE) {
                // A `sqlx::Error` formatted into a string (`anyhow!("…: {e}")`) is no
                // longer in the chain; its message runs from sqlx's prefix to the end.
                text.truncate(at + SQLX_DATABASE.len());
                text.push_str(WITHHELD);
            }
            f.write_str(&text)?;
        }
        Ok(())
    }
}

fn chain<'a>(
    e: &'a (dyn StdError + 'static),
) -> impl Iterator<Item = &'a (dyn StdError + 'static)> {
    std::iter::successors(Some(e), |&e| e.source())
}

/// The message of a database error at this link, to keep out of the links above it.
fn database_message<'a>(e: &'a (dyn StdError + 'static)) -> Option<&'a str> {
    if let Some(sqlx::Error::Database(d)) = e.downcast_ref::<sqlx::Error>() {
        return Some(d.message());
    }
    e.downcast_ref::<PgDatabaseError>()
        .map(PgDatabaseError::message)
}

fn sqlx_error(f: &mut fmt::Formatter<'_>, e: &sqlx::Error) -> fmt::Result {
    use sqlx::Error as E;
    match e {
        E::Database(d) => {
            if let Some(pg) = d.try_downcast_ref::<PgDatabaseError>() {
                database_error(f, pg)
            } else {
                write!(f, "database error: kind={:?}", d.kind())?;
                field(f, "code", d.code().as_deref())?;
                field(f, "constraint", d.constraint())?;
                field(f, "table", d.table())
            }
        }
        E::ColumnDecode { index, .. } => write!(f, "decoding column {index} failed"),
        E::Decode(_) => f.write_str("decoding a value failed"),
        E::Encode(_) => f.write_str("encoding a value failed"),
        E::Protocol(_) => f.write_str("unexpected or invalid data from the database"),
        E::Configuration(_) => f.write_str("database configuration error"),
        E::InvalidArgument(_) => f.write_str("invalid argument to the database driver"),
        E::Migrate(m) => match m.source().and_then(|s| s.downcast_ref::<sqlx::Error>()) {
            Some(inner) => {
                f.write_str("migration failed: ")?;
                sqlx_error(f, inner)
            }
            None => write!(f, "{m}"),
        },
        E::Io(_)
        | E::Tls(_)
        | E::RowNotFound
        | E::TypeNotFound { .. }
        | E::ColumnIndexOutOfBounds { .. }
        | E::ColumnNotFound(_)
        | E::PoolTimedOut
        | E::PoolClosed
        | E::WorkerCrashed
        | E::InvalidSavePointStatement
        | E::BeginFailed => write!(f, "{e}"),
        _ => f.write_str("database client error"),
    }
}

fn database_error(f: &mut fmt::Formatter<'_>, pg: &PgDatabaseError) -> fmt::Result {
    use sqlx::error::DatabaseError as _;
    write!(f, "database error: kind={:?} code={}", pg.kind(), pg.code())?;
    field(f, "constraint", pg.constraint())?;
    field(f, "schema", pg.schema())?;
    field(f, "table", pg.table())?;
    field(f, "column", pg.column())
}

fn field(f: &mut fmt::Formatter<'_>, name: &str, value: Option<&str>) -> fmt::Result {
    match value {
        Some(v) => write!(f, " {name}={v}"),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_errors_print_their_chain() {
        let e = anyhow::anyhow!("inner").context("outer");
        assert_eq!(scrub(e.as_ref()).to_string(), "outer: inner");
        assert_eq!(
            scrub(&sqlx::Error::PoolTimedOut).to_string(),
            sqlx::Error::PoolTimedOut.to_string()
        );
    }

    #[test]
    fn decode_errors_print_their_class() {
        let e = sqlx::Error::ColumnDecode {
            index: "\"email\"".into(),
            source: "invalid value \"ann@example\"".into(),
        };
        let out = scrub(&e).to_string();
        assert!(!out.contains("ann@example"), "{out}");
        assert!(out.contains("decoding column"), "{out}");
        let e = sqlx::Error::Protocol("got \"ann@example\"".into());
        assert!(!scrub(&e).to_string().contains("ann@example"));
    }

    /// A database error as sqlx's `Database` arm wraps one, without a server.
    #[derive(Debug)]
    struct Refused;

    impl fmt::Display for Refused {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Key (email)=(ann@example) already exists")
        }
    }

    impl StdError for Refused {}

    impl sqlx::error::DatabaseError for Refused {
        fn message(&self) -> &'static str {
            "Key (email)=(ann@example) already exists"
        }
        fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::UniqueViolation
        }
    }

    /// Withholding a `sqlx::Error` formatted into text relies on how sqlx starts its
    /// `Display`. A sqlx release that words it otherwise fails here, not in a log.
    #[test]
    fn sqlx_database_display_starts_with_the_withheld_prefix() {
        let e = sqlx::Error::Database(Box::new(Refused));
        let text = e.to_string();
        assert!(text.starts_with(SQLX_DATABASE), "{text}");
        let wrapped = anyhow::anyhow!("saving a member: {e}");
        let out = scrub(wrapped.as_ref()).to_string();
        assert_eq!(out, format!("saving a member: {SQLX_DATABASE}{WITHHELD}"));
    }
}
