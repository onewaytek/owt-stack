//! [`assert_time_columns`]: no column in the migrated schema stores a zone-less
//! timestamp or a `timetz`.

use sqlx::PgPool;

/// The columns of the schemas on `pool`'s search path (system schemas excluded)
/// whose type is `timestamp without time zone` or `time with time zone`, as
/// `table.column (type)`, minus those named `table.column` in `allow`.
///
/// An instant is `timestamptz`; a civil date-time at a place is a `timestamp` plus a
/// zone column, and goes in `allow` deliberately. `timetz` is never right.
pub async fn time_column_violations(pool: &PgPool, allow: &[&str]) -> Vec<String> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT table_name::text, column_name::text, data_type::text \
         FROM information_schema.columns \
         WHERE table_schema = ANY (current_schemas(false)) \
           AND data_type IN ('timestamp without time zone', 'time with time zone') \
         ORDER BY table_name, column_name",
    )
    .fetch_all(pool)
    .await
    .expect("information_schema.columns is readable");
    rows.into_iter()
        .filter(|(table, column, ty)| {
            ty == "time with time zone" || !allow.contains(&format!("{table}.{column}").as_str())
        })
        .map(|(table, column, ty)| format!("{table}.{column} ({ty})"))
        .collect()
}

/// Fails the test when [`time_column_violations`] finds any. Call it after
/// migrating, in each app's migration test.
///
/// # Panics
///
/// When a column stores a zone-less timestamp (not in `allow`) or a `timetz`.
pub async fn assert_time_columns(pool: &PgPool, allow: &[&str]) {
    let found = time_column_violations(pool, allow).await;
    assert!(
        found.is_empty(),
        "columns without a zone (use timestamptz for an instant; a civil date-time \
         at a place goes in `allow`): {found:?}"
    );
}
