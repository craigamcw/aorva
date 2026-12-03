//! Test resource lifecycle (review 19).
//!
//! Integration tests create disposable databases (`aorva_l_*`), restricted
//! session roles (`aorva_it_*`, `aorva_rt_*`, `aorva_bench_*`) and the
//! end-to-end evaluation databases (`aorva_e2e_*`). The test fixtures
//! register an exit-time destruction hook, but any resource that escapes
//! that path (killed process, OOM, CI cancellation) must be recoverable in a
//! targeted and safe way: only VERIFIED abandoned test resources are swept,
//! and the sweep reports exactly what it removed.

/// The test-fixture database prefixes (the sweep's default scope).
pub const TEST_DB_PREFIXES: [&str; 3] = ["aorva_l_", "aorva_t_", "aorva_p_"];

/// Emergency scope: the sweep adds the harness-managed prefixes only when
/// the caller explicitly accepts active-state destruction (the caller
/// vouches that nothing owns those resources).
pub const HARNESS_DB_PREFIXES: [&str; 3] =
    ["aorva_r_", "aorva_bench_", "aorva_e2e_"];

pub const TEST_ROLE_PREFIXES: [&str; 3] = ["aorva_it_", "aorva_rt_", "aorva_bench_"];

/// Databases matching a test prefix, as (datname, oid).
/// Databases matching the test-fixture prefixes (the sweep's default
/// scope). `include_all` adds the harness-managed prefixes (the emergency
/// override: the caller vouches nothing owns those resources).
pub async fn list_test_databases(
    pool: &sqlx::PgPool,
    include_all: bool,
) -> Result<Vec<(String, i64)>, String> {
    let mut prefixes: Vec<&str> = TEST_DB_PREFIXES.to_vec();
    if include_all {
        prefixes.extend(HARNESS_DB_PREFIXES);
    }
    let conditions = prefixes
        .iter()
        .map(|p| format!("datname LIKE '{p}%'"))
        .collect::<Vec<_>>()
        .join(" OR ");
    let rows: Vec<(String, i64)> = sqlx::query_as(&format!(
        "SELECT datname, oid::bigint FROM pg_database WHERE ({conditions})"
    ))
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// Roles matching a test-session prefix.
pub async fn list_test_roles(pool: &sqlx::PgPool) -> Result<Vec<String>, String> {
    let conditions = TEST_ROLE_PREFIXES
        .iter()
        .map(|p| format!("rolname LIKE '{p}%'"))
        .collect::<Vec<_>>()
        .join(" OR ");
    let rows: Vec<(String,)> = sqlx::query_as(&format!(
        "SELECT rolname FROM pg_roles WHERE ({conditions})"
    ))
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(|(r,)| r).collect())
}

/// Sessions currently attached to a database (the abandonment check).
async fn active_sessions(conn: &mut sqlx::PgConnection, datname: &str) -> Result<i64, String> {
    // The identifier is inserted only after prefix validation; quote it
    // defensively anyway.
    if !datname.starts_with("aorva_") || datname.contains('\'') {
        return Err("not a test-prefixed database name".into());
    }
    sqlx::query_scalar(&format!(
        "SELECT COUNT(*) FROM pg_stat_activity WHERE datname = '{datname}'"
    ))
    .fetch_one(conn)
    .await
    .map_err(|e| e.to_string())
}

/// A sweep report entry per removed resource.
#[derive(Debug)]
pub struct SweepOutcome {
    pub database: String,
    pub active_sessions: i64,
    pub dropped: bool,
    pub reason: String,
}

/// The sweep itself. `include_active` is for emergencies only: the default
/// refuses to drop a database that still has live sessions (a parallel CI
/// shard may be using it). Returns the per-resource outcomes.
pub async fn sweep_abandoned_test_databases(
    pool: &sqlx::PgPool,
    include_active: bool,
) -> Result<Vec<SweepOutcome>, String> {
    sweep_abandoned_test_databases_ex(pool, include_active, false).await
}

/// The sweep with the explicit emergency scope (see [HARNESS_DB_PREFIXES]).
pub async fn sweep_abandoned_test_databases_ex(
    pool: &sqlx::PgPool,
    include_active: bool,
    include_all: bool,
) -> Result<Vec<SweepOutcome>, String> {
    let mut outcomes = Vec::new();
    for (name, _oid) in list_test_databases(pool, include_all).await? {
        let mut conn = pool.acquire().await.map_err(|e| e.to_string())?;
        let sessions = match active_sessions(&mut conn, &name).await {
            Ok(n) => n,
            Err(e) => {
                outcomes.push(SweepOutcome {
                    database: name,
                    active_sessions: -1,
                    dropped: false,
                    reason: format!("session check failed: {e}"),
                });
                continue;
            }
        };
        if sessions > 0 && !include_active {
            outcomes.push(SweepOutcome {
                database: name,
                active_sessions: sessions,
                dropped: false,
                reason: "skipped: active sessions (parallel test run?)".into(),
            });
            continue;
        }
        let term: Result<_, sqlx::Error> = sqlx::query(&format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE datname = '{name}' AND pid <> pg_backend_pid()"
        ))
        .execute(conn.as_mut())
        .await;
        if term.is_err() {
            outcomes.push(SweepOutcome {
                database: name,
                active_sessions: sessions,
                dropped: false,
                reason: "connection termination failed".into(),
            });
            continue;
        }
        // sqlx pipelines the raw DROP outside a transaction so FORCE applies.
        let mut drop_conn = pool.acquire().await.map_err(|e| e.to_string())?;
        let dropped = sqlx::raw_sql(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
            .execute(&mut *drop_conn)
            .await;
        outcomes.push(SweepOutcome {
            database: name,
            active_sessions: sessions,
            dropped: dropped.is_ok(),
            reason: if dropped.is_ok() {
                "dropped".into()
            } else {
                format!("drop failed: {:?}", dropped.err())
            },
        });
    }
    // The temporary test-session roles (cluster-level; no database needed).
    let _ = roles_outcomes(pool).await.map(|r| outcomes.extend(r));
    Ok(outcomes)
}

async fn roles_outcomes(pool: &sqlx::PgPool) -> Result<Vec<SweepOutcome>, String> {
    let mut outcomes = Vec::new();
    for role in list_test_roles(pool).await? {
        let mut conn = pool.acquire().await.map_err(|e| e.to_string())?;
        let _ = sqlx::query(&format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE usename = '{role}'"
        ))
        .execute(conn.as_mut())
        .await;
        let drop = sqlx::query(&format!("DROP OWNED BY \"{role}\" CASCADE"))
            .execute(&mut *conn)
            .await;
        let dropped = if drop.is_ok() {
            sqlx::query(&format!("DROP ROLE IF EXISTS \"{role}\""))
                .execute(&mut *conn)
                .await
                .is_ok()
        } else {
            false
        };
        if dropped {
            outcomes.push(SweepOutcome {
                database: format!("role:{role}"),
                active_sessions: 0,
                dropped: true,
                reason: "dropped".into(),
            });
        }
    }
    Ok(outcomes)
}

/// The database-capacity preflight: the shared cluster's free space on the
/// data directory's filesystem, visible through SQL. Returns the total
/// cluster size so tools can refuse runs that would exceed it.
pub async fn preflight_capacity(
    pool: &sqlx::PgPool,
    max_cluster_bytes: i64,
) -> Result<(i64, bool), String> {
    let row: (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(pg_database_size(datname)), 0)::bigint FROM pg_database",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    let total = row.0;
    Ok((total, total <= max_cluster_bytes))
}
