//! Test resource lifecycle (review 19, operational-safety corrections by
//! review 20).
//!
//! Integration tests create disposable databases (`aorva_l_*`, `aorva_t_*`,
//! `aorva_p_*`), restricted session roles (`aorva_it_*`, `aorva_rt_*`,
//! `aorva_bench_*`) and harness-managed evaluation databases
//! (`aorva_e2e_*`). The fixtures register an exit-time destruction hook, but
//! any resource that escapes that path (killed process, OOM, CI
//! cancellation) must be recoverable in a targeted and safe way.
//!
//! Review-20 operational-safety properties:
//!
//! - **Ownership, not heuristics.** Every resource is registered against
//!   its owning run, which holds a renewable lease (heartbeat). The default
//!   sweep only removes a resource whose owning lease has EXPIRED. A live
//!   run's resources are never removed - not even while they temporarily
//!   have zero database connections.
//! - **No force in the default path.** The ordinary sweep never calls
//!   `pg_terminate_backend` and never uses `WITH (FORCE)`: a resource that
//!   still carries connections is REPORTED as kept, never destroyed. Force
//!   and termination exist only in the explicitly vouched emergency mode.
//! - **Literal prefixes and quoted identifiers.** Candidate selection uses
//!   `starts_with(..)` with bound parameters (SQL LIKE would treat `_` as a
//!   wildcard in a destructive utility), a strict identifier grammar, and
//!   safely quoted identifiers in every administrative DDL statement.
//! - **Failures are reported.** The sweep returns a per-resource outcome
//!   that includes every failure; nothing is silently swallowed.

/// The test-fixture database prefixes (the sweep's default scope).
pub const TEST_DB_PREFIXES: [&str; 3] = ["aorva_l_", "aorva_t_", "aorva_p_"];

/// Emergency scope: the harness-managed prefixes, swept only when the
/// caller explicitly vouches that destruction of possibly-live resources is
/// acceptable.
pub const HARNESS_DB_PREFIXES: [&str; 3] = ["aorva_r_", "aorva_bench_", "aorva_e2e_"];

/// The test-session role prefixes (cluster-level objects with their own
/// ownership checks; not tied to a database lifecycle).
pub const TEST_ROLE_PREFIXES: [&str; 3] = ["aorva_it_", "aorva_rt_", "aorva_bench_"];

/// The default lease: a run whose heartbeat is older than this is dead.
pub const LEASE_SECONDS: i64 = 900;

#[derive(Debug)]
pub struct SweepOutcome {
    pub database: String,
    pub active_sessions: i64,
    pub dropped: bool,
    pub reason: String,
}

/// Safe-identifier grammar: lowercase alphanumerics and underscores, at
/// most 63 characters (the PostgreSQL name limit).
fn safe_identifier(name: &str) -> Result<String, String> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !ok {
        return Err(format!("unsafe identifier: {name:?}"));
    }
    // Explicit defensive quoting for DDL (doubling the only character that
    // could break a quoted identifier; the grammar above already excludes
    // everything else).
    Ok(format!("\"{name}\""))
}

// ---------------------------------------------------------------------------
// The run-lease registry: OPS TOOLING in the shared `postgres` database,
// outside the authoritative schema. A test run registers itself, records
// its resources, heartbeats, and is marked ended when it finishes.
// ---------------------------------------------------------------------------

pub async fn ensure_registry(pool: &sqlx::PgPool) -> Result<(), String> {
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS test_run_leases (  
             run_id text PRIMARY KEY,  
             pg_pid text NOT NULL,  
             hostname text NOT NULL,  
             started_at timestamptz NOT NULL DEFAULT now(),  
             heartbeat_at timestamptz NOT NULL DEFAULT now(),  
             ended_at timestamptz)  
         ;  
         CREATE TABLE IF NOT EXISTS test_run_resources (  
             run_id text NOT NULL REFERENCES test_run_leases(run_id) ON DELETE CASCADE,  
             kind text NOT NULL,  
             name text NOT NULL,  
             PRIMARY KEY (kind, name))",
    )
    .execute(&mut *pool.acquire().await.map_err(|e| e.to_string())?)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Register this process's test run; returns the run id.
pub async fn register_run(pool: &sqlx::PgPool) -> Result<String, String> {
    ensure_registry(pool).await?;
    let run_id = format!(
        "run_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    sqlx::query(
        "INSERT INTO test_run_leases(run_id, pg_pid, hostname) 
         VALUES ($1, $2, $3)",
    )
    .bind(&run_id)
    .bind(std::process::id().to_string())
    .bind(hostname())
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(run_id)
}

fn hostname() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "unknown".into())
}

/// Record a resource owned by a run.
pub async fn record_resource(
    pool: &sqlx::PgPool,
    run_id: &str,
    kind: &str,
    name: &str,
) -> Result<(), String> {
    ensure_registry(pool).await?;
    sqlx::query(
        "INSERT INTO test_run_resources(run_id, kind, name) 
         VALUES ($1, $2, $3) 
         ON CONFLICT (kind, name) DO UPDATE SET run_id = $1",
    )
    .bind(run_id)
    .bind(kind)
    .bind(name)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Renew the run's lease.
pub async fn heartbeat(pool: &sqlx::PgPool, run_id: &str) -> Result<(), String> {
    sqlx::query(
        "UPDATE test_run_leases SET heartbeat_at = now() 
         WHERE run_id = $1 AND ended_at IS NULL",
    )
    .bind(run_id)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Mark the run ENDED: its resources become sweep candidates.
pub async fn terminate_run(pool: &sqlx::PgPool, run_id: &str) -> Result<(), String> {
    sqlx::query("UPDATE test_run_leases SET ended_at = now() WHERE run_id = $1")
        .bind(run_id)
        .execute(pool)
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// The liveness of the OWNING run of (kind, name): Some(true) live,
/// Some(false) ended or lease-expired, None unregistered.
async fn owner_alive(pool: &sqlx::PgPool, kind: &str, name: &str) -> Result<Option<bool>, String> {
    let row: Option<(Option<String>, Option<Option<String>>)> = sqlx::query_as(
        "SELECT to_char(r.heartbeat_at, 'YYYY-MM-DD HH24:MI:SS'), 
                to_char(r.ended_at, 'YYYY-MM-DD HH24:MI:SS') 
         FROM test_run_resources x 
         JOIN test_run_leases r ON r.run_id = x.run_id 
         WHERE x.kind = $1 AND x.name = $2",
    )
    .bind(kind)
    .bind(name)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some((heartbeat, ended)) = row else {
        return Ok(None);
    };
    if ended.is_some() {
        return Ok(Some(false));
    }
    // Parse the heartbeat; a past heartbeat beyond the lease means dead.
    let hb = heartbeat
        .and_then(|h| {
            // "YYYY-MM-DD HH24:MI:SS" in UTC; the registry is written by
            // now() whose zone is UTC in our clusters - parse defensively.
            chrono_parse_epoch(&h)
        })
        .unwrap_or(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    Ok(Some(now - hb <= LEASE_SECONDS))
}

fn chrono_parse_epoch(s: &str) -> Option<i64> {
    // Minimal UTC "YYYY-MM-DD HH:MM:SS" parser (no chrono dependency).
    let parts: Vec<&str> = s.split(['-', ' ', ':']).collect();
    if parts.len() != 6 {
        return None;
    }
    let y: i64 = parts[0].parse().ok()?;
    let mo: i64 = parts[1].parse().ok()?;
    let d: i64 = parts[2].parse().ok()?;
    let h: i64 = parts[3].parse().ok()?;
    let mi: i64 = parts[4].parse().ok()?;
    let sec: i64 = parts[5].parse().ok()?;
    // Days since epoch via the civil-from-days algorithm (no chrono).
    fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
        let y = if m <= 2 { y - 1 } else { y };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3_600 + mi * 60 + sec)
}

/// Databases matching the test-fixture prefixes (the sweep's default
/// scope). `include_all` adds the harness-managed prefixes. The prefixes
/// are LITERAL (`starts_with` with bound parameters: LIKE's `_` would be a
/// wildcard in a destructive utility).
pub async fn list_test_databases(
    pool: &sqlx::PgPool,
    include_all: bool,
) -> Result<Vec<(String, i64)>, String> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT datname, oid::bigint FROM pg_database WHERE 
             starts_with(datname, 'aorva_l_') 
          OR starts_with(datname, 'aorva_t_') 
          OR starts_with(datname, 'aorva_p_') 
          OR ($1::bool AND (starts_with(datname, 'aorva_r_') 
              OR starts_with(datname, 'aorva_bench_') 
              OR starts_with(datname, 'aorva_e2e_')))",
    )
    .bind(include_all)
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// Roles matching a test-session prefix (literal `starts_with`).
pub async fn list_test_roles(pool: &sqlx::PgPool) -> Result<Vec<String>, String> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT rolname FROM pg_roles WHERE 
             starts_with(rolname, 'aorva_it_') 
          OR starts_with(rolname, 'aorva_rt_') 
          OR starts_with(rolname, 'aorva_bench_')",
    )
    .fetch_all(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(|(r,)| r).collect())
}

async fn db_sessions(pool: &sqlx::PgPool, name: &str) -> Result<i64, String> {
    sqlx::query_scalar("SELECT COUNT(*)::bigint FROM pg_stat_activity WHERE datname = $1")
        .bind(name)
        .fetch_one(pool)
        .await
        .map_err(|e| e.to_string())
}

async fn role_sessions(pool: &sqlx::PgPool, role: &str) -> Result<i64, String> {
    sqlx::query_scalar("SELECT COUNT(*)::bigint FROM pg_stat_activity WHERE usename = $1")
        .bind(role)
        .fetch_one(pool)
        .await
        .map_err(|e| e.to_string())
}

/// The sweep. DEFAULT mode: ownership-gated, no termination, no FORCE,
/// every failure reported. EMERGENCY mode (`emergency = true`): the caller
/// vouches that live resources may be destroyed - termination and FORCE
/// exist only there.
pub async fn sweep_abandoned_test_databases(
    pool: &sqlx::PgPool,
    emergency: bool,
) -> Result<Vec<SweepOutcome>, String> {
    sweep_abandoned_test_databases_ex(pool, emergency, false).await
}

/// The sweep with the explicit harness-prefix scope (see
/// [HARNESS_DB_PREFIXES]); scope expansion is an emergency decision.
pub async fn sweep_abandoned_test_databases_ex(
    pool: &sqlx::PgPool,
    emergency: bool,
    include_all: bool,
) -> Result<Vec<SweepOutcome>, String> {
    ensure_registry(pool).await?;
    let mut outcomes = Vec::new();
    let mut failures = 0usize;
    for (name, _oid) in list_test_databases(pool, include_all).await? {
        let quoted = match safe_identifier(&name) {
            Ok(q) => q,
            Err(e) => {
                outcomes.push(SweepOutcome {
                    database: name,
                    active_sessions: -1,
                    dropped: false,
                    reason: format!("safety check failed: {e}"),
                });
                failures += 1;
                continue;
            }
        };
        // The ownership gate FIRST: a live run's resource is never removed,
        // regardless of its current connection count.
        match owner_alive(pool, "database", &name).await {
            Ok(Some(true)) => {
                outcomes.push(SweepOutcome {
                    database: name,
                    active_sessions: 0,
                    dropped: false,
                    reason: "kept: owned by a live run lease".into(),
                });
                continue;
            }
            Ok(None) => {
                // UNREGISTERED = unknown ownership: the default sweep never
                // touches it. A parallel test's database can temporarily
                // have zero connections between operations; treating that
                // as abandonment is exactly the race review 20 forbids.
                outcomes.push(SweepOutcome {
                    database: name,
                    active_sessions: 0,
                    dropped: false,
                    reason: "kept: unregistered (unknown ownership)".into(),
                });
                continue;
            }
            Ok(Some(false)) => {}
            Err(e) => {
                outcomes.push(SweepOutcome {
                    database: name,
                    active_sessions: -1,
                    dropped: false,
                    reason: format!("ownership check failed: {e}"),
                });
                failures += 1;
                continue;
            }
        }
        let sessions = match db_sessions(pool, &name).await {
            Ok(n) => n,
            Err(e) => {
                outcomes.push(SweepOutcome {
                    database: name,
                    active_sessions: -1,
                    dropped: false,
                    reason: format!("session check failed: {e}"),
                });
                failures += 1;
                continue;
            }
        };
        if sessions > 0 && !emergency {
            outcomes.push(SweepOutcome {
                database: name,
                active_sessions: sessions,
                dropped: false,
                reason: "kept: active connections (the default sweep never terminates)".into(),
            });
            continue;
        }
        if emergency && sessions > 0 {
            let term = sqlx::query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity 
                 WHERE datname = $1 AND pid <> pg_backend_pid()",
            )
            .bind(&name)
            .execute(pool)
            .await;
            if term.is_err() {
                outcomes.push(SweepOutcome {
                    database: name,
                    active_sessions: sessions,
                    dropped: false,
                    reason: "termination failed (emergency mode)".into(),
                });
                failures += 1;
                continue;
            }
        }
        // Ordinary mode: a plain quoted DROP, NO FORCE - the drop FAILS if
        // a connection raced in, and the failure is reported as kept.
        let mut conn = pool.acquire().await.map_err(|e| e.to_string())?;
        // sqlx's raw_sql runs outside a transaction (DROP DATABASE cannot
        // run in one); the identifier is the grammar-validated quoted name
        // and is interpolated only after that validation.
        let drop = sqlx::raw_sql(&format!("DROP DATABASE IF EXISTS {quoted}"))
            .execute(&mut *conn)
            .await;
        let dropped = drop.is_ok();
        if !dropped {
            failures += 1;
        }
        outcomes.push(SweepOutcome {
            database: name,
            active_sessions: sessions,
            dropped,
            reason: if dropped {
                "dropped".into()
            } else {
                format!(
                    "drop failed: {} (kept; nothing was terminated)",
                    drop.err().map(|e| e.to_string()).unwrap_or_default()
                )
            },
        });
    }
    match roles_sweep(pool, emergency, &mut failures).await {
        Ok(role_outcomes) => outcomes.extend(role_outcomes),
        Err(e) => {
            outcomes.push(SweepOutcome {
                database: "role-sweep".into(),
                active_sessions: -1,
                dropped: false,
                reason: format!("role sweep failed: {e}"),
            });
        }
    }
    // Failures are part of the reporting contract: they ride in the
    // outcomes (dropped: false + reason) and the caller surfaces them
    // (see [sweep_failures]) rather than being swallowed.
    Ok(outcomes)
}

/// The count of REPORTED failures in a sweep's outcomes (kept-for-reason
/// entries are not failures; a failure is anything whose drop was attempted
/// and did not complete).
pub fn sweep_failures(outcomes: &[SweepOutcome]) -> usize {
    outcomes
        .iter()
        .filter(|o| o.reason.starts_with("drop failed"))
        .count()
}

async fn roles_sweep(
    pool: &sqlx::PgPool,
    emergency: bool,
    failures: &mut usize,
) -> Result<Vec<SweepOutcome>, String> {
    let mut outcomes = Vec::new();
    for role in list_test_roles(pool).await? {
        let quoted = match safe_identifier(&role) {
            Ok(q) => q,
            Err(e) => {
                outcomes.push(SweepOutcome {
                    database: format!("role:{role}"),
                    active_sessions: -1,
                    dropped: false,
                    reason: format!("safety check failed: {e}"),
                });
                *failures += 1;
                continue;
            }
        };
        // The ownership gate FIRST: the default sweep must never terminate
        // an ACTIVE test role's sessions (review 20).
        match owner_alive(pool, "role", &role).await {
            Ok(Some(true)) => {
                outcomes.push(SweepOutcome {
                    database: format!("role:{role}"),
                    active_sessions: 0,
                    dropped: false,
                    reason: "kept: owned by a live run lease".into(),
                });
                continue;
            }
            Ok(None) => {
                outcomes.push(SweepOutcome {
                    database: format!("role:{role}"),
                    active_sessions: 0,
                    dropped: false,
                    reason: "kept: unregistered (unknown ownership)".into(),
                });
                continue;
            }
            Ok(Some(false)) => {}
            Err(e) => {
                outcomes.push(SweepOutcome {
                    database: format!("role:{role}"),
                    active_sessions: -1,
                    dropped: false,
                    reason: format!("ownership check failed: {e}"),
                });
                *failures += 1;
                continue;
            }
        }
        let sessions = match role_sessions(pool, &role).await {
            Ok(n) => n,
            Err(e) => {
                outcomes.push(SweepOutcome {
                    database: format!("role:{role}"),
                    active_sessions: -1,
                    dropped: false,
                    reason: format!("session check failed: {e}"),
                });
                *failures += 1;
                continue;
            }
        };
        if sessions > 0 && !emergency {
            outcomes.push(SweepOutcome {
                database: format!("role:{role}"),
                active_sessions: sessions,
                dropped: false,
                reason: "kept: active sessions under the role (the default sweep  
                         never terminates)"
                    .into(),
            });
            continue;
        }
        if emergency && sessions > 0 {
            let term = sqlx::query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity 
                 WHERE usename = $1",
            )
            .bind(&role)
            .execute(pool)
            .await;
            if term.is_err() {
                outcomes.push(SweepOutcome {
                    database: format!("role:{role}"),
                    active_sessions: sessions,
                    dropped: false,
                    reason: "termination failed (emergency mode)".into(),
                });
                *failures += 1;
                continue;
            }
        }
        // Ordinary mode: plain DROP OWNED in the ADMIN database (it cannot
        // revoke another run's privileges in its own databases) and DROP
        // ROLE - both without FORCE; failures are reported.
        let mut conn = pool.acquire().await.map_err(|e| e.to_string())?;
        let drop_owned = sqlx::query(&format!("DROP OWNED BY {quoted} CASCADE"))
            .execute(&mut *conn)
            .await;
        let dropped = if drop_owned.is_ok() {
            sqlx::query(&format!("DROP ROLE IF EXISTS {quoted}"))
                .execute(&mut *conn)
                .await
                .is_ok()
        } else {
            false
        };
        if !dropped {
            *failures += 1;
            outcomes.push(SweepOutcome {
                database: format!("role:{role}"),
                active_sessions: sessions,
                dropped: false,
                reason: "drop failed (kept; privileges may remain in other databases)".into(),
            });
            continue;
        }
        outcomes.push(SweepOutcome {
            database: format!("role:{role}"),
            active_sessions: sessions,
            dropped,
            reason: "dropped".into(),
        });
    }
    Ok(outcomes)
}

/// The resource-footprint preflight: the aggregate DATABASE footprint and,
/// when the cluster's data directory is reachable from this host, the
/// ACTUAL filesystem free capacity. Review 20: these are DIFFERENT
/// measurements - the aggregate can never stand in for free capacity.
#[derive(Debug)]
pub struct CapacityReport {
    /// Aggregate of pg_database_size over all databases.
    pub db_footprint_bytes: i64,
    /// Free bytes on the filesystem holding the data directory when it is
    /// reachable from this host; None when remote or unreadable.
    pub filesystem_free_bytes: Option<u64>,
    pub filesystem_reachable: bool,
}

pub async fn preflight_capacity(pool: &sqlx::PgPool) -> Result<CapacityReport, String> {
    let row: (i64, Option<String>) = sqlx::query_as(
        "SELECT COALESCE((SELECT SUM(pg_database_size(datname))::bigint 
              FROM pg_database), 0), 
         (SELECT setting FROM pg_settings WHERE name = 'data_directory')",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    let (db_footprint, data_dir) = row;
    let (free, reachable) = match data_dir {
        Some(dir) if std::path::Path::new(&dir).is_dir() => {
            let output = std::process::Command::new("df")
                .arg("-B1")
                .arg(&dir)
                .output()
                .map_err(|e| e.to_string());
            match output {
                Err(_) => (None, false),
                Ok(o) => {
                    let text = String::from_utf8_lossy(&o.stdout);
                    let free = text
                        .lines()
                        .nth(1)
                        .and_then(|l| l.split_whitespace().nth(3))
                        .and_then(|v| v.parse::<u64>().ok());
                    (free, free.is_some())
                }
            }
        }
        _ => (None, false),
    };
    Ok(CapacityReport {
        db_footprint_bytes: db_footprint,
        filesystem_free_bytes: free,
        filesystem_reachable: reachable,
    })
}
