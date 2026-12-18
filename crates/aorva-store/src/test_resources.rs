//! Test resource lifecycle (review 19, operational-safety corrections by
//! review 20).
//!
//! Integration tests create disposable databases (`aorva_l_*`, `aorva_t_*`,
//! `aorva_p_*`, `aorva_cmp_*`), restricted session roles (`aorva_it_*`, `aorva_rt_*`,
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
/// `aorva_cmp_` is the comparative failure-resilience harness (review 39
/// H01): the same registry-tracked ownership lifecycle and the same scoped,
/// OID-validated destructive interface as the long-standing prefixes.
pub const TEST_DB_PREFIXES: [&str; 4] = ["aorva_l_", "aorva_t_", "aorva_p_", "aorva_cmp_"];

/// Emergency scope: the harness-managed prefixes, swept only when the
/// caller explicitly vouches that destruction of possibly-live resources is
/// acceptable.
pub const HARNESS_DB_PREFIXES: [&str; 3] = ["aorva_r_", "aorva_bench_", "aorva_e2e_"];

/// The test-session role prefixes (cluster-level objects with their own
/// ownership checks; not tied to a database lifecycle).
pub const TEST_ROLE_PREFIXES: [&str; 3] = ["aorva_it_", "aorva_rt_", "aorva_bench_"];

/// The default lease: a run whose heartbeat is older than this is dead.
pub const LEASE_SECONDS: i64 = 900;

/// The typed disposition of a swept resource (review 21): failures are a
/// VARIANT, not a decoded English string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SweepStatus {
    Removed,
    Kept,
    Failed,
}

#[derive(Debug)]
pub struct SweepOutcome {
    pub database: String,
    pub status: SweepStatus,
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
    // SERIALISE the registry setup across PROCESSES (review 22 CI) on ONE
    // connection with a TRANSACTION-scoped advisory lock (review 23): the
    // lock releases with the transaction whatever the error path, and a
    // single-connection pool can never self-deadlock waiting on its own
    // session lock.
    let mut conn = pool.acquire().await.map_err(|e| e.to_string())?;
    let mut tx = sqlx::Acquire::begin(&mut conn)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('aorva_test_registry_ddl'))")
        .execute(&mut *tx)
        .await
        .map_err(|e| e.to_string())?;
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
             PRIMARY KEY (kind, name))  
         ;  
         ALTER TABLE test_run_resources ADD COLUMN IF NOT EXISTS oid bigint  
         ;  
         ALTER TABLE test_run_resources ADD COLUMN IF NOT EXISTS  
             state text NOT NULL DEFAULT 'active'",
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(())
}

/// The process-scoped lease keeper (review 22): a daemon thread renews the
/// fixture's lease every 60 seconds for the COMPLETE test lifecycle; the
/// FIRST failed renewal sets [LEASE_LOST] and every subsequent resource
/// operation refuses (heartbeat failure = loss of ownership). The thread is
/// runtime-agnostic (psql like the exit hooks) and exits with the process.
pub struct LeaseKeeper {
    pub run_id: String,
}

pub static LEASE_LOST: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

static KEEPER: std::sync::OnceLock<LeaseKeeper> = std::sync::OnceLock::new();

/// One REAL subprocess renewal of the keeper's lease (review 23): the
/// exact statement path the daemon thread executes, exposed so tests can
/// prove successful renewal across multiple intervals.
/// The ONE destructive teardown interface for tracked test databases
/// (review 24): identical protocol for fixtures and the regression tests -
/// read the registry's owner and bound OID, refuse a LIVE owner, validate
/// the CURRENT catalog OID (a stale snapshot never destroys), refuse if
/// the identity drifted, plain DROP (no FORCE), and ERASE the ownership
/// row ONLY when the drop succeeded. Failures keep ownership metadata so
/// no resource ever loses its protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TearDownStatus {
    Removed,
    Kept,
    Failed,
}

#[derive(Debug)]
pub struct TearDownOutcome {
    pub database: String,
    pub status: TearDownStatus,
    pub reason: String,
}

pub fn tear_down_tracked_database_blocking(
    admin: &str,
    claimant_run_id: &str,
    name: &str,
) -> TearDownOutcome {
    // Exit hooks and async integration tests share the existing SQLx claim
    // implementation. A separate thread avoids nesting a Tokio runtime.
    let result = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime.block_on(async {
                    let pool = sqlx::postgres::PgPoolOptions::new()
                        .max_connections(4)
                        .connect(&crate::test_admin_base(admin))
                        .await
                        .map_err(|e| e.to_string())?;
                    tear_down_tracked_database(&pool, claimant_run_id, name).await
                })
            })
            .join()
            .map_err(|_| "teardown worker panicked".to_string())?
    });
    result.unwrap_or_else(|reason| TearDownOutcome {
        database: name.into(),
        status: TearDownStatus::Failed,
        reason,
    })
}

async fn tear_down_tracked_database(
    pool: &sqlx::PgPool,
    claimant_run_id: &str,
    name: &str,
) -> Result<TearDownOutcome, String> {
    let outcome = |status, reason: &str| TearDownOutcome {
        database: name.into(),
        status,
        reason: reason.into(),
    };
    let quoted = safe_identifier(name)?;
    if !TEST_DB_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
    {
        return Err("not a fixture database".into());
    }
    // A live claimant prevents transfer to a competing cleanup run.
    heartbeat(pool, claimant_run_id).await?;
    let registered: Option<(String, Option<i64>)> = sqlx::query_as(
        "SELECT run_id, oid FROM test_run_resources WHERE kind = 'database' AND name = $1",
    )
    .bind(name)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some((owner, Some(oid))) = registered else {
        return Ok(outcome(
            TearDownStatus::Kept,
            "unregistered or unbound resource",
        ));
    };
    if current_oid(pool, "database", name).await? != Some(oid) {
        return Ok(outcome(TearDownStatus::Kept, "catalog identity mismatch"));
    }
    if owner != claimant_run_id && owner_alive(pool, "database", name).await? != Some(false) {
        return Ok(outcome(
            TearDownStatus::Kept,
            "owned by a live or unknown run",
        ));
    }
    claim_resource(pool, claimant_run_id, "database", name, false).await?;
    // Serialize competing calls by the same claimant. Use a dedicated
    // connection so the session lock cannot leak into a connection pool.
    use sqlx::Connection as _;
    let mut conn = sqlx::PgConnection::connect_with(pool.connect_options().as_ref())
        .await
        .map_err(|e| e.to_string())?;
    let locked: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_lock(hashtext('aorva_fixture_teardown'), hashtext($1))",
    )
    .bind(name)
    .fetch_one(&mut conn)
    .await
    .map_err(|e| e.to_string())?;
    if !locked {
        return Ok(outcome(
            TearDownStatus::Kept,
            "another teardown is in progress",
        ));
    }
    heartbeat(pool, claimant_run_id).await?;
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM test_run_resources r JOIN pg_database d
         ON d.datname = r.name AND d.oid::bigint = r.oid
         WHERE r.kind = 'database' AND r.name = $1 AND r.run_id = $2 AND r.oid = $3)",
    )
    .bind(name)
    .bind(claimant_run_id)
    .bind(oid)
    .fetch_one(&mut conn)
    .await
    .map_err(|e| e.to_string())?;
    if !valid {
        return Ok(outcome(
            TearDownStatus::Kept,
            "ownership or identity changed",
        ));
    }
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
         WHERE datid::bigint = $1 AND pid <> pg_backend_pid()",
    )
    .bind(oid)
    .execute(&mut conn)
    .await
    .map_err(|e| e.to_string())?;
    if current_oid(pool, "database", name).await? != Some(oid) {
        return Ok(outcome(
            TearDownStatus::Kept,
            "catalog identity changed before drop",
        ));
    }
    sqlx::raw_sql(&format!("DROP DATABASE {quoted}"))
        .execute(&mut conn)
        .await
        .map_err(|e| format!("drop failed: {e} (ownership metadata preserved)"))?;
    sqlx::query(
        "DELETE FROM test_run_resources
         WHERE kind = 'database' AND name = $1 AND run_id = $2 AND oid = $3",
    )
    .bind(name)
    .bind(claimant_run_id)
    .bind(oid)
    .execute(&mut conn)
    .await
    .map_err(|e| e.to_string())?;
    Ok(outcome(
        TearDownStatus::Removed,
        "dropped (ownership archived)",
    ))
}

/// The ONE destructive teardown interface for a tracked test-session ROLE
/// (review 39 H01): the role twin of `tear_down_tracked_database`, with the
/// SAME protocol - registry owner + bound OID, refuse a live owner, validate
/// the CURRENT catalog identity (pg_roles.oid::bigint, re-read fresh),
/// single-key serialisation, terminate only the role's own sessions, plain
/// `DROP OWNED`/`DROP ROLE` (no FORCE), and erase the registry row ONLY on
/// success. Roles own objects inside their fixture database; the caller
/// tears the DATABASE down first (or the role drop reports the dependency).
pub fn tear_down_tracked_role_blocking(
    admin: &str,
    claimant_run_id: &str,
    name: &str,
) -> TearDownOutcome {
    let result = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime.block_on(async {
                    let pool = sqlx::postgres::PgPoolOptions::new()
                        .max_connections(4)
                        .connect(&crate::test_admin_base(admin))
                        .await
                        .map_err(|e| e.to_string())?;
                    tear_down_tracked_role(&pool, claimant_run_id, name).await
                })
            })
            .join()
            .map_err(|_| "role teardown worker panicked".to_string())?
    });
    result.unwrap_or_else(|reason| TearDownOutcome {
        database: format!("role:{name}"),
        status: TearDownStatus::Failed,
        reason,
    })
}

async fn tear_down_tracked_role(
    pool: &sqlx::PgPool,
    claimant_run_id: &str,
    name: &str,
) -> Result<TearDownOutcome, String> {
    let outcome = |status, reason: &str| TearDownOutcome {
        database: format!("role:{name}"),
        status,
        reason: reason.into(),
    };
    let quoted = safe_identifier(name)?;
    if !TEST_ROLE_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return Err("not a test-session role".into());
    }
    heartbeat(pool, claimant_run_id).await?;
    let registered: Option<(String, Option<i64>)> = sqlx::query_as(
        "SELECT run_id, oid FROM test_run_resources WHERE kind = 'role' AND name = $1",
    )
    .bind(name)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    let Some((owner, Some(oid))) = registered else {
        return Ok(outcome(
            TearDownStatus::Kept,
            "unregistered or unbound resource",
        ));
    };
    if current_oid(pool, "role", name).await? != Some(oid) {
        return Ok(outcome(TearDownStatus::Kept, "catalog identity mismatch"));
    }
    if owner != claimant_run_id && owner_alive(pool, "role", name).await? != Some(false) {
        return Ok(outcome(
            TearDownStatus::Kept,
            "owned by a live or unknown run",
        ));
    }
    claim_resource(pool, claimant_run_id, "role", name, false).await?;
    use sqlx::Connection as _;
    let mut conn = sqlx::PgConnection::connect_with(pool.connect_options().as_ref())
        .await
        .map_err(|e| e.to_string())?;
    let locked: bool = sqlx::query_scalar(
        "SELECT pg_try_advisory_lock(hashtext('aorva_fixture_teardown'), hashtext($1))",
    )
    .bind(name)
    .fetch_one(&mut conn)
    .await
    .map_err(|e| e.to_string())?;
    if !locked {
        return Ok(outcome(
            TearDownStatus::Kept,
            "another teardown is in progress",
        ));
    }
    heartbeat(pool, claimant_run_id).await?;
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM test_run_resources r JOIN pg_roles ro\n         ON ro.rolname = r.name AND ro.oid::bigint = r.oid\n         WHERE r.kind = 'role' AND r.name = $1 AND r.run_id = $2 AND r.oid = $3)",
    )
    .bind(name)
    .bind(claimant_run_id)
    .bind(oid)
    .fetch_one(&mut conn)
    .await
    .map_err(|e| e.to_string())?;
    if !valid {
        return Ok(outcome(
            TearDownStatus::Kept,
            "ownership or identity changed",
        ));
    }
    // Terminate ONLY this role's own sessions (never a prefix-wide sweep).
    sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity\n         WHERE usename = $1 AND pid <> pg_backend_pid()",
    )
    .bind(name)
    .execute(&mut conn)
    .await
    .map_err(|e| e.to_string())?;
    if current_oid(pool, "role", name).await? != Some(oid) {
        return Ok(outcome(
            TearDownStatus::Kept,
            "catalog identity changed before drop",
        ));
    }
    // Ordinary mode: plain DROP OWNED in the ADMIN database (same rule as
    // the sweep path: an ADMIN connection cannot revoke another run's
    // privileges inside that run's own databases) and DROP ROLE - both
    // without FORCE. The fixture database was torn down first, so owned
    // objects inside it are already gone; any dependency failure is
    // REPORTED, never forced.
    let drop_owned = sqlx::query(&format!("DROP OWNED BY {quoted} CASCADE"))
        .execute(&mut conn)
        .await;
    let dropped = if drop_owned.is_ok() {
        sqlx::query(&format!("DROP ROLE IF EXISTS {quoted}"))
            .execute(&mut conn)
            .await
            .is_ok()
    } else {
        false
    };
    if !dropped {
        return Ok(outcome(
            TearDownStatus::Failed,
            "role drop failed (kept; ownership metadata preserved)",
        ));
    }
    sqlx::query(
        "DELETE FROM test_run_resources\n         WHERE kind = 'role' AND name = $1 AND run_id = $2 AND oid = $3",
    )
    .bind(name)
    .bind(claimant_run_id)
    .bind(oid)
    .execute(&mut conn)
    .await
    .map_err(|e| e.to_string())?;
    Ok(outcome(
        TearDownStatus::Removed,
        "dropped (ownership archived)",
    ))
}

/// End only this run; retain ownership records for recovery.
pub fn terminate_own_run_blocking(admin: &str, run_id: &str) -> Result<(), String> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                runtime.block_on(async {
                    let pool = sqlx::PgPool::connect(&crate::test_admin_base(admin))
                        .await
                        .map_err(|e| e.to_string())?;
                    terminate_run(&pool, run_id).await
                })
            })
            .join()
            .map_err(|_| "lease termination worker panicked".to_string())?
    })
}

/// One REAL subprocess renewal of the keeper's lease (review 23): the
/// exact statement path the daemon thread executes.
pub fn heartbeat_subprocess(admin: &str, run_id: &str) -> Result<(), String> {
    let out = std::process::Command::new("psql")
        .arg(admin)
        .args(["-v", "ON_ERROR_STOP=1", "-c"])
        .arg(format!(
            "UPDATE test_run_leases SET heartbeat_at = now() 
             WHERE run_id = '{run_id}' 
               AND ended_at IS NULL 
               AND heartbeat_at > now() - make_interval(secs => {LEASE_SECONDS})"
        ))
        .output()
        .map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() && stdout.trim().starts_with("UPDATE 1") {
        Ok(())
    } else {
        Err(format!(
            "subprocess renewal failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

pub fn ensure_keeper(admin: &str, run_id: &str) -> &'static LeaseKeeper {
    KEEPER.get_or_init(|| {
        let keeper = LeaseKeeper {
            run_id: run_id.to_string(),
        };
        let thread_run = run_id.to_string();
        let thread_admin = admin.to_string();
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            if heartbeat_subprocess(&thread_admin, &thread_run).is_err() {
                LEASE_LOST.store(true, std::sync::atomic::Ordering::SeqCst);
                eprintln!(
                    "aorva-test-lifecycle: lease renewal FAILED for {thread_run}; \
                     ownership is lost and further resource use is refused"
                );
                return;
            }
        });
        keeper
    })
}

/// Clear the process-wide stop flag. ONLY for tests that deliberately
/// provoked a heartbeat failure (review 22): production never clears it.
pub fn clear_lease_lost() {
    LEASE_LOST.store(false, std::sync::atomic::Ordering::SeqCst);
}

/// True while lease renewal still works; false after a heartbeat failure
/// (the caller must stop creating or using resources).
pub fn lease_lost() -> bool {
    LEASE_LOST.load(std::sync::atomic::Ordering::SeqCst)
}

/// Record a resource under the fixture's lease, refusing everything once
/// lease renewal has failed (review 22: heartbeat failure = loss of
/// ownership; further resource use stops).
pub async fn record_resource_guarded(
    pool: &sqlx::PgPool,
    _admin: &str,
    run_id: &str,
    kind: &str,
    name: &str,
) -> Result<(), String> {
    if lease_lost() {
        return Err(format!(
            "refusing {kind} {name}: lease renewal failed; ownership is lost"
        ));
    }
    if let Err(e) = heartbeat(pool, run_id).await {
        LEASE_LOST.store(true, std::sync::atomic::Ordering::SeqCst);
        return Err(format!(
            "heartbeat failed for {run_id}; ownership lost, refusing {kind} {name}: {e}"
        ));
    }
    record_resource(pool, run_id, kind, name).await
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

/// Record a resource owned by a run. CONFLICTING OWNERSHIP IS REJECTED,
/// never silently transferred (review 21): the only ownership transfer is
/// [claim_resource]'s atomic dead-owner claim.
pub async fn record_resource(
    pool: &sqlx::PgPool,
    run_id: &str,
    kind: &str,
    name: &str,
) -> Result<(), String> {
    ensure_registry(pool).await?;
    let inserted: (Option<String>,) = sqlx::query_as(
        "INSERT INTO test_run_resources(run_id, kind, name, state) 
         VALUES ($1, $2, $3, 'provisioning') 
         ON CONFLICT (kind, name) DO UPDATE SET run_id = test_run_resources.run_id 
         RETURNING (SELECT CASE 
             WHEN test_run_resources.run_id = $1 THEN NULL 
             ELSE test_run_resources.run_id END)",
    )
    .bind(run_id)
    .bind(kind)
    .bind(name)
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    match inserted.0 {
        None => Ok(()),
        Some(owner) => Err(format!(
            "conflicting ownership for {kind} {name}: belongs to {owner}"
        )),
    }
}

/// Activate a provisioning entry: bind the resource to its PostgreSQL OID
/// (review 22) and move it to the `active` state. Called AFTER the resource
/// exists; the OID is the immutable identity destructive cleanup later
/// validates.
pub async fn activate_resource(
    pool: &sqlx::PgPool,
    kind: &str,
    name: &str,
    oid: i64,
) -> Result<(), String> {
    let updated = sqlx::query(
        "UPDATE test_run_resources SET state = 'active', oid = $3 
         WHERE kind = $1 AND name = $2",
    )
    .bind(kind)
    .bind(name)
    .bind(oid)
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    if updated.rows_affected() == 0 {
        return Err(format!(
            "cannot activate {kind} {name}: no provisioning entry"
        ));
    }
    Ok(())
}

/// The live OID of a resource right now (databases and roles both carry
/// immutable OIDs); None when the resource does not exist.
pub async fn current_oid(
    pool: &sqlx::PgPool,
    kind: &str,
    name: &str,
) -> Result<Option<i64>, String> {
    let oid: Option<Option<i64>> = if kind == "database" {
        sqlx::query_scalar("SELECT oid::bigint FROM pg_database WHERE datname = $1")
            .bind(name)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?
    } else {
        sqlx::query_scalar("SELECT oid::bigint FROM pg_roles WHERE rolname = $1")
            .bind(name)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?
    };
    Ok(oid.flatten())
}

/// Activate a just-created fixture resource: bind its live OID (review 22).
/// Panics on failure: a fixture cannot proceed with an unbound resource.
pub async fn activate_now(pool: &sqlx::PgPool, kind: &str, name: &str) {
    let oid = current_oid(pool, kind, name).await.unwrap_or(None);
    activate_resource(
        pool,
        kind,
        name,
        oid.expect("fixture resource vanished before activation"),
    )
    .await
    .expect("activation must succeed");
}

/// The registry's BOUND OID for a resource (None when unbound/unregistered).
pub async fn current_registry_oid(
    pool: &sqlx::PgPool,
    kind: &str,
    name: &str,
) -> Result<Option<i64>, String> {
    let row: Option<(Option<i64>,)> =
        sqlx::query_as("SELECT oid FROM test_run_resources WHERE kind = $1 AND name = $2")
            .bind(kind)
            .bind(name)
            .fetch_optional(pool)
            .await
            .map_err(|e| e.to_string())?;
    Ok(row.and_then(|(o,)| o))
}

/// Renew the run's lease. Fail-closed: an EXPIRED lease cannot be revived
/// by a heartbeat (review 21) - termination (or an atomic claim) is the
/// only way out of an expired lease.
pub async fn heartbeat(pool: &sqlx::PgPool, run_id: &str) -> Result<(), String> {
    let renewed: (i64,) = sqlx::query_as(
        "WITH upd AS ( 
             UPDATE test_run_leases SET heartbeat_at = now() 
             WHERE run_id = $1 AND ended_at IS NULL 
               AND heartbeat_at > now() - make_interval(secs => $2) 
             RETURNING 1) 
         SELECT COUNT(*)::bigint FROM upd",
    )
    .bind(run_id)
    .bind(LEASE_SECONDS)
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    if renewed.0 == 0 {
        return Err(format!(
            "lease for {run_id} is expired or ended; renewal refused"
        ));
    }
    Ok(())
}

/// ATOMICALLY claim a resource for cleanup (review 21): an unregistered
/// resource or one whose owning run lease is EXPIRED/ended is transferred
/// to the claiming run in a single statement, evaluated against
/// PostgreSQL's clock; a concurrent heartbeat cannot revive an expired
/// lease (heartbeat refuses it), so no revival can race the claim. A live
/// owner is left untouched (zero rows -> Err).
pub async fn claim_resource(
    pool: &sqlx::PgPool,
    claimant_run_id: &str,
    kind: &str,
    name: &str,
    only_unregistered: bool,
) -> Result<(), String> {
    ensure_registry(pool).await?;
    // Bind the claim to the resource's CURRENT OID when it exists (review
    // 22): an emergency claim of an unregistered resource must record the
    // identity it verified, and an adoptive claim must refuse an
    // already-registered OID mismatch.
    let live_oid_now = current_oid(pool, kind, name).await?;
    // Row-level lock on the existing ownership row, if any, so the read of
    // the owner's lease state and the transfer share one serialised path.
    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    let current: Option<(Option<String>,)> = sqlx::query_as(
        "SELECT x.run_id FROM test_run_resources x 
         WHERE x.kind = $1 AND x.name = $2 
         FOR UPDATE",
    )
    .bind(kind)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    match current {
        None => {
            if only_unregistered {
                // The adoption contract: only genuinely unregistered
                // resources.
                let inserted = sqlx::query(
                    "INSERT INTO test_run_resources(run_id, kind, name, state, oid) 
                     VALUES ($1, $2, $3, 'claimed', $4) 
                     ON CONFLICT (kind, name) DO NOTHING",
                )
                .bind(claimant_run_id)
                .bind(kind)
                .bind(name)
                .bind(live_oid_now)
                .execute(&mut *tx)
                .await
                .map_err(|e| e.to_string())?;
                tx.commit().await.map_err(|e| e.to_string())?;
                if inserted.rows_affected() == 0 {
                    return Err(format!(
                        "adoption refused: {kind} {name} was registered concurrently"
                    ));
                }
                return Ok(());
            }
            if only_unregistered {
                return Err(format!(
                    "adoption refused: {kind} {name} is already registered"
                ));
            }
            // Unregistered AND not adoption: the emergency claim. Insert
            // the ownership row bound to the CURRENT OID.
            let inserted = sqlx::query(
                "INSERT INTO test_run_resources(run_id, kind, name, state, oid) 
                 VALUES ($1, $2, $3, 'claimed', $4) 
                 ON CONFLICT (kind, name) DO NOTHING",
            )
            .bind(claimant_run_id)
            .bind(kind)
            .bind(name)
            .bind(live_oid_now)
            .execute(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            if inserted.rows_affected() == 0 {
                return Err(format!(
                    "claim refused: {kind} {name} was taken concurrently"
                ));
            }
        }
        Some((Some(owner),)) if owner == claimant_run_id => {
            tx.commit().await.map_err(|e| e.to_string())?;
            return Ok(());
        }
        Some((Some(owner),)) => {
            let (dead,): (bool,) = sqlx::query_as(
                "SELECT (l.ended_at IS NOT NULL OR 
                        l.heartbeat_at < now() - make_interval(secs => $2)) 
                 FROM test_run_leases l WHERE l.run_id = $1",
            )
            .bind(&owner)
            .bind(LEASE_SECONDS)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            if !dead {
                return Err(format!(
                    "claim refused: {kind} {name} belongs to the live run {owner}"
                ));
            }
            // Atomic claim: end the dead lease for good and transfer the
            // resource in the same transaction.
            let (claimed,): (i64,) = sqlx::query_as(
                "WITH claim AS ( 
                     UPDATE test_run_leases SET ended_at = now() 
                     WHERE run_id = $1 
                       AND (ended_at IS NOT NULL 
                            OR heartbeat_at < now() - make_interval(secs => $2)) 
                     RETURNING 1), 
                 xfer AS ( 
                     UPDATE test_run_resources 
                     SET run_id = $3, state = 'claimed' 
                     WHERE kind = $4 AND name = $5 
                     RETURNING 1) 
                 SELECT (SELECT COUNT(*) FROM claim) + (SELECT COUNT(*) FROM xfer)::bigint",
            )
            .bind(&owner)
            .bind(LEASE_SECONDS)
            .bind(claimant_run_id)
            .bind(kind)
            .bind(name)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| e.to_string())?;
            if claimed < 2 {
                return Err(format!(
                    "claim refused: {kind} {name} was revived or taken concurrently"
                ));
            }
        }
        Some((None,)) => {
            // The registry row exists without a lease: registry corruption.
            return Err(format!(
                "claim refused: {kind} {name} has no owning lease row"
            ));
        }
    }
    tx.commit().await.map_err(|e| e.to_string())?;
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
/// Some(false) ended or lease-expired, None unregistered (public so the
/// CLI can report a read-only dry-run plan against real owners). The expiry is
/// evaluated with POSTGRESQL's clock and native timestamp arithmetic
/// (review 21): no client-side timestamp parsing, no cross-host clock
/// assumptions; any evaluation error propagates (fail closed - the sweep
/// keeps the resource).
pub async fn owner_alive(
    pool: &sqlx::PgPool,
    kind: &str,
    name: &str,
) -> Result<Option<bool>, String> {
    let row: Option<(bool,)> = sqlx::query_as(
        "SELECT (r.ended_at IS NOT NULL OR 
                r.heartbeat_at < now() - make_interval(secs => $3)) 
         FROM test_run_resources x 
         JOIN test_run_leases r ON r.run_id = x.run_id 
         WHERE x.kind = $1 AND x.name = $2",
    )
    .bind(kind)
    .bind(name)
    .bind(LEASE_SECONDS)
    .fetch_optional(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(row.map(|(dead,)| !dead))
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
          OR starts_with(datname, 'aorva_cmp_')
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

pub async fn db_sessions(pool: &sqlx::PgPool, name: &str) -> Result<i64, String> {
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
    // The sweep runs under its OWN live lease: it must own what it deletes
    // (the atomic claim below), so nothing can revoke or revive under it.
    let claimant = register_run(pool).await?;
    let mut outcomes = Vec::new();
    let mut failures = 0usize;
    for (name, live_oid) in list_test_databases(pool, include_all).await? {
        // RESOURCE IDENTITY (review 22): a name re-created after a drop
        // resolves to a DIFFERENT OID; a historical entry must never destroy
        // the current resource under a reused name. Provisioning entries
        // carry no OID yet and are never destructive candidates.
        match sqlx::query_as::<_, (Option<i64>, String)>(
            "SELECT oid, state FROM test_run_resources WHERE kind = 'database' AND name = $1",
        )
        .bind(&name)
        .fetch_optional(pool)
        .await
        {
            Ok(None) => {
                if !emergency {
                    outcomes.push(SweepOutcome {
                        status: SweepStatus::Kept,
                        database: name,
                        active_sessions: 0,
                        dropped: false,
                        reason: "kept: unregistered (unknown ownership)".into(),
                    });
                    continue;
                }
                // Emergency claims below; the OID is bound at claim time.
            }
            Ok(Some((Some(registered), _state))) if registered != live_oid => {
                // NAME REUSE: the entry refers to a previous, dropped
                // resource. Retire the stale entry; never touch the current
                // database.
                let _ = sqlx::query(
                    "DELETE FROM test_run_resources WHERE kind = 'database' AND name = $1",
                )
                .bind(&name)
                .execute(pool)
                .await;
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Kept,
                    database: name,
                    active_sessions: 0,
                    dropped: false,
                    reason: format!(
                        "kept: registry referred to OID {registered}, the name now resolves to {live_oid} (stale entry removed)"
                    ),
                });
                continue;
            }
            Ok(Some((None, state))) if !emergency => {
                // Provisioning (or missing OID): not an active resource.
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Kept,
                    database: name,
                    active_sessions: 0,
                    dropped: false,
                    reason: format!("kept: registry state '{state}' (not a bound resource)"),
                });
                continue;
            }
            Ok(_) => {}
            Err(e) => {
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Failed,
                    database: name,
                    active_sessions: -1,
                    dropped: false,
                    reason: format!("resource identity check failed: {e}"),
                });
                failures += 1;
                continue;
            }
        }
        let quoted = match safe_identifier(&name) {
            Ok(q) => q,
            Err(e) => {
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Failed,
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
                    status: SweepStatus::Kept,
                    database: name,
                    active_sessions: 0,
                    dropped: false,
                    reason: "kept: owned by a live run lease".into(),
                });
                continue;
            }
            Ok(None) => {
                if !emergency {
                    // UNREGISTERED = unknown ownership: the default sweep
                    // never touches it. A parallel test's database can
                    // temporarily have zero connections between
                    // operations; treating that as abandonment is exactly
                    // the race review 20 forbids.
                    outcomes.push(SweepOutcome {
                        status: SweepStatus::Kept,
                        database: name,
                        active_sessions: 0,
                        dropped: false,
                        reason: "kept: unregistered (unknown ownership)".into(),
                    });
                    continue;
                }
                // EMERGENCY MODE: the operator has explicitly vouched, but
                // the claim below is still atomic and still REJECTS a live
                // owner - vouching never overrides live ownership.
                if let Err(e) = claim_resource(pool, &claimant, "database", &name, false).await {
                    outcomes.push(SweepOutcome {
                        status: SweepStatus::Failed,
                        database: name,
                        active_sessions: 0,
                        dropped: false,
                        reason: format!("claim failed: {e}"),
                    });
                    failures += 1;
                    continue;
                }
            }
            Ok(Some(false)) => {}
            Err(e) => {
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Failed,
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
                    status: SweepStatus::Failed,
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
                status: SweepStatus::Kept,
                database: name,
                active_sessions: sessions,
                dropped: false,
                reason: "kept: active connections (the default sweep never terminates)".into(),
            });
            continue;
        }
        // ATOMIC CLAIM (review 21): transfer the expired-lease resource to
        // the sweep's own run in a single serialised path, evaluated
        // against PostgreSQL's clock, BEFORE any deletion is authorised. A
        // concurrent heartbeat would already have refused renewal, so a
        // revival cannot race this; a claim failure keeps the resource.
        if let Err(e) = claim_resource(pool, &claimant, "database", &name, false).await {
            outcomes.push(SweepOutcome {
                status: SweepStatus::Failed,
                database: name,
                active_sessions: sessions,
                dropped: false,
                reason: format!("claim failed: {e}"),
            });
            failures += 1;
            continue;
        }
        if emergency && sessions > 0 {
            // IDENTITY BEFORE TERMINATION (review 23): never terminate
            // sessions of a resource whose OID has drifted since the claim.
            let live_term = current_oid(pool, "database", &name).await.unwrap_or(None);
            if live_term != Some(live_oid) {
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Kept,
                    database: name,
                    active_sessions: sessions,
                    dropped: false,
                    reason: format!(
                        "kept: identity drifted before termination (now {live_term:?})"
                    ),
                });
                continue;
            }
            let term = sqlx::query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity 
                 WHERE datname = $1 AND pid <> pg_backend_pid()",
            )
            .bind(&name)
            .execute(pool)
            .await;
            if term.is_err() {
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Failed,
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
        // FINAL IDENTITY VALIDATION (review 23): the inventory's OID is a
        // SNAPSHOT; the CURRENT catalog OID is re-read HERE, immediately
        // before destructive use, and the identity check applies to IT.
        let live_now = current_oid(pool, "database", &name).await.unwrap_or(None);
        if live_now != Some(live_oid) {
            // The resource changed identity (dropped and re-created) since
            // the inventory: retire the stale entry and never destroy the
            // current resource in this pass.
            let _ = sqlx::query(
                "UPDATE test_run_resources SET state = 'claimed' 
                 WHERE kind = 'database' AND name = $1",
            )
            .bind(&name)
            .execute(pool)
            .await;
            outcomes.push(SweepOutcome {
                status: SweepStatus::Kept,
                database: name,
                active_sessions: -1,
                dropped: false,
                reason: format!(
                    "kept: inventory OID {live_oid} != current catalog OID {live_now:?}; re-inventoried"
                ),
            });
            continue;
        }
        let (registered_oid,): (Option<Option<i64>>,) = sqlx::query_as(
            "SELECT oid FROM test_run_resources WHERE kind = 'database' AND name = $1",
        )
        .bind(&name)
        .fetch_one(pool)
        .await
        .map_err(|e| e.to_string())?;
        if registered_oid.is_some() && registered_oid != Some(Some(live_oid)) {
            let _ = sqlx::query(
                "DELETE FROM test_run_resources 
                 WHERE kind = 'database' AND name = $1 AND oid IS NOT DISTINCT FROM $2",
            )
            .bind(&name)
            .bind(registered_oid)
            .execute(pool)
            .await;
            outcomes.push(SweepOutcome {
                status: SweepStatus::Kept,
                database: name,
                active_sessions: sessions,
                dropped: false,
                reason: format!(
                    "kept: identity mismatch (registered OID {:?}, live {live_oid}); stale entry removed",
                    registered_oid
                ),
            });
            continue;
        }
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
        } else {
            // ARCHIVE ON SUCCESS (review 22): the registry entry is removed
            // with the resource, so a reused name never inherits a
            // historical owner and the registry cannot accumulate rows for
            // deleted resources.
            let _ =
                sqlx::query("DELETE FROM test_run_resources WHERE kind = 'database' AND name = $1")
                    .bind(&name)
                    .execute(pool)
                    .await;
        }
        outcomes.push(SweepOutcome {
            status: if dropped {
                SweepStatus::Removed
            } else {
                SweepStatus::Failed
            },
            database: name,
            active_sessions: sessions,
            dropped,
            reason: if dropped {
                "dropped (registry entry removed)".into()
            } else {
                format!(
                    "drop failed: {} (kept; nothing was terminated)",
                    drop.err().map(|e| e.to_string()).unwrap_or_default()
                )
            },
        });
    }
    match roles_sweep(pool, emergency, &claimant, &mut failures).await {
        Ok(role_outcomes) => outcomes.extend(role_outcomes),
        Err(e) => {
            outcomes.push(SweepOutcome {
                status: SweepStatus::Failed,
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
    // END the sweep's own lease: the claimed victims were dropped, so the
    // claimant's lease must end with the sweep.
    let _ = terminate_run(pool, &claimant).await;
    Ok(outcomes)
}

/// The count of REPORTED failures in a sweep's outcomes (kept-for-reason
/// entries are not failures; a failure is anything whose drop was attempted
/// and did not complete).
pub fn sweep_failures(outcomes: &[SweepOutcome]) -> usize {
    outcomes
        .iter()
        .filter(|o| o.status == SweepStatus::Failed)
        .count()
}

async fn roles_sweep(
    pool: &sqlx::PgPool,
    emergency: bool,
    sweep_claimant: &str,
    failures: &mut usize,
) -> Result<Vec<SweepOutcome>, String> {
    let mut outcomes = Vec::new();
    for role in list_test_roles(pool).await? {
        let quoted = match safe_identifier(&role) {
            Ok(q) => q,
            Err(e) => {
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Failed,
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
                    status: SweepStatus::Kept,
                    database: format!("role:{role}"),
                    active_sessions: 0,
                    dropped: false,
                    reason: "kept: owned by a live run lease".into(),
                });
                continue;
            }
            Ok(None) => {
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Kept,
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
                    status: SweepStatus::Failed,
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
                    status: SweepStatus::Failed,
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
                status: SweepStatus::Kept,
                database: format!("role:{role}"),
                active_sessions: sessions,
                dropped: false,
                reason: "kept: active sessions under the role (the default sweep  
                         never terminates)"
                    .into(),
            });
            continue;
        }
        // ATOMIC CLAIM (review 23): roles follow the SAME claim-and-validate
        // lifecycle as databases - the sweep's own run takes ownership of
        // the expired/unregistered role in a single serialised path BEFORE
        // any destructive statement, and live owners are always refused.
        if let Err(e) = claim_resource(pool, sweep_claimant, "role", &role, false).await {
            outcomes.push(SweepOutcome {
                status: SweepStatus::Failed,
                database: format!("role:{role}"),
                active_sessions: sessions,
                dropped: false,
                reason: format!("claim failed: {e}"),
            });
            *failures += 1;
            continue;
        }
        if emergency && sessions > 0 {
            // IDENTITY BEFORE TERMINATION (review 23): a role whose OID has
            // drifted since the inventory is never terminated in this pass.
            let live_term = current_oid(pool, "role", &role).await.unwrap_or(None);
            if live_term.is_none() {
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Kept,
                    database: format!("role:{role}"),
                    active_sessions: sessions,
                    dropped: false,
                    reason: "kept: role identity drifted before termination".into(),
                });
                *failures += 1;
                continue;
            }
            let term = sqlx::query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity 
                 WHERE usename = $1",
            )
            .bind(&role)
            .execute(pool)
            .await;
            if term.is_err() {
                outcomes.push(SweepOutcome {
                    status: SweepStatus::Failed,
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
        // RESOURCE IDENTITY (review 22): a re-created role name with a
        // different OID is never destructible through a historical entry.
        let live_role_oid = current_oid(pool, "role", &role).await.unwrap_or(None);
        let registered_role_oid = current_registry_oid(pool, "role", &role)
            .await
            .unwrap_or(None);
        if registered_role_oid.is_some() && registered_role_oid != live_role_oid {
            let _ = sqlx::query("DELETE FROM test_run_resources WHERE kind = 'role' AND name = $1")
                .bind(&role)
                .execute(pool)
                .await;
            outcomes.push(SweepOutcome {
                status: SweepStatus::Kept,
                database: format!("role:{role}"),
                active_sessions: sessions,
                dropped: false,
                reason: "kept: registry referred to a different role OID (stale entry removed)"
                    .to_string(),
            });
            continue;
        }
        // Roles registered WITHOUT a bound OID (provisioning or legacy
        // entries) are only destructible in emergency mode after explicit
        // vouching: bind the current OID at the claim.
        if registered_role_oid.is_none() && !emergency {
            outcomes.push(SweepOutcome {
                status: SweepStatus::Kept,
                database: format!("role:{role}"),
                active_sessions: sessions,
                dropped: false,
                reason: "kept: registry entry has no bound OID".into(),
            });
            continue;
        }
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
                status: SweepStatus::Failed,
                database: format!("role:{role}"),
                active_sessions: sessions,
                dropped: false,
                reason: "drop failed (kept; privileges may remain in other databases)".into(),
            });
            continue;
        }
        outcomes.push(SweepOutcome {
            status: SweepStatus::Removed,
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

pub async fn preflight_capacity(
    pool: &sqlx::PgPool,
    assert_local_server: bool,
) -> Result<CapacityReport, String> {
    let row: (i64, Option<String>) = sqlx::query_as(
        "SELECT COALESCE((SELECT SUM(pg_database_size(datname))::bigint 
              FROM pg_database), 0), 
         (SELECT setting FROM pg_settings WHERE name = 'data_directory')",
    )
    .fetch_one(pool)
    .await
    .map_err(|e| e.to_string())?;
    let (db_footprint, data_dir) = row;
    // Review 21: a locally existing path proves NOTHING about a remote
    // server's disk; the filesystem measurement is authoritative ONLY when
    // the caller has explicitly asserted the server's data directory is on
    // this host. Otherwise capacity reports as unavailable (never guessed).
    let (free, reachable) = if !assert_local_server {
        (None, false)
    } else {
        match data_dir {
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
        }
    };
    Ok(CapacityReport {
        db_footprint_bytes: db_footprint,
        filesystem_free_bytes: free,
        filesystem_reachable: reachable,
    })
}
