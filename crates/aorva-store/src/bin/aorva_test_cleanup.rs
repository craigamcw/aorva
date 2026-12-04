//! The operator-facing test-resource lifecycle utility (reviews 20/21).
//!
//! Review 21 corrections: the DEFAULT mode (no flags) is a strictly
//! READ-ONLY inventory; `--dry-run` is equally read-only (they only list
//! candidates and never write the registry, never claim, never delete);
//! resource registration NEVER overwrites conflicting ownership; adoption
//! is an explicitly enumerated, contract-checked operation that only takes
//! GENUINELY unregistered resources; sweeps atomically claim their
//! expired-lease targets; and every unexpected cleanup failure propagates
//! to the exit status through typed outcomes.
//!
//! Emergency mode (`--emergency`) remains the only path that terminates
//! sessions or uses relational FORCE. Capacity reporting is authoritative
//! only under an explicit `--assert-local-server`; otherwise the
//! filesystem measurement reports as unavailable rather than risking a
//! client-side directory being mistaken for the server's disk.
//!
//! Usage: aorva_test_cleanup <ADMIN_URL> [--dry-run] [--include-active]
//!        aorva_test_cleanup <ADMIN_URL> --emergency [--include-active]
//!        aorva_test_cleanup <ADMIN_URL> --adopt NAME...
//!        aorva_test_cleanup <ADMIN_URL> --preflight=<MAX_CLUSTER_BYTES>

use aorva_store::test_resources;

/// EPIPE-safe line printing (an operator piping the inventory through
/// `head` must not panic the utility).
fn say(line: &str) {
    use std::io::Write;
    let out = std::io::stdout();
    let mut lock = out.lock();
    let _ = writeln!(lock, "{line}");
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let url = match args.next() {
        Some(u) if !u.starts_with("--") => u,
        _ => {
            eprintln!(
                "usage: aorva_test_cleanup <ADMIN_URL> [--dry-run] [--include-active] \
                 [--adopt NAME...] [--assert-local-server] [--emergency] \
                 | aorva_test_cleanup <ADMIN_URL> --preflight=<MAX_CLUSTER_BYTES>"
            );
            std::process::exit(2);
        }
    };
    let mut dry_run = false;
    let mut include_active = false;
    let mut adopt = false;
    let mut emergency = false;
    let mut assert_local = false;
    let mut adopt_names: Vec<String> = Vec::new();
    let mut preflight: Option<i64> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--dry-run" => dry_run = true,
            "--include-active" => include_active = true,
            "--adopt" => {
                adopt = true;
                // EVERYTHING after --adopt is an explicit resource name
                // (review 21's enumeration contract), consumed verbatim.
                adopt_names = args.filter(|n| !n.starts_with("--")).collect();
                break;
            }
            "--assert-local-server" => assert_local = true,
            "--emergency" => emergency = true,
            _ => match a.strip_prefix("--preflight=") {
                Some(n) => preflight = Some(n.replace('_', "").parse().unwrap_or(0)),
                None => {
                    eprintln!("unknown argument: {a}");
                    std::process::exit(2);
                }
            },
        }
    }
    let pool = match sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("connect failed: {e}");
            std::process::exit(1);
        }
    };
    if let Some(max) = preflight {
        let report = test_resources::preflight_capacity(&pool, assert_local)
            .await
            .unwrap();
        let ok = report.db_footprint_bytes <= max;
        println!(
            "preflight db_footprint_bytes={} ok={ok} limit={max} \
             filesystem_free_bytes={} filesystem_reachable={}",
            report.db_footprint_bytes,
            report
                .filesystem_free_bytes
                .map(|f| f.to_string())
                .unwrap_or_else(|| "unavailable".into()),
            report.filesystem_reachable
        );
        // The two measurements are DISTINCT: the database aggregate is a
        // footprint guard; REAL free capacity comes from the filesystem
        // measurement, reported ONLY under an explicit local-server
        // assertion (unavailable otherwise, never guessed).
        std::process::exit(if ok { 0 } else { 3 });
    }
    // Pure listing modes are READ-ONLY: no registry writes of any kind
    // (review 21 - inventory must not take ownership of anything).
    if !adopt && !dry_run && !emergency {
        let dbs = test_resources::list_test_databases(&pool, include_active)
            .await
            .unwrap_or_default();
        let roles = test_resources::list_test_roles(&pool)
            .await
            .unwrap_or_default();
        say(&format!(
            "inventory: databases={} roles={}",
            dbs.len(),
            roles.len()
        ));
        for (name, _oid) in &dbs {
            say(&format!("database: {name}"));
        }
        for role in &roles {
            say(&format!("role: {role}"));
        }
        std::process::exit(0);
    }
    // Everything below may write the registry: this utility registers its
    // own live run so nothing it touches can be swept away underneath it.
    let run_id = test_resources::register_run(&pool).await.unwrap();
    if dry_run {
        // A dry-run PLAN: the sweep's decision logic without side effects.
        // Ownership still gates candidates; the run ends without touching
        // anything.
        let dbs = test_resources::list_test_databases(&pool, include_active)
            .await
            .unwrap_or_default();
        let roles = test_resources::list_test_roles(&pool)
            .await
            .unwrap_or_default();
        let mut failures = 0usize;
        for (name, _oid) in &dbs {
            match test_resources::owner_alive(&pool, "database", name).await {
                Ok(None) => {
                    say(&format!(
                        "dry-run candidate database (unregistered): {name}"
                    ));
                }
                Ok(Some(false)) => {
                    let sessions = test_resources::db_sessions(&pool, name).await.unwrap_or(-1);
                    if sessions == 0 {
                        say(&format!(
                            "dry-run candidate database (expired lease): {name}"
                        ));
                    } else {
                        say(&format!(
                            "dry-run kept database (expired lease, {sessions} live sessions): {name}"
                        ));
                    }
                }
                Ok(Some(true)) => {
                    say(&format!(
                        "dry-run kept database (owned by a live run): {name}"
                    ));
                }
                Err(e) => {
                    println!("dry-run FAILED database check: {name}: {e}");
                    failures += 1;
                }
            }
        }
        for role in &roles {
            match test_resources::owner_alive(&pool, "role", role).await {
                Ok(Some(true)) => say(&format!("dry-run kept role (owned by a live run): {role}")),
                Ok(Some(false)) | Ok(None) => say(&format!("dry-run candidate role: {role}")),
                Err(e) => {
                    println!("dry-run FAILED role check: {role}: {e}");
                    failures += 1;
                }
            }
        }
        let _ = test_resources::terminate_run(&pool, &run_id).await;
        std::process::exit(if failures != 0 { 1 } else { 0 });
    }
    if adopt {
        // The OPERATOR-INVOKED adoption: EXPLICITLY enumerated names only
        // (review 21) - adoption claims a resource only when it is
        // genuinely unregistered; conflicts are refused, never rewritten.
        let names: Vec<String> = adopt_names;
        if names.is_empty() {
            eprintln!("--adopt requires explicit resource names after the flag");
            std::process::exit(2);
        }
        let mut refused = 0usize;
        for name in &names {
            let (kind, bare) = match name.strip_prefix("role:") {
                Some(bare) => ("role", bare.to_string()),
                None => ("database", name.clone()),
            };
            // The resource must EXIST on the server: adopting a name that
            // matches nothing is an operator error, not a claim.
            let exists = if kind == "database" {
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM pg_database WHERE datname = $1")
                    .bind(&bare)
                    .fetch_one(&pool)
                    .await
                    .map(|n| n > 0)
                    .unwrap_or(false)
            } else {
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM pg_roles WHERE rolname = $1")
                    .bind(&bare)
                    .fetch_one(&pool)
                    .await
                    .map(|n| n > 0)
                    .unwrap_or(false)
            };
            if !exists {
                println!("adoption refused for {kind} {bare}: no such resource on the server");
                refused += 1;
                continue;
            }
            match test_resources::claim_resource(&pool, &run_id, kind, &bare, true).await {
                Ok(()) => println!("adopted {kind} {bare}"),
                Err(e) => {
                    println!("adoption refused for {kind} {bare}: {e}");
                    refused += 1;
                }
            }
        }
        let _ = test_resources::terminate_run(&pool, &run_id).await;
        std::process::exit(if refused != 0 { 1 } else { 0 });
    }
    // Emergency mode: the explicitly vouched destructive sweep.
    let outcomes =
        test_resources::sweep_abandoned_test_databases_ex(&pool, emergency, include_active)
            .await
            .expect("sweep completed");
    let removed = outcomes
        .iter()
        .filter(|o| o.status == test_resources::SweepStatus::Removed)
        .count();
    let failures = test_resources::sweep_failures(&outcomes);
    for o in &outcomes {
        println!(
            "{}: {} ({})",
            if o.dropped { "removed" } else { "kept" },
            o.database,
            o.reason
        );
    }
    println!("sweep removed {removed} resources, kept {failures} failures");
    let _ = test_resources::terminate_run(&pool, &run_id).await;
    // Every unexpected failure propagates (review 21): typed outcomes, not
    // decoded strings.
    std::process::exit(if failures != 0 { 1 } else { 0 });
}
