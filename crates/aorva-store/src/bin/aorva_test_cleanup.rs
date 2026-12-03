//! The abandoned-test-resource recovery utility (review 19).
//!
//! Sweeps databases and session roles matching Aorva's disposable test
//! prefixes. By default a resource with ACTIVE sessions is skipped (a
//! parallel CI shard may own it): only VERIFIED abandoned resources are
//! removed. `--include-active` overrides after explicit operator intent.
//!
//! Usage: aorva_test_cleanup <ADMIN_URL> [--dry-run] [--include-active]
//!        aorva_test_cleanup <ADMIN_URL> --preflight <MAX_CLUSTER_BYTES>

use aorva_store::test_resources;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let url = match args.next() {
        Some(u) if !u.starts_with("--") => u,
        _ => {
            eprintln!(
                "usage: aorva_test_cleanup <ADMIN_URL> [--dry-run] [--include-active] \
                 | aorva_test_cleanup <ADMIN_URL> --preflight <MAX_CLUSTER_BYTES>"
            );
            std::process::exit(2);
        }
    };
    let mut dry_run = false;
    let mut include_active = false;
    let mut adopt = false;
    let mut preflight: Option<i64> = None;
    for a in args {
        match a.as_str() {
            "--dry-run" => dry_run = true,
            "--include-active" => include_active = true,
            "--adopt" => adopt = true,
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
    // Register THIS utility as a live run so anything it touches cannot be
    // swept away underneath it by another sweep.
    let run_id = test_resources::register_run(&pool).await.unwrap();
    if adopt {
        // The OPERATOR-INVOKED adoption path: legacy leftovers from before
        // the registry existed are explicitly adopted under this utility's
        // run, whose lease is then ENDED, making them sweep candidates.
        let unowned = test_resources::list_test_databases(&pool, include_active)
            .await
            .unwrap_or_default();
        for (name, _oid) in unowned {
            let _ = test_resources::record_resource(&pool, &run_id, "database", &name).await;
            println!("adopted: {name}");
        }
        for role in test_resources::list_test_roles(&pool)
            .await
            .unwrap_or_default()
        {
            let _ = test_resources::record_resource(&pool, &run_id, "role", &role).await;
            println!("adopted role: {role}");
        }
        let _ = test_resources::terminate_run(&pool, &run_id).await;
    }
    if let Some(max) = preflight {
        let report = test_resources::preflight_capacity(&pool).await.unwrap();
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
        // measurement (None = the cluster's data directory is remote).
        std::process::exit(if ok { 0 } else { 3 });
    }
    let dbs = test_resources::list_test_databases(&pool, include_active)
        .await
        .unwrap_or_default();
    for (name, _oid) in &dbs {
        let _ = test_resources::record_resource(&pool, &run_id, "database", name).await;
    }
    let roles = test_resources::list_test_roles(&pool)
        .await
        .unwrap_or_default();
    println!("inventory: databases={} roles={}", dbs.len(), roles.len());
    if dry_run {
        for (name, _oid) in &dbs {
            println!("dry-run candidate database: {name}");
        }
        for role in &roles {
            println!("dry-run candidate role: {role}");
        }
        return;
    }
    let outcomes =
        test_resources::sweep_abandoned_test_databases_ex(&pool, include_active, include_active)
            .await
            .expect("sweep completed");
    let removed = outcomes.iter().filter(|o| o.dropped).count();
    let kept_failures = test_resources::sweep_failures(&outcomes);
    for o in &outcomes {
        println!(
            "{}: {} ({})",
            if o.dropped { "removed" } else { "kept" },
            o.database,
            o.reason
        );
    }
    println!("sweep removed {removed} resources, kept {kept_failures}");
    let _ = test_resources::terminate_run(&pool, &run_id).await;
    if kept_failures != 0 {
        // Cleanup FAILURES are never swallowed (review 20): the kept list
        // is the report and the exit code carries the outcome.
        std::process::exit(1);
    }
}
