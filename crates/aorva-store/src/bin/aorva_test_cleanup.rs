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
    let mut preflight: Option<i64> = None;
    for a in args {
        match a.as_str() {
            "--dry-run" => dry_run = true,
            "--include-active" => include_active = true,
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
        let (total, ok) = test_resources::preflight_capacity(&pool, max)
            .await
            .unwrap_or((0, false));
        println!("preflight cluster_bytes={total} ok={ok} limit={max}");
        std::process::exit(if ok { 0 } else { 3 });
    }
    let dbs = test_resources::list_test_databases(&pool, include_active)
        .await
        .unwrap_or_default();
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
            .unwrap_or_default();
    let removed = outcomes.iter().filter(|o| o.dropped).count();
    for o in &outcomes {
        println!(
            "{}: {} ({})",
            if o.dropped { "removed" } else { "kept" },
            o.database,
            o.reason
        );
    }
    println!("sweep removed {removed} resources");
    // A completed sweep must leave zero ACTIVE-session test databases when
    // include-active was requested; otherwise the kept list is the report.
    if include_active {
        let left = test_resources::list_test_databases(&pool, include_active)
            .await
            .unwrap_or_default()
            .len();
        println!("remaining after include-active sweep: {left}");
        if left != 0 {
            std::process::exit(1);
        }
    }
}
