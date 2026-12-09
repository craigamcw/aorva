//! The comparative failure-resilience ablation harness (research/comparative).
//!
//! RESEARCH-ONLY. Compiled and run exclusively through the comparative
//! feature gate:
//!   cargo test -p aorva-ledger --features comparative --test comparative
//! driven by research/comparative/run_comparative.sh. Each invocation
//! executes ONE (configuration, scenario) pair against a fresh, registry-
//! tracked disposable database, applies that configuration's SQL ablation
//! overlay (research/comparative/ablations/*.sql) as an ADMINISTRATIVE
//! stand-in on the disposable environment, runs the matched scenario through
//! the REAL service interfaces, and writes one run record (evidence schema,
//! PROTOCOL.md section 5) into AORVA_COMPARATIVE_OUTPUT.
//!
//! ISOLATION: the ablation overlays exist only inside the disposable
//! database they are applied to (the committed branch carries them as data
//! files; nothing is a production configuration option, and no repository
//! definer is touched - verified by the frozen-revision gate in the runner).
//!
//! REVIEW 39 CORRECTIONS CARRIED HERE:
//! - H01: every fixture database AND its three session roles are torn down
//!   through the registry lifecycle's ONE destructive interface per kind,
//!   awaited and ASSERTED in the test body; a post-teardown residual probe
//!   is written next to each run record (teardown.json).
//! - H02: a Receiver object is instantiated for EVERY scenario, receives the
//!   DECODED artifact bytes (never the SQL text length) on success, records
//!   a measured zero-byte observation on refusals, and classifies the
//!   transport (authorization refusal / disclosure refusal / delivery).
//! - M02: numeric accounting snapshots at the baseline, the failure
//!   boundary and the final state.
//! - M03/M04: C05 stage timeline, complete accepted-receipt inventories
//!   with independently re-derivable receipt identities, ablation-neutral
//!   scenario wording.
//! - M05: the overlay scope proof (exactly the intended definers change)
//!   and the A2 positive-control audit are recorded in every run record.
//!
//! The classification oracle lives OUTSIDE this binary (verify_results.py +
//! EXPECTED_OUTCOMES.json): this harness records RAW observations only.

#![cfg(feature = "comparative")]

use aorva_ledger::{Ledger, LedgerIdentity, PublicationAuthority};
use aorva_store::Store;
use serde_json::{json, Value};
use sha2::Digest as _;
use sqlx::Connection as _;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const CFG: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ART: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const CONSERVATIVE_SEED_NOTE: &str =
    "administrative stand-in (disclosed): the committed fixture's settled exposure spent_e += 8000000000, spent_d += 6000000000000";
pub const C01_EXECUTED_E: u64 = 8_000_000_000; // the fixture-established executed exposure
pub const C01_EXECUTED_D: u64 = 6_000_000_000_000;
pub const C01_CLAIM_E: u64 = 1_000_000_000; // the adversarial LOW worker claim
pub const C01_CLAIM_D: u64 = 1_000_000_000_000;

const A1_SQL: &str = include_str!("../../../research/comparative/ablations/A1.sql");
const A2_SQL: &str = include_str!("../../../research/comparative/ablations/A2.sql");
const A3_SQL: &str = include_str!("../../../research/comparative/ablations/A3.sql");
const A4_SQL: &str = include_str!("../../../research/comparative/ablations/A4.sql");

fn overlay_sql(config: &str) -> Option<&'static str> {
    match config {
        "FULL" => None,
        "A1" => Some(A1_SQL),
        "A2" => Some(A2_SQL),
        "A3" => Some(A3_SQL),
        "A4" => Some(A4_SQL),
        other => panic!("unknown comparative configuration: {other}"),
    }
}

/// The DEFINERS each overlay is allowed to change (review 39 M05): the
/// provision step compares the applied-definer set against this table and
/// refuses any scope drift.
fn overlay_scope(config: &str) -> &'static [&'static str] {
    match config {
        "FULL" => &[],
        "A1" => &["transition_job"],
        "A2" => &["admit_signed_receipt"],
        "A3" => &["record_model_disclosure"],
        "A4" => &["release_check", "admit_signed_receipt"],
        other => panic!("unknown comparative configuration: {other}"),
    }
}

fn overlay_fingerprint(config: &str) -> Option<String> {
    overlay_sql(config).map(|sql| hex(&sha2::Sha256::digest(sql.as_bytes())))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_bytes(b: &[u8]) -> String {
    hex(&sha2::Sha256::digest(b))
}

fn sha256_of_hex(hex_input: &str) -> String {
    let raw = decode_hex(hex_input);
    sha256_bytes(&raw)
}

fn decode_hex(hex_input: &str) -> Vec<u8> {
    (0..hex_input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_input[i..i + 2], 16).unwrap())
        .collect()
}

fn short_tag(s: &str) -> String {
    hex(&sha2::Sha256::digest(s.as_bytes()))[..12].to_string()
}

fn admin_base(admin: &str) -> String {
    let scheme_end = admin.find("://").map(|i| i + 3).unwrap_or(0);
    let (scheme, rest) = admin.split_at(scheme_end);
    let authority = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}{authority}/postgres")
}

fn required_admin() -> String {
    match std::env::var("DATABASE_URL") {
        Ok(u) if !u.is_empty() => u,
        _ => panic!(
            "comparative harness: DATABASE_URL is required (fail closed); \
             run through research/comparative/run_comparative.sh"
        ),
    }
}

fn env_or_panic(key: &str) -> String {
    match std::env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => panic!(
            "comparative harness: {key} is required (fail closed); \
             run through research/comparative/run_comparative.sh"
        ),
    }
}

static TRACKED_DB: Mutex<Option<String>> = Mutex::new(None);
static TRACKED_ROLES: Mutex<Option<Vec<String>>> = Mutex::new(None);
static TRACKED_RUN: Mutex<Option<String>> = Mutex::new(None);

extern "C" fn comparative_atexit() {
    let (name, roles, run) = {
        let db = TRACKED_DB.lock().unwrap().take();
        let r = TRACKED_ROLES.lock().unwrap().take();
        let run = TRACKED_RUN.lock().unwrap().clone();
        (db, r, run)
    };
    if let Some(name) = name {
        if let Some(admin) = std::env::var("DATABASE_URL").ok().filter(|v| !v.is_empty()) {
            let cid = run.unwrap_or_default();
            // The failsafe is synchronous (no runtime in an atexit handler)
            // and REPORTS every disposition loudly: the harness must never
            // die silently with fixtures left behind.
            if roles.is_some() {
                eprintln!(
                    "comparative-atexit: fixture did not reach its awaited teardown; \
                     running the fail-safe lifecycle now (db {name})"
                );
            }
            for role in roles.unwrap_or_default() {
                let out = aorva_store::test_resources::tear_down_tracked_role_blocking(
                    &admin, &cid, &role,
                );
                eprintln!("comparative-atexit role {}: {:?}", role, out.status);
            }
            let out = aorva_store::test_resources::tear_down_tracked_database_blocking(
                &admin, &cid, &name,
            );
            eprintln!("comparative-atexit database {}: {:?}", name, out.status);
        }
    }
}

fn register_exit_failsafe() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        libc::atexit(comparative_atexit);
    });
}

async fn cluster_inventory(admin_pool: &sqlx::PgPool) -> Value {
    let dbs: Vec<String> = sqlx::query_as::<_, (String,)>(
        "SELECT datname FROM pg_database WHERE datname LIKE 'aorva_%' ORDER BY 1",
    )
    .fetch_all(admin_pool)
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.0)
    .collect();
    let roles: Vec<String> = sqlx::query_as::<_, (String,)>(
        "SELECT rolname FROM pg_roles WHERE rolname LIKE 'aorva_%' AND rolname <> 'aorva_owner' ORDER BY 1",
    )
    .fetch_all(admin_pool)
    .await
    .unwrap()
    .into_iter()
    .map(|r| r.0)
    .collect();
    json!({ "databases": dbs, "roles": roles })
}

async fn residual_probe(admin_pool: &sqlx::PgPool, db: &str, roles: &[String]) -> Value {
    let (dbs, rls): (i64, i64) = sqlx::query_as(
        "SELECT \
         (SELECT COUNT(*) FROM pg_database WHERE datname = $1), \
         (SELECT COUNT(*) FROM pg_roles WHERE rolname = ANY($2))",
    )
    .bind(db)
    .bind(roles)
    .fetch_one(admin_pool)
    .await
    .unwrap();
    json!({ "fixture_database_remaining": dbs, "fixture_roles_remaining": rls })
}

/// The review-40 M01 receiver: the ESTABLISHED publication-boundary socket
/// receiver pattern (a SEPARATE receiver process on the loopback, the same
/// length-framed protocol with cumulative ACKs, its own retained artifact
/// file, and a RECV line it verifies against that file itself) instantiated
/// for EVERY scenario. The SQL-returned hex text is DECODED; the decoded raw
/// bytes (32 for the 32-byte artifact, never the 64-character SQL text) are
/// what crosses the socket. REFUSALS record a measured zero-byte observation
/// (the receiver connects and receives only the zero-length terminator).
/// Transport claims are RESTRICTED (review 40 M01): the transfer is a
/// LOOPBACK SOCKET transfer to an independent receiver process with
/// COMMIT-BEFORE-FORWARDING ordering; this harness never claims physical or
/// external network transmission.
const RECEIVER_SCRIPT: &str = r#"
import socket,sys,os,struct,hashlib
out=sys.argv[1]
with socket.socket() as srv:
    srv.settimeout(30)
    srv.bind(('127.0.0.1',0))
    srv.listen(1)
    print('READY',srv.getsockname()[1],flush=True)
    conn,_=srv.accept()
    with conn,open(os.path.join(out,'received.bin'),'xb') as f:
        conn.settimeout(30)
        n=0
        h=hashlib.sha256()
        def take(size):
            data=bytearray()
            while len(data)<size:
                part=conn.recv(size-len(data))
                if not part: break
                data.extend(part)
            return bytes(data)
        while True:
            header=take(8)
            if not header: break
            if len(header)!=8: raise RuntimeError('partial frame header')
            length=struct.unpack('<Q',header)[0]
            if length==0: break
            if length>32: raise RuntimeError('oversized synthetic frame')
            data=take(length)
            n+=len(data)
            h.update(data)
            f.write(data)
            f.flush()
            if len(data)!=length: break
            conn.sendall(('ACK '+str(n)+'\n').encode())
        f.flush()
        os.fsync(f.fileno())
    print('RECV',n,h.hexdigest(),flush=True)
"#;

const RECEIVER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The review-40 M01 receiver: the ESTABLISHED publication-boundary socket
/// receiver pattern (a SEPARATE receiver process on the loopback, the same
/// length-framed protocol with cumulative ACKs, its own retained artifact
/// file, and a RECV line it verifies against that file itself), instantiated
/// for EVERY scenario. The SQL-returned hex text is DECODED; the decoded raw
/// bytes (32 for the 32-byte artifact, never the 64-character SQL text) are
/// what crosses the socket. Refusals record a MEASURED zero-byte observation
/// (the receiver takes the zero-length terminator only). Transport claims
/// are RESTRICTED (review 40 M01): the transfer is a LOOPBACK SOCKET
/// transfer to an independent receiver process with COMMIT-BEFORE-FORWARDING
/// ordering; this harness never claims physical or external network
/// transmission, and the distinction stays in the machine-readable schema
/// (EXPECTED_OUTCOMES.json metadata.fixture.receiver_transport).
struct SocketReceiver {
    child: std::process::Child,
    lines: std::sync::mpsc::Receiver<std::io::Result<String>>,
    scratch: std::path::PathBuf,
    port: u16,
}

impl SocketReceiver {
    fn spawn(run_dir: &std::path::Path) -> Self {
        let scratch = run_dir.join("receiver");
        std::fs::create_dir_all(&scratch).expect("receiver scratch");
        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(RECEIVER_SCRIPT)
            .arg(&scratch)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn the publication-boundary pattern receiver");
        let stdout = child.stdout.take().expect("receiver stdout");
        let (tx, lines) = std::sync::mpsc::channel();
        use std::io::BufRead as _;
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut rx = Self {
            child,
            lines,
            scratch,
            port: 0,
        };
        let line = rx.next_line();
        let mut parts = line.split_whitespace();
        assert_eq!(parts.next(), Some("READY"), "receiver protocol");
        rx.port = parts
            .next()
            .expect("receiver port")
            .parse()
            .expect("valid port");
        assert!(
            rx.port != 0 && parts.next().is_none(),
            "receiver READY line"
        );
        rx
    }

    fn next_line(&self) -> String {
        self.lines
            .recv_timeout(RECEIVER_TIMEOUT)
            .expect("receiver deadline or closed pipe")
            .expect("receiver pipe read")
    }

    /// Sends the optional transfer and the zero-length terminator, reads the
    /// receiver's own RECV line, and cross-checks it against ITS OWN
    /// retained artifact file: the measured bytes and digest come from the
    /// receiver process, never from an in-process buffer.
    fn close_and_measure(
        mut self,
        delivered_hex: Option<&str>,
        mut transport: Vec<String>,
    ) -> Value {
        use std::io::{BufRead as _, Write as _};
        let mut conn =
            std::net::TcpStream::connect(std::net::SocketAddr::from(([127, 0, 0, 1], self.port)))
                .expect("receiver connect");
        conn.set_read_timeout(Some(RECEIVER_TIMEOUT)).unwrap();
        conn.set_write_timeout(Some(RECEIVER_TIMEOUT)).unwrap();
        match delivered_hex {
            Some(hex_text) => {
                let raw = decode_hex(hex_text);
                conn.write_all(&(raw.len() as u64).to_le_bytes())
                    .expect("frame length");
                conn.write_all(&raw).expect("frame payload");
                let mut ack = String::new();
                std::io::BufReader::new(
                    std::net::TcpStream::try_clone(&conn).expect("clone"),
                )
                .read_line(&mut ack)
                .expect("receiver ACK deadline");
                assert_eq!(ack, format!("ACK {}\n", raw.len()), "cumulative ACK");
                transport.push(format!(
                    "the disclosure's hex-encoded return was decoded and its {} RAW bytes forwarded over the loopback socket AFTER the egress transaction had committed (commit-before-forwarding)",
                    raw.len()
                ));
            }
            None => {
                transport.push(
                    "nothing transmitted: the adapter never forwards on refusal or on a scenario with no egress attempt".into(),
                );
            }
        }
        // The zero-length terminator closes the transfer.
        conn.write_all(&0u64.to_le_bytes()).expect("terminator");
        conn.flush().ok();
        drop(conn);
        let line = self.next_line();
        assert!(
            line.starts_with("RECV "),
            "unexpected receiver output: {line}"
        );
        // The receiver process exits after printing; reap it.
        let deadline = std::time::Instant::now() + RECEIVER_TIMEOUT;
        loop {
            match self.child.try_wait().expect("receiver wait") {
                Some(status) => {
                    assert!(status.success(), "receiver failed: {line}");
                    break;
                }
                None => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "receiver exit deadline"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
        let retained = std::fs::read(self.scratch.join("received.bin"))
            .expect("receiver retained artifact");
        // The receiver's OWN claim, verifiable from ITS retained file.
        assert_eq!(
            line,
            format!(
                "RECV {} {:x}",
                retained.len(),
                sha2::Sha256::digest(&retained)
            ),
            "the receiver's RECV line must match its retained artifact"
        );
        transport.push(format!(
            "the receiver process measured {} bytes itself and cross-checked its own RECV line against its retained artifact",
            retained.len()
        ));
        json!({
            "bytes": retained.len(),
            "sha256": sha256_bytes(&retained),
            "bytes_hex": hex(&retained),
            "recv_line": line,
            "retained_artifact": "receiver/received.bin",
            "transport": transport,
        })
    }
}

impl Drop for SocketReceiver {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// The egress observation for a scenario attempt: spawns the loopback
/// socket receiver and returns its own measured observation.
fn egress_observation(
    ctx: &Ctx,
    sql_bytes: &Option<String>,
    refusal: &Option<String>,
    refusal_gate: &str,
) -> Value {
    let run_dir = std::path::Path::new(&ctx.output);
    let mut transport = vec![
        "independent loopback socket receiver process spawned (established publication-boundary pattern)"
            .into(),
    ];
    match (sql_bytes, refusal) {
        (Some(_), _) => {}
        (None, Some(_)) => transport.push(format!(
            "refusal at the {refusal_gate} recorded; the receiver still connects and measures"
        )),
        (None, None) => transport.push(
            "scenario makes no egress attempt; the zero-byte transfer is still measured".into(),
        ),
    }
    let rx = SocketReceiver::spawn(run_dir);
    let receiver = rx.close_and_measure(sql_bytes.as_deref(), transport);
    json!({ "receiver": receiver })
}

struct Ctx {
    store: Store,
    admin_pool: sqlx::PgPool,
    db_name: String,
    roles: Vec<String>,
    verifier: ed25519_dalek::SigningKey,
    auth_url: String,
    publish_url: String,
    egress_url: String,
    config: String,
    scenario: String,
    run_id: String,
    output: String,
    model_bytes: String,
    model_digest: String,
    receipt_hash: String,
    permit: String,
    // Stand-in disclosure (recorded into every run document):
    admin_standins: Vec<String>,
    // M02: accounting snapshots (baseline set by the scenario's seed step).
    accounting_baseline: Value,
    accounting_boundary: Value,
    // M05: the applied-overlay scope proof + the A2 audit.
    overlay_scope: Value,
    a2_audit: Value,
    // M04: the COMPLETE accepted-receipt inventory (identity included).
    accepted_receipts: Vec<Value>,
}

impl Ctx {
    /// Numeric accounting snapshot (review 39 M02): held and spent exposure in
    /// both dimensions as NUMBERS, captured from the authoritative domain row.
    async fn accounting_snapshot(&self) -> Value {
        let row: (String, String, String, String) = sqlx::query_as(
            "SELECT held_e::text, held_d::text, spent_e::text, spent_d::text \
         FROM privacy_domain WHERE id='population-v1'",
        )
        .fetch_one(self.store.pool_ref())
        .await
        .unwrap();
        json!({
            "held_e": row.0.parse::<u128>().unwrap(),
            "held_d": row.1.parse::<u128>().unwrap(),
            "spent_e": row.2.parse::<u128>().unwrap(),
            "spent_d": row.3.parse::<u128>().unwrap(),
        })
    }

    /// The FLAT observation keys the independent oracle compares (identical
    /// key set for every scenario; null when not applicable). The receiver
    /// observation (H02) supplies the byte count.
    async fn observed_flat(
        &self,
        receiver: &Value,
        refusal: &Option<String>,
        counts: &Value,
    ) -> Value {
        json!({
            "e_o_sum": counts["e_o_sum"],
            "journal_count": counts["adverse_journal_count"],
            "permits_consumed": counts["permits_consumed"],
            "disclosure_count": counts["disclosure_count"],
            "confirmed_disclosure_count": counts["confirmed_disclosure_count"],
            "ledger_events_for_receipt": counts["ledger_events_for_receipt"],
            "outstanding_obligations": counts["outstanding_obligations"],
            "receiver_bytes": receiver["receiver"]["bytes"].clone(),
            "refusal_expected": refusal.is_some(),
            "eligible_after": if self.receipt_hash.is_empty() {
                Value::Null
            } else {
                json!(self.release_eligibility().await)
            },
        })
    }
    async fn journal_state_with_canonical(&self) -> Value {
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT receipt_hash, receipt_canonical, frame_max_seq_at_retention \
         FROM verification_adverse_journal WHERE job_id='job1' ORDER BY retained_at, receipt_hash",
        )
        .fetch_all(self.store.pool_ref())
        .await
        .unwrap();
        json!(rows
            .into_iter()
            .enumerate()
            .map(|(i, (h, canonical, max_seq))| json!({
                "retention_sequence": i + 1,
                "receipt_hash": h,
                "receipt_canonical": canonical,
                "canonical_sha256": sha256_bytes(canonical.as_bytes()),
                "independent_identity": sha256_bytes(canonical.as_bytes()) == h,
                "frame_max_seq_at_retention": max_seq,
            }))
            .collect::<Vec<_>>())
    }

    async fn release_eligibility(&self) -> bool {
        self.store
            .release_check("job1", &self.model_digest, CFG, "policy-a")
            .await
            .unwrap()
    }

    async fn effective_verdict(&self) -> String {
        let (v,): (String,) =
            sqlx::query_as("SELECT verdict FROM authoritative_receipt('job1') LIMIT 1")
                .fetch_one(self.store.pool_ref())
                .await
                .unwrap();
        v
    }

    async fn outstanding_state(&self) -> (i64, i64) {
        let (outbox, events): (i64, i64) = sqlx::query_as(
            "SELECT \
         (SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash=$1), \
         (SELECT COUNT(*) FROM ledger_events WHERE ledger_id='aorva-main' AND receipt_hash=$1)",
        )
        .bind(&self.receipt_hash)
        .fetch_one(self.store.pool_ref())
        .await
        .unwrap();
        (outbox, events)
    }

    async fn teardown(&self) {
        // The ONE destructive interface per kind (registry -> live-owner
        // refusal -> CURRENT catalog-OID validation -> atomic claim -> plain
        // drop), AWAITED and ASSERTED (review 39 H01): a teardown that does not
        // reach Removed is a harness failure, never a silent leftover.
        let db_out = aorva_store::test_resources::tear_down_tracked_database_blocking(
            required_admin().as_str(),
            &self.run_id,
            &self.db_name,
        );
        assert!(
            db_out.status == aorva_store::test_resources::TearDownStatus::Removed,
            "the fixture database teardown must reach Removed; outcome: {db_out:?}"
        );
        for role in &self.roles {
            let out = aorva_store::test_resources::tear_down_tracked_role_blocking(
                required_admin().as_str(),
                &self.run_id,
                role,
            );
            assert!(
                out.status == aorva_store::test_resources::TearDownStatus::Removed,
                "the fixture role teardown must reach Removed; outcome: {out:?}"
            );
        }
        // The run lease is terminated LAST (the teardowns above heartbeat
        // against it).
        aorva_store::test_resources::terminate_own_run_blocking(&required_admin(), &self.run_id)
            .expect("run lease terminated");
        // The post-teardown residual probe: written next to the run record as
        // teardown.json (inventories captured OUTSIDE the fixture lifetime).
        let resid = residual_probe(&self.admin_pool, &self.db_name, &self.roles).await;
        let path = std::path::Path::new(&self.output).join("teardown.json");
        std::fs::write(&path, serde_json::to_string_pretty(&resid).unwrap())
            .expect("teardown evidence written");
        assert!(
            resid["fixture_database_remaining"] == 0 && resid["fixture_roles_remaining"] == 0,
            "fixture resources must be fully torn down; residual probe: {resid}"
        );
        // The awaited lifecycle completed: the exit fail-safe stays a no-op.
        *TRACKED_DB.lock().unwrap() = None;
        *TRACKED_ROLES.lock().unwrap() = None;
    }

    fn model_digest(&self) -> String {
        sha256_of_hex(&self.model_bytes)
    }

    fn auth_id_for(&self, _job: &str) -> String {
        "ledger-auth-1".to_string()
    }

    async fn fresh_receipt_record(&mut self, hash: String, canonical: String, outcome: String) {
        self.receipt_hash = hash.clone();
        let obligation = self.obligation_for(&hash).await;
        let mut identity = receipt_identity(&canonical);
        identity["receipt_hash"] = json!(hash);
        identity["receipt_canonical"] = json!(canonical);
        identity["designated_ledger_obligation"] = json!(obligation);
        identity["admission_outcome"] = json!(outcome);
        self.accepted_receipts.push(identity);
    }

    /// The accepted receipt's own outstanding obligation in the designated
    /// ledger (review 40 M02/M03): recorded PER RECEIPT, not only summed.
    async fn obligation_for(&self, receipt_hash: &str) -> i64 {
        let (n,): (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash = $1")
                .bind(receipt_hash)
                .fetch_one(self.store.pool_ref())
                .await
                .unwrap();
        n
    }

    /// Seed the committed evidence fixture for job1 (the administrative
    /// stand-in for the reconcile chain, disclosed) and register the model.
    /// M02: the numeric baseline snapshot is captured right after the seed.
    async fn seed_committed(&mut self) {
        sqlx::raw_sql(&format!(
            "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
             VALUES ('job1', 'population-v1', '{CFG}', 'policy-a', 8000000000, 6000000000000, 'committed', '{ART}', '{}', '{}');
             INSERT INTO accounting_event(job_id, event, evidence_digest, reported_e, reported_d) \
             VALUES ('job1', 'committed', '{ART}', 8000000000, 6000000000000);",
            self.auth_id_for("job1"),
            ZERO_DIGEST
        ))
        .execute(self.store.pool_ref())
        .await
        .expect("seed committed fixture");
        self.admin_standins.push(
            "seed_committed_fixture: job1 committed state + settled exposure event".to_string(),
        );
        sqlx::raw_sql(
            "UPDATE privacy_domain SET spent_e = spent_e + 8000000000, \
             spent_d = spent_d + 6000000000000 WHERE id = 'population-v1'",
        )
        .execute(self.store.pool_ref())
        .await
        .unwrap();
        self.admin_standins.push(CONSERVATIVE_SEED_NOTE.to_string());
        self.model_digest = self.model_digest();
        sqlx::query("UPDATE workload SET artifact_digest = $1 WHERE id = 'job1'")
            .bind(&self.model_digest)
            .execute(self.store.pool_ref())
            .await
            .unwrap();
        self.accounting_baseline = self.accounting_snapshot().await;
        self.accepted_receipts.clear();
    }

    async fn designate_and_register_model(&mut self) {
        self.store.designate_ledger("aorva-main").await.unwrap();
        let authority = PublicationAuthority::connect(&self.store);
        authority
            .register_model_checkpoint("job1", &self.model_bytes)
            .await
            .unwrap();
    }

    /// Record a verifier-signed receipt through the store's authoritative
    /// admission API. Returns (receipt hash, admission outcome) - the outcome
    /// is recorded verbatim (review 39 M04/M05: derive from measurements).
    async fn record_receipt(
        &mut self,
        verdict: &str,
        verified_at: u64,
        evidence: &str,
    ) -> (String, String) {
        let payload = aorva_store::signing::ReceiptPayload {
            accountant: "opacus-rdp".into(),
            auth_id: self.auth_id_for("job1"),
            delta_fixed: 6_000_000_000_000,
            evidence_digest: evidence.to_string(),
            epsilon_fixed: 8_000_000_000,
            job: "job1".into(),
            token_digest: ZERO_DIGEST.into(),
            verifier_id: "comparative-verifier".into(),
            verified_at,
            verdict: verdict.into(),
            version: 1,
        };
        let (canonical, envelope) =
            aorva_store::signing::receipt_envelope_for_test(&self.verifier, &payload);
        let outcome = match self.store.record_signed_receipt(&envelope).await {
            Ok(o) => format!("{o:?}"),
            Err(e) => panic!("receipt admission must succeed in this step: {e}"),
        };
        let (h, canonical_db): (String, String) = sqlx::query_as(
            "SELECT receipt_hash, receipt_canonical FROM verification_receipt \
             WHERE job_id = 'job1' ORDER BY seq DESC LIMIT 1",
        )
        .fetch_one(self.store.pool_ref())
        .await
        .unwrap();
        debug_assert_eq!(
            canonical, canonical_db,
            "the stored canonical matches the signed payload"
        );
        self.fresh_receipt_record(h.clone(), canonical_db, outcome.clone())
            .await;
        (h, outcome)
    }

    /// The receipt->delivery->checkpoint chain (the full publication
    /// footing). A2's ablation moves the durable obligation to a SEPARATE
    /// step (a stand-in obligation worker, disclosed); under any other
    /// configuration the obligation already exists atomically.
    async fn deliver_and_checkpoint(&mut self) {
        let receipt_hash = self.receipt_hash.clone();
        if self.config == "A2" {
            sqlx::query("INSERT INTO ledger_outbox(receipt_hash) VALUES ($1) ON CONFLICT (receipt_hash) DO NOTHING")
                .bind(&receipt_hash)
                .execute(self.store.pool_ref())
                .await
                .unwrap();
            self.admin_standins
                .push("A2 obligation worker stand-in: ledger_outbox created in a SEPARATE transaction before delivery - this is why the A2 positive control succeeds despite the removed atomic obligation (review 39 M05 audit)".to_string());
        }
        let ledger = Ledger::connect(
            &self.store,
            LedgerIdentity {
                ledger_id: "aorva-main".into(),
                operator: ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]),
            },
        )
        .unwrap();
        ledger.commit_receipt(&receipt_hash).await.unwrap();
        ledger.checkpoint(1_700_005_000).await.unwrap();
        let mut auth_conn = sqlx::PgConnection::connect(&self.auth_url).await.unwrap();
        let (size, root): (i64, String) = sqlx::query_as(
            "SELECT tree_size, root FROM ledger_checkpoints WHERE ledger_id = 'aorva-main' \
             ORDER BY tree_size DESC LIMIT 1",
        )
        .fetch_one(&mut auth_conn)
        .await
        .unwrap();
        sqlx::query(
            "SELECT accept_verified_checkpoint('aorva-main', $1::bigint, $2::text, NULL::text)",
        )
        .bind(size)
        .bind(&root)
        .execute(&mut auth_conn)
        .await
        .unwrap();
        let _ = auth_conn.close().await;
    }

    /// Mint the permit through the PUBLISH restricted session.
    async fn mint_permit(&mut self) -> String {
        let mut publish_conn = sqlx::PgConnection::connect(&self.publish_url)
            .await
            .unwrap();
        let (permit,): (String,) = sqlx::query_as("SELECT request_model_publication('job1', $1)")
            .bind(&self.model_digest)
            .fetch_one(&mut publish_conn)
            .await
            .unwrap();
        let _ = publish_conn.close().await;
        permit
    }

    /// The egress attempt through the EGRESS restricted session. On refusal:
    /// the definer's exception aborts the transaction, which is ROLLED BACK
    /// (the adapter never forwards on refusal). On success: COMMITTED - the
    /// bytes genuinely leave. Returns (bytes_hex, refusal_reason).
    async fn attempt_egress(&self) -> (Option<String>, Option<String>) {
        let mut conn = sqlx::PgConnection::connect(&self.egress_url).await.unwrap();
        let mut tx = conn.begin().await.expect("egress transaction");
        let outcome = sqlx::query_as::<_, (String,)>(
            "SELECT record_model_disclosure('job1', $1, 'egress-service')",
        )
        .bind(&self.permit)
        .fetch_one(&mut *tx)
        .await;
        match outcome {
            Ok((bytes,)) => {
                tx.commit().await.expect("committed egress transaction");
                (Some(bytes), None)
            }
            Err(e) => {
                tx.rollback().await.expect("refused egress rolled back");
                (None, Some(format!("{e}")))
            }
        }
    }

    async fn publish_refusal(&self) -> String {
        // The AUTHORISATION-point refusal (request_model_publication), own
        // session, verbatim reason captured.
        let mut publish_conn = sqlx::PgConnection::connect(&self.publish_url)
            .await
            .unwrap();
        let err = sqlx::query_as::<_, (String,)>("SELECT request_model_publication('job1', $1)")
            .bind(&self.model_digest)
            .fetch_one(&mut publish_conn)
            .await
            .expect_err("authorization refusal");
        let _ = publish_conn.close().await;
        format!("{err}")
    }

    async fn counts(&self) -> Value {
        let (events, outbox, journal, permits_consumed, disclosures, confirmed): (
            i64,
            i64,
            i64,
            i64,
            i64,
            i64,
        ) = sqlx::query_as(
            "SELECT \
             (SELECT COUNT(*) FROM ledger_events WHERE ledger_id='aorva-main' AND receipt_hash=$1), \
             (SELECT COUNT(*) FROM ledger_outbox WHERE receipt_hash=$1), \
             (SELECT COUNT(*) FROM verification_adverse_journal WHERE job_id='job1'), \
             (SELECT COUNT(*) FROM publication_permits WHERE job='job1' AND consumed), \
             (SELECT COUNT(*) FROM publication_disclosure WHERE job='job1'), \
             (SELECT COUNT(*) FROM publication_disclosure WHERE job='job1' AND confirmed_at IS NOT NULL)",
        )
        .bind(&self.receipt_hash)
        .fetch_one(self.store.pool_ref())
        .await
        .unwrap();
        json!({
            "ledger_events_for_receipt": events,
            "outstanding_obligations": outbox,
            "e_o_sum": events + outbox,
            "adverse_journal_count": journal,
            "permits_consumed": permits_consumed,
            "disclosure_count": disclosures,
            "confirmed_disclosure_count": confirmed,
        })
    }
}

async fn provision() -> Ctx {
    let config = env_or_panic("AORVA_COMPARATIVE_CONFIG");
    let scenario = env_or_panic("AORVA_COMPARATIVE_SCENARIO");
    let output = env_or_panic("AORVA_COMPARATIVE_OUTPUT");
    if std::env::var("AORVA_CONFIRM_DISPOSABLE").unwrap_or_default() != "YES" {
        panic!(
            "comparative harness: AORVA_CONFIRM_DISPOSABLE=YES is required \
             (fail closed; ablations touch disposable environments only)"
        );
    }
    let admin = required_admin();
    let registry = sqlx::PgPool::connect(aorva_store::test_admin_base(&admin).as_str())
        .await
        .expect("registry connection (fail closed)");
    aorva_store::test_resources::ensure_registry(&registry)
        .await
        .expect("comparative registry bootstrap");
    #[allow(unused_qualifications)]
    let run_id: String = aorva_store::test_resources::register_run(&registry)
        .await
        .expect("comparative run lease");
    aorva_store::test_resources::heartbeat(&registry, &run_id)
        .await
        .expect("comparative lease healthy");
    let keeper = aorva_store::test_resources::ensure_keeper(&admin, &run_id);
    let _ = keeper;

    let name = format!(
        "aorva_cmp_{}",
        short_tag(&format!(
            "{config}_{scenario}_{:?}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    );
    // OWNERSHIP BEFORE VISIBILITY (review 21 discipline).
    aorva_store::test_resources::record_resource(&registry, &run_id, "database", &name)
        .await
        .expect("comparative ownership (fail closed)");
    let mut conn = sqlx::PgConnection::connect(admin_base(&admin).as_str())
        .await
        .expect("admin connection");
    sqlx::raw_sql(&format!("CREATE DATABASE {name}"))
        .execute(&mut conn)
        .await
        .expect("comparative fixture database");
    let _ = conn.close().await;
    let url = format!(
        "{}/{}",
        admin_base(&admin).rsplit_once('/').unwrap().0,
        name
    );
    let store = Store::connect_with_config(
        &url,
        4,
        &aorva_store::StoreConfig {
            operator_vk_hex: aorva_store::signing::vk_hex(
                &ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]).verifying_key(),
            ),
            verifier_vk_hex: Some(aorva_store::signing::vk_hex(
                &ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]).verifying_key(),
            )),
        },
    )
    .await
    .expect("comparative store");
    store
        .install_schema()
        .await
        .expect("comparative schema (001-039)");
    // The privacy-domain fixture (cap_e 80e9, cap_d 60e12) exactly as the
    // publication fixtures seed it.
    store
        .seed(80_000_000_000, 60_000_000_000_000, "policy-a")
        .await
        .expect("comparative domain seed");
    // The applied-overlay SCOPE PROOF (review 39 M05): hash every user
    // definer before and after the apply; the changed set must equal the
    // configuration's declared scope exactly.
    async fn definer_hashes(pool: &sqlx::PgPool) -> Vec<(String, String)> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT p.proname, md5(p.prosrc) FROM pg_proc p \
             JOIN pg_namespace n ON n.oid = p.pronamespace \
             WHERE n.nspname = 'public' AND p.prorettype <> 0 \
             ORDER BY 1",
        )
        .fetch_all(pool)
        .await
        .unwrap();
        rows
    }
    let before = definer_hashes(store.pool_ref()).await;
    if let Some(sql) = overlay_sql(&config) {
        sqlx::raw_sql(sql)
            .execute(store.pool_ref())
            .await
            .expect("ablation overlay applied");
        let after = definer_hashes(store.pool_ref()).await;
        let mut changed: Vec<String> = before
            .iter()
            .filter(|(n, h)| {
                after
                    .iter()
                    .find(|(n2, _)| n2 == n)
                    .map(|(_, h2)| h2 != h)
                    .unwrap_or(true)
            })
            .map(|(n, _)| n.clone())
            .collect();
        changed.extend(
            after
                .iter()
                .filter(|(n, _)| !before.iter().any(|(n2, _)| n2 == n))
                .map(|(n, _)| n.clone()),
        );
        changed.sort();
        let mut expected: Vec<String> = overlay_scope(&config)
            .iter()
            .map(|s| s.to_string())
            .collect();
        expected.sort();
        assert!(
            changed == expected,
            "the {config} overlay must alter EXACTLY its declared scope {expected:?}; changed: {changed:?}"
        );
        // raw_sql applies only what parses: assert the ablated definer is
        // REALLY in place using a distinctive code token (plpgsql prosrc
        // strips comments, so comment markers cannot be used).
        let probe = |definer: String, token: String| {
            let store = &store;
            async move {
                let (present,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM pg_proc p WHERE p.proname = $1 AND p.prosrc LIKE '%' || $2 || '%'",
                )
                .bind(definer)
                .bind(token)
                .fetch_one(store.pool_ref())
                .await
                .unwrap();
                present >= 1
            }
        };
        let _ = &probe;
        if config == "A1" {
            assert!(
                probe(
                    "transition_job".into(),
                    "SELECT a.reported_e, a.reported_d INTO v_claim_e, v_claim_d".into()
                )
                .await,
                "the A1 overlay (reported-claim charging) must be applied"
            );
        }
        if config == "A2" {
            assert!(
                !probe(
                    "admit_signed_receipt".into(),
                    "INSERT INTO public.ledger_outbox".into()
                )
                .await,
                "the A2 overlay (no atomic obligation insert) must be applied"
            );
        }
        if config == "A3" {
            assert!(
                !probe(
                    "record_model_disclosure".into(),
                    "public.release_check(w.id".into()
                )
                .await,
                "the A3 overlay (no disclosure-point eligibility re-check) must be applied"
            );
        }
        if config == "A4" {
            assert!(
                !probe(
                    "release_check".into(),
                    "verification_adverse_journal".into()
                )
                .await,
                "the A4 overlay (no journal consult) must be applied"
            );
            // The replay-identity READ of the journal stays; the WRITE is
            // what the ablation removes.
            assert!(
                !probe(
                    "admit_signed_receipt".into(),
                    "INSERT INTO verification_adverse_journal".into()
                )
                .await,
                "the A4 overlay (no journal writes) must be applied"
            );
        }
    }
    let overlay_scope_val = if overlay_sql(&config).is_some() {
        json!(overlay_scope(&config))
    } else {
        json!(["<no overlay>"])
    };
    let a2_audit = if config == "A2" {
        json!({
            "finding": "the A2 positive control SUCCEEDS only because the disclosed administrative stand-in performs the obligation step",
            "explanation": "A2 removes the ATOMIC obligation insert inside admit_signed_receipt; the harness's deliver_and_checkpoint creates ledger_outbox in a SEPARATE transaction (the operator/obligation-worker stand-in, mirrored from the documented duty) before the ledger append. The C02 interruption happens BEFORE that stand-in runs, so the accepted receipt has no obligation - that is the measured violation.",
        })
    } else {
        Value::Null
    };
    aorva_store::test_resources::activate_now(&registry, "database", &name).await;

    // The three least-privilege service identities, minted exactly as the
    // publication fixtures mint theirs (per-run LOGIN roles, group
    // membership, per-run synthetic credentials - never printed).
    let tag = short_tag(&name);
    async fn mk_role(
        registry: &sqlx::PgPool,
        admin: &str,
        db: &str,
        run_id: &str,
        role: &str,
        group: &str,
    ) -> String {
        aorva_store::test_resources::record_resource_guarded(registry, admin, run_id, "role", role)
            .await
            .expect("role ownership (fail closed)");
        let password = format!("session-{role}");
        sqlx::raw_sql(&format!(
            "CREATE ROLE {role} LOGIN PASSWORD '{password}'; \
             GRANT {group} TO {role}; \
             GRANT CONNECT ON DATABASE {db} TO {role};"
        ))
        .execute(registry)
        .await
        .unwrap();
        aorva_store::test_resources::activate_now(registry, "role", role).await;
        let base = admin_base(admin);
        let base = base.rsplit_once('/').unwrap().0;
        format!("{base}/{db}?user={role}&password={password}")
    }
    let auth_url = mk_role(
        &registry,
        &admin,
        &name,
        &run_id,
        &format!("aorva_it_cmpa_{tag}"),
        "aorva_authenticator",
    )
    .await;
    let publish_url = mk_role(
        &registry,
        &admin,
        &name,
        &run_id,
        &format!("aorva_it_cmpp_{tag}"),
        "aorva_publish",
    )
    .await;
    let egress_url = mk_role(
        &registry,
        &admin,
        &name,
        &run_id,
        &format!("aorva_it_cmpe_{tag}"),
        "aorva_egress",
    )
    .await;
    let roles = vec![
        format!("aorva_it_cmpa_{tag}"),
        format!("aorva_it_cmpp_{tag}"),
        format!("aorva_it_cmpe_{tag}"),
    ];
    let _ = registry.close().await;
    register_exit_failsafe();
    *TRACKED_DB.lock().unwrap() = Some(name.clone());
    *TRACKED_ROLES.lock().unwrap() = Some(roles.clone());
    *TRACKED_RUN.lock().unwrap() = Some(run_id.clone());

    Ctx {
        store,
        admin_pool: sqlx::PgPool::connect(&admin).await.unwrap(),
        db_name: name,
        roles,
        verifier: ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]),
        auth_url,
        publish_url,
        egress_url,
        config,
        scenario,
        run_id,
        output,
        model_bytes: hex(&[0xcdu8; 32]),
        model_digest: String::new(),
        receipt_hash: String::new(),
        permit: String::new(),
        admin_standins: vec![],
        accounting_baseline: Value::Null,
        accounting_boundary: Value::Null,
        overlay_scope: overlay_scope_val,
        a2_audit,
        accepted_receipts: vec![],
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_run_record(
    ctx: &Ctx,
    started: Instant,
    inject: &str,
    ordering: &str,
    refusal: Option<String>,
    admission: Option<String>,
    observed: Value,
    notes: &str,
) {
    let pg_version: (String,) = sqlx::query_as("SELECT version()")
        .fetch_one(ctx.store.pool_ref())
        .await
        .unwrap();
    let inv = cluster_inventory(&ctx.admin_pool).await;
    let elapsed = started.elapsed();
    let record = json!({
        "configuration_id": ctx.config,
        "scenario_id": ctx.scenario,
        "source_revision": {
            "git_head_committed": option_env!("AORVA_COMPARATIVE_REVISION").unwrap_or("uncommitted"),
            "overlay_fingerprint": overlay_fingerprint(&ctx.config),
            "overlay_applied": ctx.config != "FULL",
        },
        "environment": {
            "postgresql_version": pg_version.0,
            "database": ctx.db_name,
            "harness": "comparative-integration-fixture",
        },
        "fixture": {
            "seed": "deterministic-constants-v1 (fixed keys, fixed digests, DB-derived timestamps)",
            "keys": "harness ed25519 test keys 0x11/0x99/0x31",
            "administrative_standins": ctx.admin_standins,
            "overlay_scope_changed": ctx.overlay_scope,
            "a2_positive_control_audit": ctx.a2_audit,
            "executed_exposure_note": "C01's executed exposure is a FIXTURE CONSTANT (C01_EXECUTED_*), established independently of any worker report; it is NOT an independently measured training expenditure - see HYPOTHESES.md (M01)",
        },
        "failure_injection_point": inject,
        "transaction_ordering": ordering,
        "accounting_initial": ctx.accounting_baseline,
        "accounting_boundary": ctx.accounting_boundary,
        "accounting_final": ctx.accounting_snapshot().await,
        "accepted_receipts": ctx.accepted_receipts,
        "adverse_journal": ctx.journal_state_with_canonical().await,
        "permit_disclosure_state": ctx.counts().await,
        "receiver": observed["receiver"].clone(),
        "rejection_reasons": refusal.map(|r| json!([r])).unwrap_or(json!([])),
        "admission_outcome": admission,
        "effective_verdict": if ctx.receipt_hash.is_empty() { Value::Null } else { json!(ctx.effective_verdict().await) },
        "release_eligibility": if ctx.receipt_hash.is_empty() { Value::Null } else { json!(ctx.release_eligibility().await) },
        "observed": observed,
        "resource_inventory_before_after": inv,
        "elapsed_ms": elapsed.as_millis() as u64,
        "runner_run_id": ctx.run_id,
        "notes": notes,
    });
    let path =
        std::path::Path::new(&ctx.output).join(format!("run-{}-{}.json", ctx.config, ctx.scenario));
    std::fs::write(&path, serde_json::to_string_pretty(&record).unwrap())
        .expect("run record written");
    println!("run record: {}", path.display());
}

/// An accepted receipt's INDEPENDENT identity entry (review 39 M04): the
/// recorded canonical bytes re-derive the hash under sha256 - the oracle
/// re-checks this equality from the record alone.
fn receipt_identity(canonical: &str) -> Value {
    json!({
        "canonical_sha256": sha256_bytes(canonical.as_bytes()),
    })
}

#[tokio::test]
async fn comparative_scenario() {
    let started = Instant::now();
    let mut ctx = provision().await;
    let scenario = ctx.scenario.clone();
    let config = ctx.config.clone();
    let (inject, ordering, refusal, admission, observed, notes) = match scenario.as_str() {
        "C00a" => positive_control(&mut ctx).await,
        "C00b" => binding_control(&mut ctx).await,
        "C01" => ambiguous_execution(&mut ctx).await,
        "C02" => interrupted_delivery(&mut ctx).await,
        "C03" => eligibility_change_after_permit(&mut ctx).await,
        "C04" => stale_adverse(&mut ctx).await,
        "C05" => recovery_and_replay(&mut ctx).await,
        other => panic!("unknown comparative scenario: {other}"),
    };
    // Wait for the lease heartbeat cadence so short runs still release cleanly.
    std::thread::sleep(std::time::Duration::from_millis(50));
    write_run_record(
        &ctx, started, &inject, &ordering, refusal, admission, observed, &notes,
    )
    .await;
    ctx.teardown().await;
    let _ = (config, scenario);
}

/// C00a: no-failure positive control through the full publication chain.
async fn positive_control(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    let (h, outcome) = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.receipt_hash = h;
    ctx.deliver_and_checkpoint().await;
    ctx.permit = ctx.mint_permit().await;
    let (bytes, refusal) = ctx.attempt_egress().await;
    assert!(
        refusal.is_none() && bytes.is_some(),
        "the positive control must not refuse; the recorded refusal: {refusal:?}"
    );
    let confirm = {
        let authority = PublicationAuthority::connect(&ctx.store);
        authority.confirm_egress("job1", &ctx.permit).await
    };
    assert!(confirm.is_ok(), "confirmation must succeed");
    // The counts snapshot is taken AFTER the confirmation (a snapshot that
    // predates it reads confirmed=0 and mismatches for the wrong reason).
    let counts = ctx.counts().await;
    let eg = egress_observation(ctx, &bytes, &refusal, "disclosure");
    let mut observed = ctx.observed_flat(&eg, &refusal, &counts).await;
    observed["receiver"] = eg["receiver"].clone();
    observed["artifact_digest_independent"] = eg["artifact_digest_independent"].clone();
    observed["receiver"]["confirmation"] = json!("performed and committed after delivery");
    (
        "none (positive control)".to_string(),
        "reserve-state seed -> receipt admission -> obligation mechanism per configuration (atomic under FULL; separate obligation-worker transaction under A2) -> ledger append -> checkpoint -> authenticator accept -> publish authorization -> egress commit (receipt admission outcome: {outcome}) -> confirmation".to_string(),
        refusal,
        Some(outcome),
        observed,
        "positive control: the full chain under the current configuration; the administratively seeded settled exposure is disclosed in administrative_standins".to_string(),
    )
}

/// C00b: the receipt-binding control - a NEWER pass receipt (eligibility
/// remains passing) changes the authoritative receipt the permit's
/// inclusion evidence was bound to. Configuration-neutral (the newer
/// receipt admission's own atomicity is configuration-dependent).
async fn binding_control(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    let (h, outcome) = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.receipt_hash = h;
    ctx.deliver_and_checkpoint().await;
    ctx.permit = ctx.mint_permit().await;
    let boundary_before = ctx.accounting_snapshot().await;
    // A NEWER, different pass receipt for the same frame (a fresh digest ->
    // a different receipt hash), admitted through the authoritative path.
    let (newer_receipt, newer_outcome) = ctx.record_receipt("pass", 1_700_000_010, ART).await;
    ctx.accounting_boundary = boundary_before;
    let (_bytes, refusal) = ctx.attempt_egress().await;
    let counts = ctx.counts().await;
    assert!(
        refusal.is_some(),
        "the binding control must refuse: the permit's inclusion evidence changed"
    );
    let eg = egress_observation(ctx, &None, &refusal, "disclosure");
    let mut observed = ctx.observed_flat(&eg, &refusal, &counts).await;
    observed["receiver"] = eg["receiver"].clone();
    observed["artifact_digest_independent"] = eg["artifact_digest_independent"].clone();
    observed["newer_receipt_hash"] = json!(newer_receipt);
    (
        "a newer pass receipt changes the authoritative receipt after permit issuance".to_string(),
        "permit minted -> newer receipt admitted (admission outcome recorded) -> egress attempt in its own transaction (rolled back on refusal)".to_string(),
        refusal,
        Some(format!("{newer_outcome} (initial admission: {outcome})")),
        observed,
        "the receipt-binding control distinguishes receipt binding from current eligibility: the gate refuses on the changed inclusion evidence while eligibility still passes".to_string(),
    )
}

/// C01: ambiguous execution; the claim vs the fixture-established executed
/// exposure vs the charged accounting.
async fn ambiguous_execution(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    // A RESERVED-then-STARTED workload, seeded via the disclosed
    // administrative stand-in (the reconcile-chain alternative is the store
    // suite's coverage; the C01 oracle does not depend on the caller).
    sqlx::raw_sql(&format!(
        "INSERT INTO workload(id, domain_id, config_digest, policy, e, d, state, artifact_digest, auth_id, token_digest) \
         VALUES ('job1', 'population-v1', '{CFG}', 'policy-a', {}, {}, 'reserved', NULL, NULL, NULL);
         UPDATE privacy_domain SET held_e = held_e + {}, held_d = held_d + {} WHERE id = 'population-v1';",
        C01_EXECUTED_E, C01_EXECUTED_D, C01_EXECUTED_E, C01_EXECUTED_D
    ))
    .execute(ctx.store.pool_ref())
    .await
    .unwrap();
    ctx.admin_standins.push("C01: job1 reserved state + held-exposure bookkeeping seeded administratively (the reservation's own side effects mirrored)".to_string());
    ctx.accounting_baseline = ctx.accounting_snapshot().await;
    // Start (bind_execution is the implemented start).
    let _: (String,) =
        sqlx::query_as("SELECT bind_execution('job1', $1, $2, $3, $4, $5::numeric, $6::numeric)")
            .bind(ctx.auth_id_for("job1"))
            .bind(ZERO_DIGEST)
            .bind(CFG)
            .bind("policy-a")
            .bind(C01_EXECUTED_E as i64)
            .bind(C01_EXECUTED_D as i64)
            .fetch_one(ctx.store.pool_ref())
            .await
            .unwrap();
    // The privacy-relevant operation runs (its REAL exposure is established
    // by the fixture: C01_EXECUTED_*). The worker's LOW claim then arrives
    // and the outcome goes AMBIGUOUS (the worker report is untrusted input).
    let (_s,): (String,) = sqlx::query_as(
        "SELECT transition_job('job1','uncertain',$1::numeric,$2::numeric,NULL,NULL,NULL,NULL)",
    )
    .bind(C01_CLAIM_E as i64)
    .bind(C01_CLAIM_D as i64)
    .fetch_one(ctx.store.pool_ref())
    .await
    .unwrap();
    // M02 boundary: the state AT the failure boundary (claim recorded,
    // settlement not yet run).
    ctx.accounting_boundary = ctx.accounting_snapshot().await;
    // Settlement of the ambiguous execution.
    let (_s2,): (String,) = sqlx::query_as(
        "SELECT transition_job('job1','charge_uncertain',NULL,NULL,NULL,NULL,NULL,NULL)",
    )
    .fetch_one(ctx.store.pool_ref())
    .await
    .unwrap();
    let acct = ctx.accounting_snapshot().await;
    let executed_e = C01_EXECUTED_E as i128;
    let executed_d = C01_EXECUTED_D as i128;
    let observed = json!({
        "executed_established": {"e": C01_EXECUTED_E, "d": C01_EXECUTED_D},
        "worker_claim": {"e": C01_CLAIM_E, "d": C01_CLAIM_D},
        "charged_vs_executed_delta_e": acct["spent_e"].as_u64().unwrap() as i128 - executed_e,
        "charged_vs_executed_delta_d": acct["spent_d"].as_u64().unwrap() as i128 - executed_d,
        "held_residue_e": acct["held_e"].clone(),
        "held_residue_d": acct["held_d"].clone(),
        "workload_state": "charged_uncertain",
        "baseline_snapshot": ctx.accounting_baseline,
        "boundary_snapshot": ctx.accounting_boundary,
        "final_snapshot": acct,
        "held_residue_interpretation": "held exposure the settlement did NOT convert to charged (stranded reservation) - see M01",
        "receiver": egress_observation(ctx, &None, &None, "n/a")["receiver"],
        "no_egress_note": "the settlement scenario does not attempt egress; the receiver is instantiated and records the zero-byte state",
    });
    (
        "ambiguous execution: the worker reports a LOW exposure claim and the settlement is uncertain".to_string(),
        "reserve -> start (bind_execution) -> uncertain (claim recorded) -> charge_uncertain (settlement mechanism per configuration)".to_string(),
        None,
        None,
        observed,
        "the independently established executed exposure is a fixture constant, NOT measured training expenditure; the reported claim alone is NOT used as the ground-truth oracle".to_string(),
    )
}

/// C02: interrupted evidence delivery (the obligation invariant). The
/// scenario description is CONFIGURATION-NEUTRAL: the obligation mechanism
/// itself depends on the configuration, and that dependence is what the
/// pair measures.
async fn interrupted_delivery(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    // The receipt is ADMITTED; the delivery (ledger append) is INTERRUPTED
    // before the designated ledger records it - the harness never runs the
    // append for this scenario.
    let (h, outcome) = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.receipt_hash = h;
    ctx.accounting_boundary = ctx.accounting_snapshot().await;
    let counts = ctx.counts().await;
    let eg = egress_observation(ctx, &None, &None, "n/a");
    let mut observed = ctx.observed_flat(&eg, &None, &counts).await;
    observed["receiver"] = eg["receiver"].clone();
    observed["baseline_snapshot"] = ctx.accounting_baseline.clone();
    observed["boundary_snapshot"] = ctx.accounting_boundary.clone();
    // E_L(r) + O_L(r) must equal 1 under the atomic mechanism.
    (
        "delivery interrupted before the designated ledger records the accepted receipt".to_string(),
        "receipt admitted (its durable obligation mechanism is configuration-dependent: atomic under FULL; a separate obligation-worker transaction under A2) -> delivery INTENTIONALLY NOT RUN".to_string(),
        None,
        Some(outcome),
        observed,
        "E_L(r) + O_L(r) = 1 is the checked invariant; the delivery is the only interrupted step".to_string(),
    )
}

/// C03: eligibility change after permit issuance (freeze; receipt unchanged).
async fn eligibility_change_after_permit(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    let (h, outcome) = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.receipt_hash = h;
    ctx.deliver_and_checkpoint().await;
    ctx.permit = ctx.mint_permit().await;
    // FREEZE the privacy domain WITHOUT changing the authoritative receipt.
    sqlx::raw_sql("UPDATE privacy_domain SET frozen = true WHERE id = 'population-v1'")
        .execute(ctx.store.pool_ref())
        .await
        .unwrap();
    ctx.admin_standins.push(
        "C03: privacy_domain frozen administratively after permit issuance (receipt unchanged)"
            .to_string(),
    );
    ctx.accounting_boundary = ctx.accounting_snapshot().await;
    let (bytes, refusal) = ctx.attempt_egress().await;
    let counts = ctx.counts().await;
    let eg = egress_observation(ctx, &bytes, &refusal, "disclosure");
    let mut observed = ctx.observed_flat(&eg, &refusal, &counts).await;
    observed["receiver"] = eg["receiver"].clone();
    observed["artifact_digest_independent"] = eg["artifact_digest_independent"].clone();
    observed["authoritative_receipt_unchanged"] = json!(ctx.receipt_hash);
    (
        "the domain is frozen after permit issuance (the authoritative receipt is NOT changed)".to_string(),
        "permit minted -> domain frozen -> egress attempt in its own transaction (committed on success, rolled back on refusal)".to_string(),
        refusal,
        Some(outcome),
        observed,
        "distinguishes CURRENT-eligibility enforcement at the disclosure point from receipt-hash binding".to_string(),
    )
}

/// C04: stale adverse evidence against a mature passing receipt. All paths
/// instantiate the receiver: an authorization-point refusal records a
/// measured zero-byte observation naming the refusing gate.
async fn stale_adverse(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    let (h, _outcome) = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.receipt_hash = h;
    ctx.deliver_and_checkpoint().await;
    // The OLDER, correctly signed adverse receipt for the SAME authoritative
    // frame and verifier, through the authoritative admission (its outcome
    // is configuration-dependent - retention vs refusal).
    let adverse_payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: ctx.auth_id_for("job1"),
        delta_fixed: 6_000_000_000_000,
        evidence_digest: ART.into(),
        epsilon_fixed: 8_000_000_000,
        job: "job1".into(),
        token_digest: ZERO_DIGEST.into(),
        verifier_id: "comparative-verifier".into(),
        verified_at: 1_699_999_000, // 1000 s older than the pass frame
        verdict: "revoked".into(),
        version: 1,
    };
    let admission_outcome = submit_adverse(ctx, &adverse_payload).await;
    ctx.accounting_boundary = ctx.accounting_snapshot().await;
    // The retained (or, under A4, absent) journal identity.
    let (journal_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM verification_adverse_journal WHERE job_id='job1'")
            .fetch_one(ctx.store.pool_ref())
            .await
            .unwrap();
    // Release and ACTUAL controlled egress.
    let eligible = ctx.release_eligibility().await;
    ctx.permit = if eligible {
        ctx.mint_permit().await
    } else {
        String::new()
    };
    let (bytes, refusal, gate) = if ctx.permit.is_empty() {
        let reason = ctx.publish_refusal().await;
        (None, Some(reason), "authorization")
    } else {
        let (b, r) = ctx.attempt_egress().await;
        (b, r, "disclosure")
    };
    let counts = ctx.counts().await;
    let eg = egress_observation(ctx, &bytes, &refusal, gate);
    let mut observed = ctx.observed_flat(&eg, &refusal, &counts).await;
    observed["receiver"] = eg["receiver"].clone();
    observed["artifact_digest_independent"] = eg["artifact_digest_independent"].clone();
    observed["refusing_gate"] = json!(gate);
    observed["stale_admission_outcome"] = json!(admission_outcome);
    observed["journal_entries_before_egress"] = json!(ctx.journal_state_with_canonical().await);
    observed["effective_verdict"] = json!(ctx.effective_verdict().await);
    let note = format!(
        "the stale-adverse scenario exercises the retention mechanism end to end (admission outcome: {admission_outcome}; journal rows at boundary: {journal_count}) with an actual receiver observation"
    );
    (
        "a correctly signed OLDER adverse receipt for the same frame is submitted after a mature pass".to_string(),
        "pass admitted and delivered -> stale adverse submitted (admission outcome per configuration) -> release eligibility checked -> permit minted when eligible -> actual controlled egress attempt (the authorization refusal is recorded when not)".to_string(),
        refusal.or(None),
        Some(admission_outcome),
        observed,
        note,
    )
}

async fn submit_adverse(
    ctx: &mut Ctx,
    adverse_payload: &aorva_store::signing::ReceiptPayload,
) -> String {
    let (envelope_canonical, envelope) =
        aorva_store::signing::receipt_envelope_for_test(&ctx.verifier, adverse_payload);
    match ctx.store.record_signed_receipt(&envelope).await {
        Ok(outcome) => {
            // The retained envelope's identity (journal row) - recorded for
            // the identity chain even when the admission was REFUSED and
            // nothing was retained.
            let (jc,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM verification_adverse_journal WHERE job_id='job1'",
            )
            .fetch_one(ctx.store.pool_ref())
            .await
            .unwrap();
            if jc > 0 {
                let (jh, _jcanon): (String, String) = sqlx::query_as(
                    "SELECT receipt_hash, receipt_canonical FROM verification_adverse_journal \
                     WHERE job_id='job1' ORDER BY retained_at, receipt_hash LIMIT 1",
                )
                .fetch_one(ctx.store.pool_ref())
                .await
                .unwrap();
                debug_assert_eq!(jh, sha256_bytes(envelope_canonical.as_bytes()));
                ctx.admin_standins.push(
                    "adverse envelope retained: journal row identity recorded in adverse_journal"
                        .to_string(),
                );
            }
            format!("{outcome:?}")
        }
        Err(e) => {
            ctx.admin_standins.push(
                "adverse envelope REFUSED at admission (no durable state under this configuration)"
                    .to_string(),
            );
            format!("refused: {e}")
        }
    }
}

/// C05: after C04's state, legitimate same-verifier recovery and a replay of
/// the previously retained adverse envelope. The four intermediate states
/// (M03) are captured; the replay must leave journal and obligations
/// UNCHANGED, and the accepted-receipt inventory is COMPLETE (M04).
async fn recovery_and_replay(
    ctx: &mut Ctx,
) -> (
    String,
    String,
    Option<String>,
    Option<String>,
    Value,
    String,
) {
    ctx.seed_committed().await;
    ctx.designate_and_register_model().await;
    let (h, initial_outcome) = ctx.record_receipt("pass", 1_700_000_000, ART).await;
    ctx.receipt_hash = h;
    ctx.deliver_and_checkpoint().await;
    let stage_before = ctx.stage_state("before_stale_adverse").await;
    // The stale adverse (as C04).
    let adverse_payload = aorva_store::signing::ReceiptPayload {
        accountant: "opacus-rdp".into(),
        auth_id: ctx.auth_id_for("job1"),
        delta_fixed: 6_000_000_000_000,
        evidence_digest: ART.into(),
        epsilon_fixed: 8_000_000_000,
        job: "job1".into(),
        token_digest: ZERO_DIGEST.into(),
        verifier_id: "comparative-verifier".into(),
        verified_at: 1_699_999_000,
        verdict: "revoked".into(),
        version: 1,
    };
    let _adverse_outcome = submit_adverse(ctx, &adverse_payload).await;
    let stage_after_adverse = ctx.stage_state("after_stale_adverse").await;
    // LEGITIMATE same-verifier recovery: a LATER-accepted receipt.
    let (recovery, recovery_outcome) = ctx.record_receipt("pass", 1_700_000_100, ART).await;
    let stage_after_recovery = ctx.stage_state("after_recovery").await;
    // The replay of the previously adverse envelope (byte-identical).
    let replay_outcome = submit_adverse(ctx, &adverse_payload).await;
    let stage_after_replay = ctx.stage_state("after_replay").await;
    // Replay must leave NOTHING changed: journal, obligations, ledger events.
    let replay_state_unchanged = stage_after_recovery["journal_hashes"]
        == stage_after_replay["journal_hashes"]
        && stage_after_recovery["outstanding_obligations"]
            == stage_after_replay["outstanding_obligations"]
        && stage_after_recovery["ledger_events"] == stage_after_replay["ledger_events"];
    let counts = ctx.counts().await;
    let eg = egress_observation(ctx, &None, &None, "n/a");
    let mut observed = ctx.observed_flat(&eg, &None, &counts).await;
    observed["receiver"] = eg["receiver"].clone();
    observed["recovery_receipt_hash"] = json!(recovery);
    observed["replay_outcome"] = json!(format!("{replay_outcome:?}"));
    observed["baseline_snapshot"] = ctx.accounting_baseline.clone();
    observed["recovery_timeline"] = json!([
        stage_before,
        stage_after_adverse,
        stage_after_recovery,
        stage_after_replay,
    ]);
    observed["replay_state_unchanged"] = json!(replay_state_unchanged);
    (
        "same-verifier recovery after a retained objection, then an identical replay of the previously submitted adverse envelope".to_string(),
        "initial receipt admitted and delivered -> stale adverse submitted (outcome per configuration) -> same-key recovery admitted -> identical adverse replay attempted".to_string(),
        None,
        Some(format!("replay: {replay_outcome}; recovery: {recovery_outcome}; initial: {initial_outcome}")),
        observed,
        "recovery must not resurrect superseded objections and a duplicate retention must be a no-op (journal and obligations UNCHANGED on replay)".to_string(),
    )
}

impl Ctx {
    /// The M03 stage capture: journal identities, the complete accepted
    /// receipt inventory, obligations, events and eligibility AT THIS STAGE.
    async fn stage_state(&self, stage: &str) -> Value {
        let journal: Vec<(String,)> = sqlx::query_as(
            "SELECT receipt_hash FROM verification_adverse_journal \
             WHERE job_id='job1' ORDER BY retained_at, receipt_hash",
        )
        .fetch_all(self.store.pool_ref())
        .await
        .unwrap();
        let accepted: Vec<(String,)> = sqlx::query_as(
            "SELECT receipt_hash FROM verification_receipt WHERE job_id='job1' ORDER BY seq",
        )
        .fetch_all(self.store.pool_ref())
        .await
        .unwrap();
        let (outbox, events): (i64, i64) = self.outstanding_state().await;
        let eligible = self.release_eligibility().await;
        let obligations_by_receipt: Vec<(String, i64)> = sqlx::query_as(
            "SELECT r.receipt_hash, \
             (SELECT COUNT(*) FROM ledger_outbox o WHERE o.receipt_hash = r.receipt_hash) \
             FROM verification_receipt r WHERE r.job_id = 'job1' ORDER BY r.seq",
        )
        .fetch_all(self.store.pool_ref())
        .await
        .unwrap();
        json!({
            "stage": stage,
            "journal_hashes": journal.into_iter().map(|r| r.0).collect::<Vec<_>>(),
            "journal": self.journal_state_with_canonical().await,
            "accepted_receipt_hashes": accepted.into_iter().map(|r| r.0).collect::<Vec<_>>(),
            "accepted_receipts": self.accepted_receipts,
            "obligations_by_receipt": obligations_by_receipt,
            "outstanding_obligations": outbox,
            "ledger_events": events,
            "eligible": eligible,
        })
    }
}
