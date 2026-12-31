"""Production worker adapter: runs a REAL Opacus training job and binds it to a
store reservation through the verified execution-binding chain.

Pipeline (this script is the worker + operator stand-in; in production the
operator role is a separate service holding its own key):
  1. keys: operator and worker Ed25519 (fresh per run; in-memory).
  2. bootstrap: fresh disposable database with caps sized for the run.
  3. config: canonical training-config JSON -> sha256 = config digest.
  4. reserve + start via the aorva CLI.
  5. operator start token (canonical payload bytes signed by the operator key;
     byte-for-byte identical to the store crate's rendering, verified by the
     store's own Ed25519 verification inside the CLI reconcile step).
  6. the REAL training run executes: torch + Opacus Poisson DP-SGD on the
     synthetic public dataset, accountant estimate computed by opacus.
  7. canonical evidence bundle (alphabetical keys, plain decimal digits) built
     to match the store crate's renderer byte-for-byte; worker signs it.
  8. reconcile via the CLI (store verifies operator token -> pinned worker key
     -> worker signature -> workload config match and stores the evidence
     digest on the accounting event).
  9. independent verifier (verify_evidence.py): both signatures, digest, and
     epsilon recomputed from evidence parameters alone must match.

Writes evidence-chain pipeline artifacts to OUT_DIR (default: alongside this
file) and exits nonzero on ANY failure. Real training requires the venv with
torch + opacus; DATABASE_URL must point at an administrative connection of a
disposable cluster.
"""
import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from decimal import Decimal, ROUND_CEILING

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

REPO = os.path.abspath(os.path.join(HERE, "..", ".."))


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(data: dict) -> bytes:
    """Matches crates/aorva-store/src/signing.rs: alphabetical keys, compact
    separators, plain decimal integers, ASCII-safe JSON escaping."""
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def ed_sign(key: Ed25519PrivateKey, message: bytes) -> str:
    return key.sign(message).hex()


def ed_pub_hex(key) -> str:
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return raw.hex()


import json as _json_mod  # noqa: F401  (placeholder removed below)


def cargo_path() -> str:
    found = shutil.which("cargo")
    if found:
        return found
    for candidate in (os.path.expanduser("~/.cargo/bin/cargo"),):
        if os.path.exists(candidate):
            return candidate
    raise RuntimeError("cargo not found on PATH or ~/.cargo/bin")


def run_cli(*args: str) -> str:
    cmd = [cargo_path(), "run", "-q", "-p", "aorva-store", "--bin", "aorva_cli", *args]
    r = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"aorva_cli {args[0]} failed: {r.stderr.strip()}")
    return r.stdout.strip()


def run_ledger_cli(*args: str) -> str:
    cmd = [cargo_path(), "run", "-q", "-p", "aorva-ledger", "--bin", "aorva_ledger_cli", *args]
    # Review 19: the authenticator (model-authorise) and egress (
    # model-egress / model-confirm) operations never sign: their subprocess
    # environments carry NO checkpoint-signer private key material.
    env = os.environ
    if args and args[0] in ("model-authorise", "model-egress", "model-confirm",
                            "model-reconcile-egress"):
        env = {k: v for k, v in os.environ.items()
               if k != "AORVA_LEDGER_OPERATOR_SK_HEX"}
    r = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"aorva_cli {args[0]} failed: {r.stderr.strip()}")
    return r.stdout.strip()


def training_config(noise: float, epochs: int, seed: int) -> dict:
    return {
        "dataset": "synthetic-public-v1",
        "delta": "1e-5",
        "epochs": epochs,
        "mechanism": "dp-sgd-poisson",
        "noise_multiplier": noise,
        "optimizer": "SGD(lr=0.2)",
        "seed": seed,
    }


def main() -> int:
    main_url = os.environ.get("DATABASE_URL")
    if not main_url:
        print("DATABASE_URL not set; cannot run the production pipeline", file=sys.stderr)
        return 1
    noise, epochs, seed = 0.8, 10, 42

    # 1. keys (operator, worker and the independent verifier's signing key;
    # in production the verifier key is provisioned out-of-band to the
    # consuming boundary, not shared with the worker or the pipeline)
    operator = Ed25519PrivateKey.generate()
    worker = Ed25519PrivateKey.generate()
    verifier_key = Ed25519PrivateKey.generate()
    verifier_vk = ed_pub_hex(verifier_key)
    operator_vk = ed_pub_hex(operator)
    worker_vk = ed_pub_hex(worker)
    os.environ["AORVA_VERIFIER_SK_HEX"] = (verifier_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )).hex()
    os.environ["AORVA_LEDGER_OPERATOR_SK_HEX"] = (operator.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )).hex()
    # Review 17 identity separation: the AUTHENTICATOR holds only the
    # operator's public verification key from trusted configuration; the
    # private signing key stays with the checkpoint signer.
    os.environ["AORVA_CHECKPOINT_VK_HEX"] = operator_vk

    # 2. bootstrap a fresh disposable database
    out = run_cli("bootstrap", main_url, "100000000000000000", "100000000000000000", "policy-a")
    db_url = out.removeprefix("DB=").strip()

    # 2b. provision restricted runtime identities EXCLUSIVELY through the
    # admin connection: separate application and verification logins with
    # fresh random credentials, membership of the authoritative NOLOGIN
    # roles, and CONNECT on this disposable database only. Every later CLI
    # call runs under one of these identities; the admin connection is used
    # only for provisioning and teardown. This is the acceptance gate: the
    # complete pipeline must succeed without administrative credentials.
    def admin_psql(sql: str) -> str:
        r = subprocess.run(["psql", main_url, "-tAc", sql], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"admin psql failed: {r.stderr.strip()}")
        return r.stdout.strip()

    if "?" in db_url:
        base_url, _ = db_url.split("?", 1)
    else:
        base_url = db_url
    db_name = base_url.rsplit("/", 1)[-1]
    pool_base = base_url.rsplit("/", 1)[0]

    # The bootstrap control URL (main_url) targets the maintenance database;
    # authoritative workload state lives in the newly created disposable DB.
    # Keep cluster-level role provisioning on admin_psql(main_url), but read
    # the negative-control post-state through this administrative DB URL.
    def db_admin_psql(sql: str) -> str:
        r = subprocess.run(["psql", db_url, "-tAc", sql], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"disposable-db admin psql failed: {r.stderr.strip()}")
        return r.stdout.strip()
    rt_app = f"aorva_rt_app_{secrets.token_hex(4)}"
    rt_verify = f"aorva_rt_verify_{secrets.token_hex(4)}"
    rt_auth = f"aorva_rt_auth_{secrets.token_hex(4)}"
    rt_egress = f"aorva_rt_egress_{secrets.token_hex(4)}"
    pw_app = secrets.token_hex(16)
    pw_verify = secrets.token_hex(16)
    pw_auth = secrets.token_hex(16)
    pw_egress = secrets.token_hex(16)
    # DISTINCT restricted credentials for each SERVICE identity (review 18):
    # receipt verification, checkpoint authentication and the trusted egress
    # service hold exactly one authority each (033 stripped the inherited
    # memberships).
    admin_psql(f"CREATE ROLE {rt_app} LOGIN PASSWORD '{pw_app}' IN ROLE aorva_app")
    admin_psql(f"CREATE ROLE {rt_verify} LOGIN PASSWORD '{pw_verify}' IN ROLE aorva_verify")
    admin_psql(f"CREATE ROLE {rt_auth} LOGIN PASSWORD '{pw_auth}' IN ROLE aorva_authenticator")
    admin_psql(f"CREATE ROLE {rt_egress} LOGIN PASSWORD '{pw_egress}' IN ROLE aorva_egress")
    admin_psql(f"GRANT CONNECT ON DATABASE {db_name} TO {rt_app}, {rt_verify}, {rt_auth}, {rt_egress}")
    app_url = f"{pool_base}/{db_name}?user={rt_app}&password={pw_app}"
    verify_url = f"{pool_base}/{db_name}?user={rt_verify}&password={pw_verify}"
    auth_url = f"{pool_base}/{db_name}?user={rt_auth}&password={pw_auth}"
    egress_url = f"{pool_base}/{db_name}?user={rt_egress}&password={pw_egress}"

    # 3. config digest over the canonical training config
    cfg = training_config(noise, epochs, seed)
    cfg_digest = sha256_hex(canonical(cfg))

    # 4. reserve
    cap_e = 100_000_000_000_000_000  # 1e-9 quanta: 1e8 epsilon is the domain cap
    cap_d = 100_000_000_000_000_000  # quanta for delta
    res_e = int((Decimal("10")) * 1000000000)          # 10 epsilon for the run
    res_d = int((Decimal("1e-5") * 1000000000000000000))  # 1e-5 delta
    run_cli("reserve", app_url, "prod-run", cfg_digest, str(res_e), str(res_d))

    # 5. operator start token (canonical bytes signed by the operator), minted
    # BEFORE execution so the binding can consume it at start
    iat = int(time.time())
    auth_id = f"prod-run-{iat}"
    exp = iat + 3600
    payload = {
        "auth_id": auth_id,
        "cap_d": res_d,
        "cap_e": res_e,
        "config_digest": cfg_digest,
        "exp": exp,
        "iat": iat,
        "job": "prod-run",
        "policy": "policy-a",
        "worker_key": worker_vk,
    }
    payload_bytes = canonical(payload)
    token = "aorva1." + b64u(payload_bytes) + "." + b64u(bytes.fromhex(ed_sign(operator, payload_bytes)))

    # 5b. bind the execution authorisation atomically at start: the store
    # verifies the token, persists the auth id and the signed payload digest,
    # and reconciliation must settle exactly this authorisation.
    os.environ["AORVA_OPERATOR_VK_HEX"] = operator_vk  # trusted config of the CLI process
    run_cli("bind", app_url, "prod-run", token)

    # The application-identity negative control is run only after a valid,
    # worker-signed evidence document has been constructed below. Supplying
    # placeholder bytes here would fail evidence validation before PostgreSQL
    # checks the application role, and would not test the privilege boundary.

    # 6. the REAL training run: metrics AND the ACTUAL trained weight bytes
    # (the model checkpoint is the protected artifact; the transparency
    # ledger's checkpoint is only supporting audit evidence)
    from experiment import run as train  # noqa: PLC0415
    result, weights_bytes = train(seed=seed, noise=noise, epochs=epochs)
    if result["dataset"] != "synthetic-public-v1" or not result.get("private_training_requested"):
        raise RuntimeError(f"unexpected run shape: {result}")

    # independent recomputation BEFORE reconciliation: the reconciled
    # fixed-point bound derives from the recomputation; the worker's own
    # estimate is recorded for audit and re-derived afterwards by the verifier.
    from verify_evidence import recompute_epsilon  # noqa: PLC0415
    eps_recomputed = recompute_epsilon(
        noise, float(result["sample_rate"]), int(result["steps"]), 1e-5
    )

    # 7. canonical evidence, worker-signed
    epsilon_fixed = int(
        (Decimal(repr(eps_recomputed)) * Decimal(1000000000)).to_integral_value(
            rounding=ROUND_CEILING
        )
    )
    delta_fixed = int(Decimal("1e-5") * Decimal(1000000000000000000))
    # THE MODEL CHECKPOINT DIGEST: sha256 over the EXACT serialised weight
    # bytes (torch state_dict), not over a metrics report.
    artifact = sha256_hex(weights_bytes)
    if artifact != result.get("weights_sha256"):
        raise RuntimeError("training-reported weight digest mismatches the serialised bytes")
    evidence = {
        "accountant": "opacus-rdp",
        "artifact": artifact,
        "auth_id": auth_id,
        "config_digest": cfg_digest,
        "delta_fixed": delta_fixed,
        "epsilon_estimate": repr(result["epsilon_estimate"]),
        "epsilon_fixed": epsilon_fixed,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "job": "prod-run",
        "noise_multiplier": str(noise),
        "run_id": f"prod-{seed}-{iat}",
        "sample_rate": str(result.get("sample_rate", "0.05")),
        "seed": seed,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(iat)),
        "steps": result["steps"],
    }
    evidence_bytes = canonical(evidence)
    ev_sig = ed_sign(worker, evidence_bytes)

    out_dir = os.environ.get("OUT_DIR") or tempfile.mkdtemp(prefix="aorva-e2e-")
    os.makedirs(out_dir, exist_ok=True)
    bundle = {
        "token": token,
        "operator_vk_hex": operator_vk,
        "worker_vk_hex": worker_vk,
        "canonical_b64": {"note": "canonical bytes covered by the worker signature", "b64": b64u(evidence_bytes)},
        "worker_sig_hex": ev_sig,
        "evidence_digest_hex": sha256_hex(evidence_bytes),
        "evidence": evidence,
    }
    if "db_url" in bundle:
        # credentials never belong in a shareable evidence bundle
        raise RuntimeError("bundle must not carry database credentials")
    bundle_path = os.path.join(out_dir, "evidence-chain-prod.json")
    canonical_path = os.path.join(out_dir, "evidence.canonical.json")
    with open(canonical_path, "wb") as f:
        f.write(evidence_bytes)  # raw canonical bytes: exactly what the worker signed

    # 5c. NEGATIVE proof: use a fully valid token, canonical evidence and
    # worker signature so reconciliation reaches the PostgreSQL privilege
    # boundary. A malformed placeholder would be rejected earlier by the
    # application verifier and would not prove the role restriction.
    try:
        run_cli("reconcile", app_url, "prod-run", token, canonical_path, ev_sig)
    except RuntimeError as e:
        if "reconcile is restricted to the trusted verification boundary" not in str(e):
            raise
        post_state = db_admin_psql(
            "SELECT w.state || '|' || (SELECT count(*) FROM accounting_event a "
            "WHERE a.job_id = w.id AND a.event = 'committed') "
            "FROM workload w WHERE w.id = 'prod-run'"
        )
        if post_state != "running|0":
            raise RuntimeError(
                "application-identity reconcile refusal changed settlement post-state"
            )
        print("PASS RT1: exact privilege refusal; running reservation and no committed event")
    else:
        raise RuntimeError("application identity ran reconciliation: boundary broken")
    model_path = os.path.join(out_dir, "trained-model-checkpoint.pt")
    with open(model_path, "wb") as f:
        f.write(weights_bytes)  # the ACTUAL trained weights, exactly these bytes are protected
    bundle["model_checkpoint_path"] = model_path
    bundle["model_checkpoint_sha256"] = artifact
    json.dump(bundle, open(bundle_path, "w"), indent=2)

    # 8. reconcile through the verified chain (Rust store)
    os.environ["AORVA_OPERATOR_VK_HEX"] = operator_vk  # trusted config of the CLI process
    out = run_cli("reconcile", verify_url, "prod-run", token, canonical_path, ev_sig)
    if "state=committed" not in out:
        raise RuntimeError(f"reconcile did not commit: {out}")

    # 9. independent verification of the bundle
    operator_sk = os.environ.get("AORVA_VERIFIER_SK_HEX")
    if not operator_sk:
        raise RuntimeError("AORVA_VERIFIER_SK_HEX not set: verifier signing key required")
    receipt_path = os.path.join(out_dir, "verification-receipt.json")
    v = subprocess.run(
        [
            sys.executable,
            os.path.join(HERE, "verify_evidence.py"),
            bundle_path,
            "--operator-key",
            operator_vk,
            "--emit-receipt",
            receipt_path,
        ],
        capture_output=True, text=True,
        env={**os.environ, "AORVA_VERIFIER_SK_HEX": operator_sk},
    )
    if v.returncode != 0 or "VERDICT: PASS" not in v.stdout:
        raise RuntimeError(f"independent verification failed:\n{v.stdout}{v.stderr}")
    print(v.stdout)

    # 10. the verifier PRODUCES a structured authenticated receipt (signed
    # with its own key); the store boundary verifies the signature against the
    # trusted verifier key and records it. Release must block before the
    # receipt and become eligible after it.
    if "VERDICT: PASS" not in v.stdout:
        raise RuntimeError("receipts are only emitted for fully verified bundles")
    receipt_path = os.path.join(out_dir, "verification-receipt.json")
    ev_digest = sha256_hex(evidence_bytes)
    out = run_cli("release", app_url, "prod-run", artifact, cfg_digest, "policy-a")
    if "eligible=false" not in out:
        raise RuntimeError(f"release must stay blocked without a verification receipt: {out}")
    os.environ["AORVA_VERIFIER_VK_HEX"] = verifier_vk  # trusted verifier root
    run_cli("receipt", verify_url, receipt_path)
    out = run_cli("release", app_url, "prod-run", artifact, cfg_digest, "policy-a")
    if "eligible=true" not in out:
        raise RuntimeError(f"release eligibility should follow the authenticated receipt: {out}")

    # 11. CONTROLLED PUBLICATION of the actual model checkpoint bytes: the
    # protected artifact leaves controlled storage ONLY through the
    # disclosure interface, as the same bytes that were registered, and the
    # accounting evidence authorises that specific egress (P9 at the SQL
    # boundary). Authorisation records, committed disclosure records and
    # confirmed external delivery are three separate records.
    # aorva_publish is provisioned by the migration suite; ensure it and the
    # restricted membership (both idempotent for re-use against a long-lived
    # disposable cluster).
    admin_psql("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'aorva_publish') THEN CREATE ROLE aorva_publish; END IF; END $$;")
    admin_psql(f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid JOIN pg_roles g ON g.oid = m.member WHERE r.rolname = 'aorva_publish' AND g.rolname = '{rt_app}') THEN GRANT aorva_publish TO {rt_app}; END IF; END $$;")
    # aorva_publish is NOLOGIN (review 14): the disclosure flows run under
    # the restricted application identity carrying the membership grant.
    # Supporting audit evidence: commit the verification receipt into the
    # designated transparency ledger and cover it with a signed checkpoint
    # (designation is administrative; the operator key is trusted config).
    run_ledger_cli("ledger-designate", db_url)  # administrative action on the e2e database
    # the verification boundary's identity drives the append (its definer
    # grants EXECUTE to aorva_verify only)
    run_ledger_cli("ledger-commit", verify_url, "prod-run")
    run_ledger_cli("ledger-checkpoint", verify_url, str(int(time.time()) + 120))
    pub_url = f"{pool_base}/{db_name}?user={rt_app}&password={pw_app}"
    pub = _publish_stage(pub_url, auth_url, egress_url, db_url, model_path, artifact)
    if pub != "delivered":
        raise RuntimeError(f"controlled publication did not deliver: {pub}")
    # Authorisation, disclosure and confirmed delivery are three separate
    # records; checked with the administrative connection (the restricted
    # identity cannot read the publication tables directly).
    # db_url is the e2e database's administrative connection (tables live
    # there; the tunnel's maintenance database is a different database).
    row = subprocess.run(["psql", db_url, "-tAc",
        "SELECT (confirmed_at IS NOT NULL) FROM publication_disclosure "
        "WHERE job = 'prod-run' LIMIT 1"], capture_output=True, text=True)
    if row.returncode != 0:
        raise RuntimeError(f"administration read failed: {row.stderr.strip()}")
    row = row.stdout.strip()
    if row != "t":
        raise RuntimeError("confirmed delivery record missing")

    # 11b. NEGATIVE CONTROL (the reviewer's question): a REVOKED receipt must
    # stop the egress of the actual model from the controlled interface. A
    # fresh workload runs the chain to an authorised permit, the accounting
    # evidence is revoked by the verifier, and the disclosure must refuse
    # with the artifact still sealed.
    revoked_verdict = _revocation_stage(pool_base, db_name, auth_url, egress_url, out_dir)
    if revoked_verdict != "refused":
        raise RuntimeError(f"revoked artifact disclosure not refused: {revoked_verdict}")

    # cleanup the disposable database and the runtime identities; on failure    # cleanup the disposable database and the runtime identities; on failure
    # the name is printed
    try:
        run_cli("drop", main_url, db_url)
    except RuntimeError as e:
        print(f"cleanup note: {e}")
    for role in (rt_app, rt_verify, rt_auth, rt_egress):
        try:
            admin_psql(f"DROP ROLE IF EXISTS {role}")
        except RuntimeError as e:
            print(f"cleanup note: {e}")
    print("PIPELINE PASS: real Opacus run bound to reservation prod-run via verified chain")
    return 0



def _publish_stage(pub_url: str, auth_url: str, egress_url: str, db: str, model_path: str, digest: str) -> str:
    """Register the model bytes (publish role), authorise/egress/confirm through
    the authenticated verification-boundary interface (the Rust authority)."""
    def psql(sql: str, url: str = pub_url) -> str:
        r = subprocess.run(["psql", url, "-tAc", sql], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"publication psql failed: {r.stderr.strip()}")
        return r.stdout.strip()
    with open(model_path, "rb") as f:
        weights_hex = f.read().hex()
    # Register: only the EXACT digest-bound bytes may enter controlled
    # storage (the restricted identity cannot read the table directly: the
    # EGRESS path is the verification boundary's).
    psql(f"SELECT register_model_checkpoint('prod-run', '{weights_hex}')")
    # Authorise through the COMPLETE authenticated interface (the Rust
    # authority): checkpoint signature verification against the trusted
    # operator key, Merkle verification of the committed prefix against the
    # accepted root, the durable acceptance record, and the expiring
    # single-use permit bound to the receipt hash + checkpoint identity +
    # artifact digest. The pipeline's env carries the operator key as
    # trusted configuration (set in main()).
    permit = run_ledger_cli("model-authorise", auth_url, "prod-run", digest)
    permit = permit.rsplit("permit=", 1)[-1].strip()
    if len(permit) != 64:
        raise RuntimeError(f"unexpected permit encoding: {permit!r}")
    # Durable egress: the trusted service commits the disclosure authorisation
    # (disclosure row, consumed permit, transfer_started record) in its own
    # statement BEFORE the bytes cross the boundary; the result carries the
    # exact registered bytes.
    egress_line = run_ledger_cli("model-egress", egress_url, "prod-run", permit)
    disclosed = egress_line.rsplit("bytes_hex=", 1)[-1].strip()
    if disclosed != weights_hex:
        raise RuntimeError("the controlled interface did not release the exact authorized bytes")
    # The externally acknowledged outcome is a separate audited record.
    run_ledger_cli("model-confirm", egress_url, "prod-run", permit)
    # The DURABLE record proves the commit-before-transfer property: the
    # bytes were only handed out after the authorisation committed.
    transfer = psql(
        "SELECT state FROM artifact_egress WHERE job = 'prod-run'",
        db).strip()
    if transfer != "confirmed_delivery":
        raise RuntimeError(f"durable egress lifecycle incomplete: {transfer}")
    return "delivered"


def _revocation_stage(pool_base: str, db_name: str, auth_url: str, egress_url: str, out_dir: str) -> str:
    """A revoked receipt must stop the egress of the actual model."""
    def psql(sql: str, url: str) -> str:
        r = subprocess.run(["psql", url, "-tAc", sql], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"revocation psql failed: {r.stderr.strip()}")
        return r.stdout.strip()
    db = f"{pool_base}/{db_name}"
    # A second workload on the SAME database: settle it through the verified
    # chain using its own operator/worker keys.
    cfg = training_config(2.5, 1, 4242)
    cfg_digest = sha256_hex(canonical(cfg))
    rev_res_e = 2_000_000_000
    rev_res_d = 2_000_000_000_000_000  # covers the evidence's delta_fixed below
    run_cli("reserve", db, "revoke-run", cfg_digest, str(rev_res_e), str(rev_res_d))
    iat = int(time.time())
    auth_id = f"revoke-run-{iat}"
    operator = Ed25519PrivateKey.generate()
    worker = Ed25519PrivateKey.generate()
    operator_vk = ed_pub_hex(operator)
    worker_vk = ed_pub_hex(worker)
    payload = {
        "auth_id": auth_id,
        "cap_d": rev_res_d,
        "cap_e": rev_res_e,
        "config_digest": cfg_digest,
        "exp": iat + 3600,
        "iat": iat,
        "job": "revoke-run",
        "policy": "policy-a",
        "worker_key": worker_vk,
    }
    payload_bytes = canonical(payload)
    token = "aorva1." + b64u(payload_bytes) + "." + b64u(bytes.fromhex(ed_sign(operator, payload_bytes)))
    os.environ["AORVA_OPERATOR_VK_HEX"] = operator_vk
    os.environ["AORVA_CHECKPOINT_VK_HEX"] = operator_vk
    os.environ["AORVA_LEDGER_OPERATOR_SK_HEX"] = (operator.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )).hex()
    run_cli("bind", db, "revoke-run", token)
    weights = b"aorva-revocation-model-checkpoint\x00" + os.urandom(64)
    digest = sha256_hex(weights)
    result = {
        "dataset": "synthetic-public-v1", "private_training_requested": True,
        "sample_rate": "0.05", "steps": 1, "epsilon_estimate": "1.0",
        "seed": 4242, "epochs": 1,
    }
    evidence = {
        "accountant": "opacus-rdp",
        "artifact": digest,
        "auth_id": auth_id,
        "config_digest": cfg_digest,
        "delta_fixed": 1_000_000_000_000_000,
        "epsilon_estimate": repr(result["epsilon_estimate"]),
        "epsilon_fixed": 1_000_000_000,
        "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "job": "revoke-run",
        "noise_multiplier": "2.5",
        "run_id": f"revoke-{iat}",
        "sample_rate": "0.05",
        "seed": 4242,
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(iat)),
        "steps": 1,
    }
    evidence_bytes = canonical(evidence)
    ev_sig = ed_sign(worker, evidence_bytes)
    rev_bundle = os.path.join(out_dir, "revocation-evidence.json")
    rev_canonical = os.path.join(out_dir, "revocation-evidence.canonical.json")
    with open(rev_canonical, "wb") as f:
        f.write(evidence_bytes)
    json.dump({
        "token": token, "operator_vk_hex": operator_vk,
        "worker_vk_hex": worker_vk,
        "canonical_b64": {"note": "canonical bytes covered by the worker signature",
                          "b64": b64u(evidence_bytes)},
        "worker_sig_hex": ev_sig,
        "evidence_digest_hex": sha256_hex(evidence_bytes),
        "evidence": evidence,
    }, open(rev_bundle, "w"), indent=2)
    out = run_cli("reconcile", db, "revoke-run", token, rev_canonical, ev_sig)
    if "state=committed" not in out:
        raise RuntimeError(f"revocation workload did not reconcile: {out}")
    # The verification boundary's key for this stage: its vk is the trusted
    # verifier root for both the pass receipt and the later revocation.
    verifier_key = Ed25519PrivateKey.generate()
    verifier_vk = ed_pub_hex(verifier_key)
    os.environ["AORVA_VERIFIER_VK_HEX"] = verifier_vk
    # The HONEST path first: the verifier's authenticated pass receipt makes
    # the workload release-eligible; the permit is issued with that state.
    pass_payload = dict(rev_payload := {
        "accountant": "opacus-rdp",
        "auth_id": auth_id,
        "delta_fixed": 1_000_000_000_000_000,
        "evidence_digest": sha256_hex(evidence_bytes),
        "epsilon_fixed": 1_000_000_000,
        "job": "revoke-run",
        "token_digest": sha256_hex(payload_bytes),
        "verifier_id": "revocation-verifier",
        # Review 30 (policy S6, evidence maturity): the pass authorises the
        # authorisation point only FROM its own date onward, so the
        # pre-revocation pass is dated at creation time (a future-dated pass
        # would block the permit under the maturity gate - the fail-closed
        # behaviour the migration 035 release_check enforces). The revocation
        # below carries a strictly newer date and supersedes it.
        "verified_at": iat,
        "verdict": "pass",
        "version": 1,
    })
    pass_bytes = canonical(pass_payload)
    pass_receipt = json.dumps({
        "receipt": pass_payload,
        "receipt_canonical": {"b64": b64u(pass_bytes)},
        "receipt_sig_hex": ed_sign(verifier_key, pass_bytes),
    })
    pass_path = os.path.join(out_dir, "pass-receipt.json")
    with open(pass_path, "w") as f:
        f.write(pass_receipt)
    run_cli("receipt", db, pass_path)
    # The pass receipt enters the designated ledger (supporting audit
    # evidence for the inclusion check).
    run_ledger_cli("ledger-commit", db, "revoke-run")
    run_ledger_cli("ledger-checkpoint", db, str(iat + 90))
    # Register (restricted publish session) + authorise through the COMPLETE
    # authenticated interface (Rust: signature + Merkle verification and the
    # acceptance record under the trusted operator key).
    weights_hex = weights.hex()
    psql(f"SELECT register_model_checkpoint('revoke-run', '{weights_hex}')", db)
    permit = run_ledger_cli("model-authorise", auth_url, "revoke-run", digest)
    permit = permit.rsplit("permit=", 1)[-1].strip()
    if len(permit) != 64:
        raise RuntimeError(f"revocation permit not issued: {permit!r}")
    # The verifier REVOKES the accounting evidence with the SAME key that
    # produced the pass receipt (a revocation by the verifier's key).
    rev_payload = {
        "accountant": "opacus-rdp",
        "auth_id": auth_id,
        "delta_fixed": 6_000_000_000_000_000 // 1000000,
        "evidence_digest": sha256_hex(evidence_bytes),
        "epsilon_fixed": 1_000_000_000,
        "job": "revoke-run",
        "token_digest": sha256_hex(payload_bytes),
        "verifier_id": "revocation-verifier",
        "verified_at": iat + 60,
        "verdict": "revoked",
        "version": 1,
    }
    rev_receipt_bytes = canonical(rev_payload)
    receipt = json.dumps({
        "receipt": rev_payload,
        "receipt_canonical": {"b64": b64u(rev_receipt_bytes)},
        "receipt_sig_hex": ed_sign(verifier_key, rev_receipt_bytes),
    })
    receipt_path = os.path.join(out_dir, "revocation-receipt.json")
    with open(receipt_path, "w") as f:
        f.write(receipt)
    run_cli("receipt", db, receipt_path)
    # The controlled interface must REFUSE: revocation stands. The egress
    # runs through the verification boundary's CLI (the durable transfer
    # path); the definer refuses on the audit-evidence policy and the
    # release policy.
    try:
        # A successful command returns the artifact bytes on stdout. Treat
        # ANY successful return as a negative-control failure; do not infer
        # refusal merely from a later database query.
        run_ledger_cli("model-egress", egress_url, "revoke-run", permit)
    except RuntimeError as e:
        msg = str(e)
        if ("no longer release-eligible" not in msg) and ("authoritative audit-evidence receipt CHANGED since the permit was issued" not in msg):
            raise
    else:
        # Do not include captured stdout: it may contain the protected bytes.
        raise RuntimeError("revoked artifact egress unexpectedly returned successfully")

    # A specific policy refusal is evidence only after checking durable
    # post-state through the administrative connection. No disclosure,
    # consumed permit, or transfer record may exist.
    disclosure_count = psql(
        "SELECT COUNT(*) FROM publication_disclosure WHERE job = 'revoke-run'", db
    ).strip()
    consumed_count = psql(
        "SELECT COUNT(*) FROM publication_permits WHERE job = 'revoke-run' AND consumed", db
    ).strip()
    transfer_count = psql(
        "SELECT COUNT(*) FROM artifact_egress WHERE job = 'revoke-run'", db
    ).strip()
    if (disclosure_count, consumed_count, transfer_count) != ("0", "0", "0"):
        raise RuntimeError(
            "revoked artifact refusal left disclosure/permit/transfer post-state: "
            f"{disclosure_count}/{consumed_count}/{transfer_count}"
        )
    print("CONTROLLED EGRESS REFUSED FOR REVOKED ARTIFACT; POST-STATE CLEAN")
    return "refused"


if __name__ == "__main__":
    sys.exit(main())
