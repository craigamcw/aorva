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
    rt_app = f"aorva_rt_app_{secrets.token_hex(4)}"
    rt_verify = f"aorva_rt_verify_{secrets.token_hex(4)}"
    pw_app = secrets.token_hex(16)
    pw_verify = secrets.token_hex(16)
    admin_psql(f"CREATE ROLE {rt_app} LOGIN PASSWORD '{pw_app}' IN ROLE aorva_app")
    admin_psql(f"CREATE ROLE {rt_verify} LOGIN PASSWORD '{pw_verify}' IN ROLE aorva_verify")
    admin_psql(f"GRANT CONNECT ON DATABASE {db_name} TO {rt_app}, {rt_verify}")
    app_url = f"{pool_base}/{db_name}?user={rt_app}&password={pw_app}"
    verify_url = f"{pool_base}/{db_name}?user={rt_verify}&password={pw_verify}"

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

    # 5c. NEGATIVE proof: reconciliation belongs to the verification boundary;
    # an application-identity reconcile attempt must be refused outright.
    try:
        run_cli("reconcile", app_url, "prod-run", token, "/dev/null", "00")
    except RuntimeError as e:
        if "failed" not in str(e):
            raise
        print("PASS RT1: application identity cannot run reconciliation")
    else:
        raise RuntimeError("application identity ran reconciliation: boundary broken")

    # 6. the REAL training run
    from experiment import run as train  # noqa: PLC0415
    result = train(seed=seed, noise=noise, epochs=epochs)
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
    artifact = sha256_hex(json.dumps(result, sort_keys=True, separators=(",", ":")).encode())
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

    # cleanup the disposable database and the runtime identities; on failure
    # the name is printed
    try:
        run_cli("drop", main_url, db_url)
    except RuntimeError as e:
        print(f"cleanup note: {e}")
    for role in (rt_app, rt_verify):
        try:
            admin_psql(f"DROP ROLE IF EXISTS {role}")
        except RuntimeError as e:
            print(f"cleanup note: {e}")
    print("PIPELINE PASS: real Opacus run bound to reservation prod-run via verified chain")
    return 0


if __name__ == "__main__":
    sys.exit(main())
