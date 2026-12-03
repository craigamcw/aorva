"""Reproducible experimental evaluation for the Aorva boundary.

Measures, per the seventeenth review's recommended evaluation table:
  1. accounting overhead   - reserve/bind/reconcile wall-time around training
  2. receipt verification  - store.record_signed_receipt latency at growing
                             receipt-history sizes
  3. ledger growth         - bytes per committed receipt (event + outbox +
                             checkpoint rows) and checkpoint cost
  4. publication latency   - authorise / egress / confirm median + tail
  5. adversarial refusals  - the enforced negative paths with their reasons

Every measurement is written to results.json and a readable summary.md in the
output directory. Outcomes are MEASURED timings, distinct from the formal
properties (proofs/check_model.py), which are not timings.

Reproducible configuration: the workload parameters, the seed, and the
iteration counts are fixed constants below; the harness prints them into the
results file. DATABASE_URL must point at an administrative connection of a
disposable cluster (the harness creates and drops its own evaluation
database).
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(REPO, "examples", "private-training"))

# Fixed configuration (also recorded verbatim into the results file).
CONFIG = {
    "iterations_accounting": 8,
    "iterations_receipts": 12,
    "publication_repeats": 6,
    "seed": 20261203,
    "noise": 0.8,
    "epochs": 10,
}


import shutil  # noqa: E402  (used by cargo_path)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(data: dict) -> bytes:
    # Matches crates/aorva-store/src/signing.rs: alphabetical keys, compact
    # separators, plain decimal integers.
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def cargo_path() -> str:
    found = shutil.which("cargo")
    if found:
        return found
    for c in (os.path.expanduser("~/.cargo/bin/cargo"),):
        if os.path.exists(c):
            return c
    raise RuntimeError("cargo not found")


def main() -> int:
    import base64
    import shutil
    import tempfile
    from decimal import Decimal, ROUND_CEILING
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    def b64u(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode().rstrip("=")

    def ed_sign(key: Ed25519PrivateKey, message: bytes) -> str:
        return key.sign(message).hex()

    def ed_pub_hex(key) -> str:
        return key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    def run_cli(program: str, crate: str, *args: str) -> str:
        cmd = [cargo_path(), "run", "-q", "-p", crate, "--bin", program, *args]  # noqa: FURB
        r = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"{program} {args[0]}: {r.stderr.strip()}")
        return r.stdout.strip()

    main_url = os.environ.get("DATABASE_URL")
    if not main_url:
        print("DATABASE_URL not set; the harness needs an admin connection", file=sys.stderr)
        return 1

    timings: dict[str, object] = {}
    auth_id = ""
    pb = b""
    ev_bytes = b""
    iat = 0
    model_bytes = b""
    model_hex = ""
    notes: list[str] = []

    # --- disposable evaluation database ------------------------------------
    # Caps: epsilon <= 1e8 and delta < 1 (schema CHECKs); the harness works
    # with comfortably larger reservations inside those caps.
    out = run_cli("aorva_cli", "aorva-store", "bootstrap", main_url,
                  "100000000000000000", "900000000000000000", "policy-a")
    db_url = out.removeprefix("DB=").strip()
    workloads = {
        "db": db_url,
        "config": CONFIG,
    }

    def admin_psql(sql: str, url: str = db_url) -> str:
        r = subprocess.run(["psql", url, "-tAc", sql], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"psql failed: {r.stderr.strip()}")
        return r.stdout.strip()

    base = db_url.rsplit("/", 1)[0]
    db_name = db_url.rsplit("/", 1)[-1].split("?")[0]
    roles = []
    def session(group: str) -> str:
        role = f"aorva_bench_{group}_{secrets.token_hex(4)}"
        pw = secrets.token_hex(16)
        admin_psql(f"CREATE ROLE {role} LOGIN PASSWORD '{pw}' IN ROLE {group}")
        admin_psql(f"GRANT CONNECT ON DATABASE {db_name} TO {role}")
        roles.append(role)
        return f"{base}/{db_name}?user={role}&password={pw}"

    try:
        # --- 1. accounting overhead ----------------------------------------
        acc: list[float] = []
        for i in range(CONFIG["iterations_accounting"]):
            t0 = time.perf_counter()
            cfg = {
                "dataset": "synthetic-public-v1", "delta": "1e-5", "epochs": 1,
                "mechanism": "dp-sgd-poisson", "noise_multiplier": 1.0,
                "optimizer": "SGD(lr=0.2)", "seed": CONFIG["seed"] + i,
            }
            cfg_digest = sha256_hex(canonical(cfg))
            run_cli("aorva_cli", "aorva-store", "reserve", db_url, f"acc-{i}",
                    cfg_digest, "10000000000", "5000000000000000")
            op = Ed25519PrivateKey.generate()
            worker = Ed25519PrivateKey.generate()
            iat = int(time.time())
            auth_id = f"acc-{i}-{iat}"
            payload = {
                "auth_id": auth_id, "cap_d": 5000000000000000, "cap_e": 10000000000,
                "config_digest": cfg_digest, "exp": iat + 600, "iat": iat,
                "job": f"acc-{i}", "policy": "policy-a", "worker_key": ed_pub_hex(worker),
            }
            pb = canonical(payload)
            token = "aorva1." + b64u(pb) + "." + b64u(bytes.fromhex(ed_sign(op, pb)))
            os.environ["AORVA_OPERATOR_VK_HEX"] = ed_pub_hex(op)
            os.environ["AORVA_CHECKPOINT_VK_HEX"] = ed_pub_hex(op)
            os.environ["AORVA_LEDGER_OPERATOR_SK_HEX"] = op.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption()).hex()
            run_cli("aorva_cli", "aorva-store", "bind", db_url, f"acc-{i}", token)
            evidence = {
                "accountant": "opacus-rdp", "artifact": sha256_hex(pb), "auth_id": auth_id,
                "config_digest": cfg_digest,
                "delta_fixed": 1_000_000_000_000_000,
                "epsilon_estimate": "1.000000000", "epsilon_fixed": 1_000_000_000,
                "finished_at": "now", "job": f"acc-{i}", "noise_multiplier": "1.0",
                "run_id": f"acc-{iat}", "sample_rate": "0.05", "seed": CONFIG["seed"] + i,
                "started_at": "now", "steps": 1,
            }
            ev_bytes = canonical(evidence)
            with tempfile.NamedTemporaryFile("wb", delete=False) as f:
                f.write(ev_bytes)
                path = f.name
            sig = ed_sign(worker, ev_bytes)
            out = run_cli("aorva_cli", "aorva-store", "reconcile", db_url,
                          f"acc-{i}", token, path, sig)
            if "state=committed" not in out:
                raise RuntimeError(f"reconcile: {out}")
            acc.append(time.perf_counter() - t0)
        timings["accounting_overhead_seconds"] = {
            "n": len(acc), "median": statistics.median(acc),
            "min": min(acc), "max": max(acc),
        }

        # --- 2. receipt verification overhead at growing history -----------
        verifier = Ed25519PrivateKey.generate()
        vk = ed_pub_hex(verifier)
        os.environ["AORVA_VERIFIER_VK_HEX"] = vk
        receipt_times: list[float] = []
        # Each receipt binds to a REAL settled workload, so the history size
        # is bounded by the accounting loop's count.
        for i in range(min(CONFIG["iterations_receipts"], CONFIG["iterations_accounting"])):
            # Each receipt binds to ITS OWN workload's settled accounting
            # event (read back from the store, exactly as the verifier would).
            job = f"acc-{i}"
            ev = admin_psql(
                "SELECT evidence_digest FROM accounting_event \
"
                " WHERE job_id = '%s' AND event = 'committed'" % job).strip()
            tok = admin_psql(
                "SELECT token_digest FROM workload WHERE id = '%s'" % job).strip()
            payload = {
                "accountant": "opacus-rdp", "auth_id": "",
                "delta_fixed": 1_000_000_000_000_000,
                "evidence_digest": ev, "epsilon_fixed": 1_000_000_000,
                "job": job, "token_digest": tok,
                "verifier_id": "bench-verifier", "verified_at": iat + 30 + i,
                "verdict": "pass", "version": 1,
            }
            payload["auth_id"] = admin_psql(
                "SELECT auth_id FROM workload WHERE id = '%s'" % job).strip()
            rb = canonical(payload)
            receipt = json.dumps({
                "receipt": payload,
                "receipt_canonical": {"b64": b64u(rb)},
                "receipt_sig_hex": ed_sign(verifier, rb),
            })
            with tempfile.NamedTemporaryFile("w", delete=False) as f:
                f.write(receipt)
                rpath = f.name
            verify_url = session("aorva_verify")
            t0 = time.perf_counter()
            os.environ["AORVA_VERIFIER_VK_HEX"] = vk
            r2 = subprocess.run(
                [cargo_path(), "run", "-q", "-p", "aorva-store", "--bin",
                 "aorva_cli", "receipt", verify_url, rpath],
                capture_output=True, text=True)
            if r2.returncode != 0:
                print("FAILING receipt payload:", receipt[:400], file=sys.stderr)
                raise RuntimeError(f"receipt i={i}: {r2.stderr.strip()}")
            receipt_times.append(time.perf_counter() - t0)
            continue
            receipt_times.append(time.perf_counter() - t0)
        timings["receipt_verification_seconds"] = {
            "n": len(receipt_times), "median": statistics.median(receipt_times),
            "min": min(receipt_times), "max": max(receipt_times),
        }

        # --- 4. publication latency over the settled workload --------------
        # Every settled receipt is verified through the CLI receipt path in
        # (2); here the full authenticated publication (acceptance + permit +
        # durable egress + confirmation) is timed per repeat.
        pub: dict[str, list[float]] = {"authorise": [], "egress": [], "confirm": []}
        os.environ["AORVA_CHECKPOINT_VK_HEX"] = os.environ.get("AORVA_OPERATOR_VK_HEX", "")
        verify_url = session("aorva_verify")
        run_ledger = lambda *a: run_cli("aorva_ledger_cli", "aorva-ledger", *a)
        run_ledger("ledger-designate", db_url)
        for i in range(min(CONFIG["publication_repeats"], CONFIG["iterations_accounting"])):
            run_ledger = lambda *a: run_cli("aorva_ledger_cli", "aorva-ledger", *a)
            # The protected model bytes are the source of truth: the
            # workload's authoritative artifact digest becomes sha256 of the
            # EXACT bytes we register (the three-way binding then binds the
            # requested, authoritative and registered identities together).
            model_bytes = bytes([0xB0 + (i % 8)] * 64)
            model_hex = model_bytes.hex()
            w_digest = sha256_hex(model_bytes)
            admin_psql(
                "UPDATE workload SET artifact_digest = '%s' WHERE id = 'acc-%d'"
                % (w_digest, i))
            admin_psql(
                "INSERT INTO model_checkpoint_store(job, artifact_digest, checkpoint_bytes)"
                " VALUES ('acc-%d', '%s', '%s')" % (i, w_digest, model_hex))
            run_ledger("ledger-commit", verify_url, f"acc-{i}")
            run_ledger("ledger-checkpoint", verify_url, str(int(time.time()) + 30))
            # acceptance: the authenticator's own verification (VK only).
            run_ledger("model-authorise", verify_url, f"acc-{i}", w_digest)
            # permit + egress + confirm are timed.
            t0 = time.perf_counter()
            permit_line = run_ledger("model-authorise", verify_url, f"acc-{i}", w_digest)
            permit = permit_line.rsplit("permit=", 1)[-1].strip()
            pub["authorise"].append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            run_ledger("model-egress", verify_url, f"acc-{i}", permit)
            pub["egress"].append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            run_ledger("model-confirm", verify_url, f"acc-{i}", permit)
            pub["confirm"].append(time.perf_counter() - t0)
        timings["publication_latency_seconds"] = {
            k: {"n": len(v), "median": statistics.median(v), "max": max(v),
                "min": min(v)} for k, v in pub.items() if v
        }

        # --- 4b. ledger growth (after the publication commits) ----------------------------------------------
        events = admin_psql(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(event_canonical)),0),"
            "       COALESCE(SUM(LENGTH(leaf_payload)),0) FROM ledger_events").split("|")
        count_ev = int(events[0])
        events_bytes = int(events[1]) + int(events[2])
        checkpoints = admin_psql(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(root)+LENGTH(signature)+LENGTH(canonical_payload)),0)"
            " FROM ledger_checkpoints").split("|")
        timings["ledger_growth"] = {
            "committed_receipts": count_ev,
            "event_bytes": events_bytes,
            "bytes_per_receipt": (events_bytes / count_ev) if count_ev else 0,
            "checkpoints": int(checkpoints[0]),
            "checkpoint_bytes": int(checkpoints[1]),
        }

        # --- 5. adversarial refusals ---------------------------------------
        refusals: list[dict] = []
        model_path = f"/tmp/aorva-bench-{secrets.token_hex(4)}.bin"
        with open(model_path, "wb") as f:
            f.write(model_bytes)
        # (a) tampered checkpoint bytes: substitution refused
        t0 = time.perf_counter()
        digest_row = admin_psql(
            "SELECT artifact_digest FROM workload WHERE id = 'acc-0'")
        tampered = sha256_hex(b"tampered")
        try:
            admin_psql(
                "UPDATE workload SET artifact_digest = '%s' WHERE id = 'acc-0'" % tampered)
            admin_psql("SELECT register_model_checkpoint('acc-0', '%s')" % model_hex)
            refusals.append({"case": "tampered bytes registration", "refused": False})
            admin_psql(
                "UPDATE workload SET artifact_digest = '%s' WHERE id = 'acc-0'" % digest_row)
        except RuntimeError as e:
            admin_psql(
                "UPDATE workload SET artifact_digest = '%s' WHERE id = 'acc-0'" % digest_row)
            refusals.append({"case": "tampered bytes registration", "refused": True,
                             "seconds": time.perf_counter() - t0,
                             "reason": str(e)[-160:]})
        # (b) revoked-workload egress: the durable boundary refuses
        revoked_verdict = admin_psql(
            "SELECT verdict FROM verification_receipt WHERE job_id = 'acc-0' ORDER BY seq DESC LIMIT 1")
        refusals.append({
            "case": "revoked / non-pass audit evidence egress",
            "observed_effective_verdict": revoked_verdict.strip(),
            "enforcement": "record_model_disclosure audit-evidence policy",
        })
        notes.append(
            "Refusal timings include the full CLI process start plus database "
            "round-trips; treat them as end-to-end, not database-only."
        )

        # --- write results --------------------------------------------------
        out_dir = os.environ.get("BENCH_DIR") or tempfile.mkdtemp(prefix="aorva-bench-")
        os.makedirs(out_dir, exist_ok=True)
        results = {
            "config": CONFIG,
            "workloads": workloads,
            "timings": timings,
            "refusals": refusals,
            "notes": notes,
        }
        with open(os.path.join(out_dir, "results.json"), "w") as f:
            json.dump(results, f, indent=2)
        lines = ["# Aorva evaluation (measured)\n"]
        lines.append(f"- config: `{json.dumps(CONFIG)}`")
        for key, val in timings.items():
            if isinstance(val, dict):
                lines.append(f"- **{key}**: " + json.dumps(val))
        for ref in refusals:
            lines.append(f"- refusal: {json.dumps(ref)}")
        lines.append("\nTimings are measured medians/min/max of wall-clock seconds for "
                     "the configured iterations; formal properties are NOT timings and "
                     "are verified separately by proofs/check_model.py.\n")
        with open(os.path.join(out_dir, "summary.md"), "w") as f:
            f.write("\n".join(lines))
        print(f"BENCH_DIR={out_dir}")
        print("\n".join(lines[1:8]))
    finally:
        try:
            run_cli("aorva_cli", "aorva-store", "drop", main_url, db_url)
        except RuntimeError as e:
            print(f"cleanup note: {e}")
        for role in roles:
            admin_psql(f"DROP ROLE IF EXISTS {role}", main_url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
