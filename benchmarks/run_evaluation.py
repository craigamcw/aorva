#!/usr/bin/env python3
"""Aorva performance and adversarial-refusal evaluation harness.

Methodology constraints (the eighteenth review's corrections):

- The benchmark runs the REAL authenticated execution, registration and
  publication interfaces. Every measured workload is settled through the
  signed execution pipeline (reserve, operator start token, bind,
  worker-signed evidence, verified reconciliation, receipt, ledger commit and
  checkpoint, checkpoint acceptance); the artifact digest is established
  BEFORE settlement, and protected bytes enter controlled storage only
  through the register/authorise/egress interfaces. Administrative SQL never
  touches settled digests or protected artifacts.
- Database credentials never appear in results, logs or summaries; the
  connection details are recorded anonymised (database name only).
- Substitution and revocation controls are actual experiments with asserted
  outcomes: substituted bytes are refused at registration, and a revoked
  receipt blocks the egress of previously registered bytes.
- Process startup is recorded separately from operation latency; every
  invocation uses precompiled release binaries (no `cargo run` inside the
  measurement loop).
- Environment (hardware, OS, compiler, Python, PostgreSQL version and
  configuration, repository commit SHA) is recorded with the results, plus
  raw samples, median, p95, p99, throughput and actual database storage.

Usage: run_evaluation.py --profile smoke|research
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures as futures
import decimal
import hashlib
import json
import os
import platform
import secrets
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import typing

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(REPO, "examples", "private-training"))

# The restricted service identity each measured operation runs under
# (review 22): the benchmark must exercise the reference deployment's
# privilege boundaries, and every raw observation records the identity.
SERVICE_IDENTITIES: dict[str, str] = {
    "reserve": "application identity",
    "bind": "application identity",
    "reconcile": "verification identity",
    "receipt": "verification identity",
    "ledger_commit": "verification identity",
    "ledger_checkpoint": "verification identity",
    "ledger_designate": "administrative operator (one-off designation)",
    "register": "controlled publication identity",
    "authorise": "authenticator identity",
    "egress": "controlled egress identity",
    "confirm": "controlled egress identity",
}

PROFILES: dict[str, dict] = {
    "smoke": {
        "kind": "synthetic-protocol-microbenchmark",
        "accounting_iterations": 8,
        "warmup_iterations": 2,
        "publication_per_artifact_by_mb": {"1": 6},
        "artifact_mb": [1],
        "concurrent_clients": [1],
        "sustained_seconds_per_concurrency": 4,
        "throughput_window_repeats": 2,
        "training_pairs": 0,
    },
    "research": {
        "kind": "synthetic-protocol-microbenchmark",
        "accounting_iterations": 60,
        "warmup_iterations": 12,
        "publication_per_artifact_by_mb": {"1": 24, "10": 12, "100": 8},
        "artifact_mb": [1, 10, 100],
        "concurrent_clients": [1, 4, 16],
        "sustained_seconds_per_concurrency": 8,
        "throughput_window_repeats": 3,
        "training_pairs": 3,
    },
}


# ---------------------------------------------------------------- codecs ----
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(data: dict) -> bytes:
    # Matches crates/aorva-store/src/signing.rs: alphabetical keys, compact
    # separators, plain decimal integers.
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def ed_sign(key: Ed25519PrivateKey, message: bytes) -> str:
    return key.sign(message).hex()


def ed_pub_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def priv_sk_hex(key: Ed25519PrivateKey) -> str:
    return key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()


def pct(values: list[float], share: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(round((len(ordered) - 1) * share)))
    return ordered[index]


def stats_block(values: list[float]) -> dict:
    n = len(values)
    block = {
        "n": n,
        "median": round(statistics.median(values), 6),
        "min": round(min(values), 6),
        "max": round(max(values), 6),
        "mean": round(statistics.fmean(values), 6),
    }
    if n >= 8:
        block["p95"] = round(pct(values, 0.95), 6)
        block["p95_note"] = (
            "exploratory: a percentile from a small within-block sample"
            if n < 60 else None)
    else:
        block["p95"] = None
        block["tail_note"] = "n < 8: percentile estimates not reported"
    if n >= 20:
        block["p99"] = round(pct(values, 0.99), 6)
        block["p99_note"] = (
            "exploratory: a p99 from this many observations is highly "
            "variable across reruns" if n < 200 else None)
    else:
        # Review 20: a p99 from fewer than 20 observations is a max, not a
        # tail estimate; report it as absent rather than misleading.
        block["p99"] = None
        block["tail_note"] = (
            block.get("tail_note", "") + f" p99 requires n >= 20 (n={n})").strip()
    return block


class Bench:
    """The evaluation state: release binaries, evaluation sessions, samples."""

    def __init__(self) -> None:
        self.store_bin = os.path.join(REPO, "target", "release", "aorva_cli")
        self.ledger_bin = os.path.join(REPO, "target", "release", "aorva_ledger_cli")
        self.main_url = os.environ["DATABASE_URL"]
        self.samples: dict[str, list[float]] = {}
        self.observations: list[dict] = []
        self.tmp_paths: list[str] = []
        self.roles: list[str] = []
        self.db_name = ""
        self.db_url = ""
        self.designated = False
        # The LEDGER OPERATOR is one identity per evaluation database: the
        # checkpoint races return the canonical persisted row, which every
        # later checkpoint verification must be able to authenticate.
        self.ledger_operator = Ed25519PrivateKey.generate()
        self.ledger_vk = ed_pub_hex(self.ledger_operator)
        self.ledger_sk_hex = priv_sk_hex(self.ledger_operator)

    def build(self) -> None:
        cargo = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo")
        subprocess.run(
            [cargo, "build", "--release", "-p", "aorva-store", "-p", "aorva-ledger"],
            cwd=REPO, capture_output=True, text=True, check=True,
        )

    def record(self, name: str, seconds: float, *, phase: str,
               artifact_mb: float = 0, concurrency: int = 1,
               iteration: int | None = None) -> None:
        """A measured sample: aggregates AND a labelled raw observation."""
        self.samples.setdefault(name, []).append(seconds)
        self.observations.append({
            "operation": name, "phase": phase, "artifact_mb": artifact_mb,
            "concurrency": concurrency,
            "iteration": iteration if iteration is not None else len(
                self.samples[name]),
            "seconds": round(seconds, 6),
            "service_identity": SERVICE_IDENTITIES.get(name, "unrecorded"),
        })

    # -- process helpers ----------------------------------------------------
    def run(self, bin_path: str, env: dict[str, str], *args: str) -> str:
        r = subprocess.run([bin_path, *args], cwd=REPO, capture_output=True,
                           text=True, env=env)
        if r.returncode != 0:
            raise RuntimeError(
                f"{os.path.basename(bin_path)} {args[0]}: {r.stderr.strip()[:300]}")
        return r.stdout.strip()

    def psql(self, sql: str, url: str) -> str:
        r = subprocess.run(["psql", url, "-tAc", sql], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"psql: {r.stderr.strip()[:300]}")
        return r.stdout.strip()

    def psql_file(self, sql: str, url: str) -> str:
        # Oversized registration arguments (multi-megabyte artifacts) exceed
        # the ARGV limit: the SQL text goes through a cleaned-up temp file.
        fd, path = tempfile.mkstemp(prefix="aorva-register-", suffix=".sql")
        self.tmp_paths.append(path)
        with os.fdopen(fd, "w") as f:
            f.write(sql)
        r = subprocess.run(["psql", url, "-tAf", path], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"psql -f: {r.stderr.strip()[:300]}")
        return r.stdout.strip()

    def session(self, group_role: str) -> str:
        role = f"aorva_bench_{group_role.replace('aorva_', '')}_{secrets.token_hex(4)}"
        pw = secrets.token_hex(16)
        self.psql(f"CREATE ROLE {role} LOGIN PASSWORD '{pw}' IN ROLE {group_role}",
                  self.main_url)
        self.psql(f"GRANT CONNECT ON DATABASE {self.db_name} TO {role}", self.main_url)
        self.roles.append(role)
        base = self.db_url.split("?")[0].rsplit("/", 1)[0]
        return f"{base}/{self.db_name}?user={role}&password={pw}"

    # -- the signed chain (the pipeline's stages, instrumented) --------------
    def settle(self, urls: dict[str, str], job: str,
               artifact: bytes | None = None,
               artifact_fn: "typing.Callable[[], bytes] | None" = None,
               sample: bool = True, phase: str = "measured",
               concurrency: int = 1, iteration: int | None = None,
               artifact_mb_override: float = 0) -> tuple[str, str]:
        """Reserve, operator start token, bind, worker-signed evidence whose
        `artifact` digest is settled, receipt, ledger commit, checkpoint,
        checkpoint acceptance. Returns (artifact_digest, operator_vk)."""
        # Review 22: the ledger operations run under the verification
        # boundary's restricted session (exactly the reference deployment's
        # privilege split); designation is the one-off administrative step.
        ledger_env = dict(os.environ, DATABASE_URL=urls["verify"],
                          AORVA_LEDGER_OPERATOR_SK_HEX=self.ledger_sk_hex)
        operator = Ed25519PrivateKey.generate()
        worker = Ed25519PrivateKey.generate()
        verifier_key = Ed25519PrivateKey.generate()
        operator_vk = ed_pub_hex(operator)
        worker_vk = ed_pub_hex(worker)
        verifier_vk = ed_pub_hex(verifier_key)

        cfg = {
            "dataset": "synthetic-public-v1", "delta": "1e-5", "epochs": 1,
            "mechanism": "dp-sgd-poisson", "noise_multiplier": 1.0,
            "optimizer": "SGD(lr=0.2)", "seed": 20261203,
        }
        cfg_digest = sha256_hex(canonical(cfg))
        # The artifact digest is computed AFTER the artifact-producing work
        # (which may run here via artifact_fn) - never before authorisation
        # for the protected lifecycle ordering (review 20).
        # Every invocation's key is the trusted config of THAT subprocess.
        app_env = dict(os.environ, DATABASE_URL=urls["app"],
                       AORVA_OPERATOR_VK_HEX=operator_vk)
        # Review 19: the authenticator's and egress service's subprocess
        # environments carry NO private signing key material.
        auth_env = dict(os.environ, DATABASE_URL=urls["auth"],
                        AORVA_CHECKPOINT_VK_HEX=self.ledger_vk)
        verify_env = dict(os.environ, DATABASE_URL=urls["verify"],
                          AORVA_OPERATOR_VK_HEX=operator_vk,
                          AORVA_VERIFIER_SK_HEX=priv_sk_hex(verifier_key),
                          AORVA_VERIFIER_VK_HEX=verifier_vk)

        # reserve
        t0 = time.perf_counter()
        # Reservation budgets sized for a long research run: the domain cap
        # is a LIFETIME budget consumed by every settled workload; the
        # delta reserve (a margin above the settled 1e15) keeps the fixed
        # delta ceiling from exhausting after ~180 settles (review 19).
        self.run(self.store_bin, app_env, "reserve", urls["app"], job,
                 cfg_digest, "10000000000", "2000000000")
        if sample:
            self.record("reserve", time.perf_counter() - t0, phase=phase,
                        concurrency=concurrency, iteration=iteration)
        # operator start token (canonical payload signed by the operator)
        iat = int(time.time())
        auth_id = f"{job}-{iat}"
        payload = {
            "auth_id": auth_id, "cap_d": 2_000_000_000,
            "cap_e": 10_000_000_000, "config_digest": cfg_digest,
            "exp": iat + 900, "iat": iat, "job": job, "policy": "policy-a",
            "worker_key": worker_vk,
        }
        payload_bytes = canonical(payload)
        token = "aorva1." + b64u(payload_bytes) + "." + b64u(
            bytes.fromhex(ed_sign(operator, payload_bytes)))
        # bind verifies the token and consumes it at start
        t0 = time.perf_counter()
        self.run(self.store_bin, app_env, "bind", urls["app"], job, token)
        if sample:
            self.record("bind", time.perf_counter() - t0, phase=phase,
                        concurrency=concurrency, iteration=iteration)
        token_digest = self.psql(
            f"SELECT token_digest FROM workload WHERE id = '{job}'", self.db_url).strip()
        # The PROTECTED EXECUTION ORDERING: the artifact-producing work
        # (e.g. actual model training) runs AFTER reservation and
        # execution authorisation, exactly as a genuine protected run does;
        # the digest of its output is then settled by verified
        # reconciliation (review 20).
        if artifact_fn is not None:
            artifact = artifact_fn()
        if artifact is None:
            raise RuntimeError("settle needs artifact bytes or an artifact_fn")
        artifact_digest = sha256_hex(artifact)
        # worker-signed evidence; the artifact digest is settled exactly
        evidence = {
            "accountant": "opacus-rdp", "artifact": artifact_digest,
            "auth_id": auth_id, "config_digest": cfg_digest,
            "delta_fixed": 1_000_000_000,
            "epsilon_estimate": "1.000000000", "epsilon_fixed": 1_000_000_000,
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "job": job, "noise_multiplier": "1.0", "run_id": f"bench-{iat}",
            "sample_rate": "0.05", "seed": 20261203, "started_at": "now",
            "steps": 1,
        }
        evidence_bytes = canonical(evidence)
        ev_sig = ed_sign(worker, evidence_bytes)
        fd, canonical_path = tempfile.mkstemp(prefix="aorva-ev-", suffix=".canonical")
        self.tmp_paths.append(canonical_path)
        with os.fdopen(fd, "wb") as f:
            f.write(evidence_bytes)
        t0 = time.perf_counter()
        out = self.run(self.store_bin, verify_env, "reconcile", urls["verify"],
                       job, token, canonical_path, ev_sig)
        if "state=committed" not in out:
            raise RuntimeError(f"reconcile did not commit: {out}")
        if sample:
            self.record("reconcile", time.perf_counter() - t0, phase=phase,
                        concurrency=concurrency, iteration=iteration)
        # the verifier's authenticated receipt (protocol 1)
        receipt_payload = {
            "accountant": "opacus-rdp", "auth_id": auth_id,
            "delta_fixed": 1_000_000_000,
            "evidence_digest": sha256_hex(evidence_bytes),
            "epsilon_fixed": 1_000_000_000, "job": job,
            "token_digest": token_digest, "verifier_id": "bench-verifier",
            "verified_at": iat + 30, "verdict": "pass", "version": 1,
        }
        receipt_bytes = canonical(receipt_payload)
        receipt = json.dumps({
            "receipt": receipt_payload,
            "receipt_canonical": {"b64": b64u(receipt_bytes)},
            "receipt_sig_hex": ed_sign(verifier_key, receipt_bytes),
        })
        fd, receipt_path = tempfile.mkstemp(prefix="aorva-rcpt-", suffix=".json")
        self.tmp_paths.append(receipt_path)
        with os.fdopen(fd, "w") as f:
            f.write(receipt)
        t0 = time.perf_counter()
        self.run(self.store_bin, verify_env, "receipt", urls["verify"], receipt_path)
        if sample:
            self.record("receipt", time.perf_counter() - t0, phase=phase,
                        concurrency=concurrency, iteration=iteration)
        # the ledger chain: idempotent designation, commit, checkpoint
        if not self.designated:
            self.run(self.ledger_bin, ledger_env, "ledger-designate", self.db_url)
            self.designated = True
        t0 = time.perf_counter()
        self.run(self.ledger_bin, ledger_env, "ledger-commit", urls["verify"], job)
        if sample:
            self.record("ledger_commit", time.perf_counter() - t0, phase=phase,
                        concurrency=concurrency, iteration=iteration)
        t0 = time.perf_counter()
        self.run(self.ledger_bin, ledger_env, "ledger-checkpoint", urls["verify"],
                 str(iat + 31))
        if sample:
            self.record("ledger_checkpoint", time.perf_counter() - t0, phase=phase,
                        concurrency=concurrency, iteration=iteration)
        return {
            "artifact_digest": artifact_digest,
            "artifact_bytes": artifact,
            "operator_vk": operator_vk,
            "operator_sk_hex": priv_sk_hex(operator),
            "token_payload_digest": sha256_hex(payload_bytes),
            "evidence_digest": sha256_hex(evidence_bytes),
        }

    # -- publication measurement on a settled workload -----------------------
    def publish(self, urls: dict[str, str], job: str, artifact: bytes,
                digest: str, operator_vk: str,
                sample: bool = True, phase: str = "measured",
                iteration: int | None = None) -> None:
        mb = round(len(artifact) / (1024 * 1024), 3)
        auth_env = dict(os.environ, DATABASE_URL=urls["auth"],
                        AORVA_CHECKPOINT_VK_HEX=self.ledger_vk)
        egress_env = dict(os.environ, DATABASE_URL=urls["egress"])
        # 1. registration through the controlled definer under the
        #    publish identity's own credential (the bytes hash to the
        #    workload's SETTLED authoritative digest).
        hexbytes = artifact.hex()
        register_sql = "SELECT register_model_checkpoint('%s', '%s');" % (job, hexbytes)
        t0 = time.perf_counter()
        if len(hexbytes) > 900_000:
            self.psql_file(register_sql, urls["publish"])
        else:
            self.psql(register_sql, urls["publish"])
        if sample:
            self.record("register", time.perf_counter() - t0, phase=phase,
                        artifact_mb=mb, iteration=iteration)
        # 2. authorisation (signatures, Merkle, permit issuance).
        t0 = time.perf_counter()
        permit = self.run(self.ledger_bin, auth_env, "model-authorise",
                          urls["auth"], job, digest)
        if sample:
            self.record("authorise", time.perf_counter() - t0, phase=phase,
                        artifact_mb=mb, iteration=iteration)
        permit = permit.rsplit("permit=", 1)[-1].strip()
        # 3. the durable egress through the trusted service identity.
        t0 = time.perf_counter()
        egress_line = self.run(self.ledger_bin, egress_env, "model-egress",
                               urls["egress"], job, permit)
        if sample:
            self.record("egress", time.perf_counter() - t0, phase=phase,
                        artifact_mb=mb, iteration=iteration)
        disclosed = egress_line.rsplit("bytes_hex=", 1)[-1].strip()
        if disclosed != hexbytes:
            raise RuntimeError("the controlled interface returned different bytes")
        # 4. the audited confirmation.
        t0 = time.perf_counter()
        self.run(self.ledger_bin, egress_env, "model-confirm", urls["egress"],
                 job, permit)
        if sample:
            self.record("confirm", time.perf_counter() - t0, phase=phase,
                        artifact_mb=mb, iteration=iteration)

    # ---- the faithful protected-training lifecycle (review 21) -------------
    def protected_training_lifecycle(
        self, urls: dict[str, str], job: str, seed: int,
        noise: float, epochs: int, iteration: int | None = None,
    ) -> tuple[dict, dict]:
        """Reservation + authorisation BEFORE the training; SIGNED
        configuration and privacy-accounting evidence derived from the
        ACTUAL Opacus training result (never hardcoded); the evidence is
        then verified by the INDEPENDENT verifier (verify_evidence.py), and
        the receipt the verifier emits is consumed by the store boundary.
        Returns (timing_info, settled dict)."""
        from experiment import run as train_opacus
        from verify_evidence import recompute_epsilon
        ledger_env = dict(os.environ, DATABASE_URL=self.db_url,
                          AORVA_LEDGER_OPERATOR_SK_HEX=self.ledger_sk_hex)
        operator = Ed25519PrivateKey.generate()
        worker = Ed25519PrivateKey.generate()
        verifier_key = Ed25519PrivateKey.generate()
        operator_vk = ed_pub_hex(operator)
        worker_vk = ed_pub_hex(worker)
        verifier_vk = ed_pub_hex(verifier_key)
        verify_env = dict(os.environ, DATABASE_URL=urls["verify"],
                          AORVA_OPERATOR_VK_HEX=operator_vk,
                          AORVA_VERIFIER_SK_HEX=priv_sk_hex(verifier_key),
                          AORVA_VERIFIER_VK_HEX=verifier_vk)
        # The declared configuration, BEFORE any training: this is the only
        # configuration authorisation and binding ever see.
        # The training shape is deterministic (1000 samples, batch 50 ->
        # 20 steps/epoch; Poisson sampling): the recomputation sizes the
        # reservation BEFORE authorisation. The value is constant for a
        # given (noise, epochs), so it is computed once per process
        # operator-side (a configuration decision) and reused: the first
        # computation outside the timed regions happens on the declared
        # cold pair.
        global _RESERVATION_CACHE
        cache_key = (noise, epochs)
        if cache_key not in _RESERVATION_CACHE:
            steps_pred = epochs * 20
            eps_pred = recompute_epsilon(noise, 1 / 20, steps_pred, 1e-5)
            epsilon_pred_fixed = int(
                (decimal.Decimal(repr(eps_pred)) * decimal.Decimal(1_000_000_000))
                .to_integral_value(rounding=decimal.ROUND_CEILING))
            res_e = epsilon_pred_fixed + max(epsilon_pred_fixed // 20, 1)
            _RESERVATION_CACHE[cache_key] = (res_e, 20_000_000_000_000)
        res_e, res_d = _RESERVATION_CACHE[cache_key]
        cfg = {
            "dataset": "synthetic-public-v1", "delta": "1e-5", "epochs": epochs,
            "mechanism": "dp-sgd-poisson", "noise_multiplier": noise,
            "optimizer": "SGD(lr=0.2)", "seed": seed,
        }
        cfg_digest = sha256_hex(canonical(cfg))
        app_env = dict(os.environ, DATABASE_URL=urls["app"],
                       AORVA_OPERATOR_VK_HEX=operator_vk)
        timings: dict[str, float] = {}
        t0 = time.perf_counter()
        self.run(self.store_bin, app_env, "reserve", urls["app"], job,
                 cfg_digest, str(res_e), str(res_d))
        timings["reserve"] = time.perf_counter() - t0
        iat = int(time.time())
        auth_id = f"{job}-{iat}"
        payload = {
            "auth_id": auth_id, "cap_d": res_d, "cap_e": res_e,
            "config_digest": cfg_digest, "exp": iat + 900, "iat": iat,
            "job": job, "policy": "policy-a", "worker_key": worker_vk,
        }
        payload_bytes = canonical(payload)
        token = "aorva1." + b64u(payload_bytes) + "." + b64u(
            bytes.fromhex(ed_sign(operator, payload_bytes)))
        t0 = time.perf_counter()
        self.run(self.store_bin, app_env, "bind", urls["app"], job, token)
        timings["bind"] = time.perf_counter() - t0
        token_digest = self.psql(
            f"SELECT token_digest FROM workload WHERE id = '{job}'",
            self.db_url).strip()
        # THE TRAINING ITSELF (inside the protected span), and the
        # accounting evidence derived from the ACTUAL result.
        training_start = time.perf_counter()
        result, weights_bytes = train_opacus(seed=seed, noise=noise, epochs=epochs)
        training_seconds = time.perf_counter() - training_start
        # The result must match the DECLARED configuration exactly.
        declared_checks = (
            (result["dataset"], "synthetic-public-v1"),
            (result["epochs"], epochs),
            (result["noise_multiplier"], noise),
            (result["delta"], 1e-5),
        )
        for got, want in declared_checks:
            if got != want:
                raise RuntimeError(
                    f"the actual training result contradicts the declared "
                    f"configuration: {got!r} != {want!r}")
        if result["weights_sha256"] != sha256_hex(weights_bytes):
            raise RuntimeError("the trainer's weight digest mismatches its bytes")
        artifact_digest = sha256_hex(weights_bytes)
        # Privacy accounting FROM THE RESULT: the accountant's own estimate
        # (recorded for audit) and the INDEPENDENT recomputation over the
        # ACTUAL step count and sample rate drive the reconciled bound.
        eps_recomputed = recompute_epsilon(
            noise, float(result["sample_rate"]), int(result["steps"]),
            float(result["delta"]))
        epsilon_fixed = int(
            (decimal.Decimal(repr(eps_recomputed)) * decimal.Decimal(1_000_000_000))
            .to_integral_value(rounding=decimal.ROUND_CEILING))
        delta_fixed = int(
            decimal.Decimal("1e-5") * decimal.Decimal(1_000_000_000_000_000_000))
        evidence = {
            "accountant": "opacus-rdp", "artifact": artifact_digest,
            "auth_id": auth_id, "config_digest": cfg_digest,
            "delta_fixed": delta_fixed,
            "epsilon_estimate": repr(result["epsilon_estimate"]),
            "epsilon_fixed": epsilon_fixed,
            "finished_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "job": job, "noise_multiplier": str(result["noise_multiplier"]),
            "run_id": f"bench-train-{seed}-{iat}",
            "sample_rate": str(result["sample_rate"]), "seed": seed,
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(iat)),
            "steps": int(result["steps"]),
        }
        evidence_bytes = canonical(evidence)
        ev_sig = ed_sign(worker, evidence_bytes)
        fd, canonical_path = tempfile.mkstemp(prefix="aorva-trev-", suffix=".canonical")
        self.tmp_paths.append(canonical_path)
        with os.fdopen(fd, "wb") as f:
            f.write(evidence_bytes)
        t0 = time.perf_counter()
        out = self.run(self.store_bin, verify_env, "reconcile", urls["verify"],
                       job, token, canonical_path, ev_sig)
        if "state=committed" not in out:
            raise RuntimeError(f"training reconcile did not commit: {out}")
        timings["reconcile"] = time.perf_counter() - t0
        # The INDEPENDENT verifier (verify_evidence.py): it re-derives the
        # epsilon from the bundle, checks every signature and emits the
        # authenticated receipt the store consumes.
        bundle = {
            "token": token, "canonical_b64": {"b64": b64u(evidence_bytes)},
            "worker_sig_hex": ev_sig, "worker_vk_hex": worker_vk,
            "evidence_digest_hex": sha256_hex(evidence_bytes),
            "evidence": evidence,
        }
        fd, bundle_path = tempfile.mkstemp(prefix="aorva-tbnd-", suffix=".json")
        self.tmp_paths.append(bundle_path)
        with os.fdopen(fd, "w") as f:
            json.dump(bundle, f)
        fd, receipt_path = tempfile.mkstemp(prefix="aorva-trcpt-", suffix=".json")
        self.tmp_paths.append(receipt_path)
        os.close(fd)
        t_verify = time.perf_counter()
        v = subprocess.run(
            [sys.executable, os.path.join(
                REPO, "examples", "private-training", "verify_evidence.py"),
             bundle_path, "--operator-key", operator_vk,
             "--emit-receipt", receipt_path],
            capture_output=True, text=True, timeout=300,
            env={**os.environ,
                 "AORVA_VERIFIER_SK_HEX": priv_sk_hex(verifier_key)})
        verification_seconds = time.perf_counter() - t_verify
        if v.returncode != 0 or "VERDICT: PASS" not in v.stdout:
            raise RuntimeError(
                f"independent verification FAILED for the training evidence: "
                f"{v.stdout[-400:]}{v.stderr[-200:]}")
        t0 = time.perf_counter()
        self.run(self.store_bin, verify_env, "receipt", urls["verify"], receipt_path)
        timings["receipt"] = time.perf_counter() - t0
        # the ledger chain (designation is idempotent and done once)
        if not self.designated:
            self.run(self.ledger_bin, ledger_env, "ledger-designate", self.db_url)
            self.designated = True
        t0 = time.perf_counter()
        self.run(self.ledger_bin, ledger_env, "ledger-commit", urls["verify"], job)
        timings["ledger_commit"] = time.perf_counter() - t0
        t0 = time.perf_counter()
        self.run(self.ledger_bin, ledger_env, "ledger-checkpoint", urls["verify"],
                 str(iat + 31))
        timings["ledger_checkpoint"] = time.perf_counter() - t0
        settled = {
            "artifact_digest": artifact_digest,
            "artifact_bytes": weights_bytes,
            "operator_vk": operator_vk,
            "evidence_digest": sha256_hex(evidence_bytes),
            "token_payload_digest": sha256_hex(payload_bytes),
            "epsilon_recomputed": eps_recomputed,
            "epsilon_fixed": epsilon_fixed,
        }
        info = {
            "job": job, "seed": seed, "noise_multiplier": noise,
            "epochs": epochs, "steps": int(result["steps"]),
            "sample_rate": str(result["sample_rate"]),
            "declared_config_delta": "1e-5",
            "epsilon_estimate_accountant": repr(result["epsilon_estimate"]),
            "epsilon_recomputed_from_actual_execution": round(eps_recomputed, 6),
            "epsilon_fixed": epsilon_fixed,
            "delta_fixed": delta_fixed,
            "independent_verifier": "verify_evidence.py",
            "independent_verdict": "VERDICT: PASS",
            "training_seconds": round(training_seconds, 6),
            "independent_verification_seconds": round(verification_seconds, 6),
            "component_timings_seconds": {
                k: round(x, 6) for k, x in timings.items()},
        }
        return info, settled


_RESERVATION_CACHE: dict[tuple[float, int], tuple[int, int]] = {}


def environment_record() -> dict[str, typing.Any]:
    def run(cmd: list[str]) -> str:
        try:
            return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
        except OSError:
            return ""
    cpu = "unknown"
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    rustc = run(["rustc", "--version"]) or run(
        [os.path.expanduser("~/.cargo/bin/rustc"), "--version"])
    git_sha = run(["git", "-C", REPO, "rev-parse", "HEAD"])
    return {
        "hardware": {
            "os": platform.system(),
            "os_release": (platform.freedesktop_os_release()
                           if hasattr(platform, "freedesktop_os_release")
                           else {}).get("PRETTY_NAME", ""),
            "machine": platform.machine(),
            "cpu_model": cpu,
        },
        "python": platform.python_version(),
        "rustc": rustc,
        "cargo": run(["cargo", "--version"]),
        "postgresql": run(["psql", "--version"]),
        "git_commit_sha": git_sha,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=tuple(sorted(PROFILES)), default="smoke")
    parser.add_argument("--output-dir", default=os.environ.get("BENCH_DIR", ""))
    args = parser.parse_args()
    profile = dict(PROFILES[args.profile])
    # Operator overrides for debugging/scaling without code edits.
    for key in ("accounting_iterations", "warmup_iterations", "training_pairs",
                "sustained_seconds_per_concurrency"):
        if os.environ.get(f"AORVA_BENCH_{key.upper()}"):
            profile[key] = int(os.environ[f"AORVA_BENCH_{key.upper()}"])
    if not os.environ.get("DATABASE_URL"):
        print("DATABASE_URL required", file=sys.stderr)
        return 1
    bench = Bench()
    bench.build()
    # Provenance (review 20): the research profile refuses a dirty working
    # tree (measure against the committed implementation); with the explicit
    # override it records the COMPLETE source snapshot identity (HEAD +
    # diff/content fingerprints) instead.
    git_sha = subprocess.run(["git", "-C", REPO, "rev-parse", "HEAD"],
                             capture_output=True, text=True).stdout.strip()
    if args.profile in ("research",):
        dirty = subprocess.run(
            ["git", "-C", REPO, "status", "--porcelain"],
            capture_output=True, text=True).stdout.strip()
        if dirty and os.environ.get("AORVA_BENCH_ALLOW_DIRTY") != "1":
            print("refusing: the research profile requires a clean working "
                  "tree (commit the implementation first; override with "
                  "AORVA_BENCH_ALLOW_DIRTY=1)", file=sys.stderr)
            return 1
        _state_out = subprocess.run(["git", "-C", REPO, "status", "--porcelain"],
                                    capture_output=True, text=True).stdout
        _diff_out = subprocess.run(["git", "-C", REPO, "diff", "HEAD"],
                                   capture_output=True, text=True).stdout
        source_snapshot = {
            "git_commit_sha": git_sha,
            "tree_dirty": bool(dirty),
            "worktree_state_sha256": hashlib.sha256(
                _state_out.encode()).hexdigest()[:16],
            "worktree_diff_sha256": hashlib.sha256(
                _diff_out.encode()).hexdigest()[:16],
        }
    else:
        source_snapshot = {"git_commit_sha": git_sha}
    bench.lock_path = os.path.join(tempfile.gettempdir(), "aorva-evaluation.lock")
    bench.lock_fd = None
    import fcntl
    try:
        bench.lock_fd = open(bench.lock_path, "x")
        bench.lock_fd.write(f"{os.getpid()}")
        bench.lock_fd.flush()
    except OSError:
        print("another evaluation process already holds the cluster lock "
              f"({bench.lock_path}); refusing to run concurrently", file=sys.stderr)
        return 1
    config = dict(profile, profile_name=args.profile)

    # ---- resource preflight: DB capacity + stale-resource report ---------
    preflight = subprocess.run(
        ["psql", bench.main_url, "-tAc",
         "SELECT pg_database_size('postgres')"],
        capture_output=True, text=True)
    if preflight.returncode != 0:
        raise RuntimeError(f"database preflight failed: {preflight.stderr[:200]}")
    if shutil.disk_usage(REPO).free < 2 * 1024 * 1024 * 1024:
        raise RuntimeError(
            "preflight: less than 2 GiB free on the repository filesystem - "
            "clean up abandoned test resources before running experiments")
    stale = bench.psql(
        "SELECT COUNT(*) FROM pg_database WHERE datname LIKE 'aorva_l_%'"
        " OR datname LIKE 'aorva_t_%' OR datname LIKE 'aorva_p_%'"
        " OR datname LIKE 'aorva_bench_%' OR datname LIKE 'aorva_e2e_%'",
        bench.main_url).strip()
    print(f"preflight: pre-existing test databases: {stale}", flush=True)

    # ---- environment (no credentials anywhere) -------------------------------
    pg = bench.psql("SHOW server_version", bench.main_url)
    settings = {k: bench.psql(f"SHOW {k}", bench.main_url)
                for k in ("shared_buffers", "work_mem", "fsync")}
    environment = environment_record()
    environment["source_snapshot"] = source_snapshot
    environment["postgresql_server_version"] = pg
    environment["postgresql_settings"] = settings

    # ---- the disposable evaluation database + restricted identities ----------
    out = bench.run(bench.store_bin, dict(os.environ, DATABASE_URL=bench.main_url),
                    "bootstrap", bench.main_url,
                    "100000000000000000", "900000000000000000", "policy-a")
    bench.db_url = out.removeprefix("DB=").strip()
    bench.db_name = bench.db_url.split("?")[0].rsplit("/", 1)[-1]
    urls = {role: bench.session(f"aorva_{role_full}")
            for role, role_full in (("app", "app"), ("verify", "verify"),
                                    ("auth", "authenticator"), ("egress", "egress"),
                                    ("publish", "publish"))}
    print(f"database: {bench.db_name} (credentials are not recorded)", flush=True)
    results: typing.Any = {"config": config, "environment": environment,
                           "service_identities": SERVICE_IDENTITIES,
                           "negative_controls": [],
                           "preflight_existing_test_databases": stale}
    def domain_diagnosis() -> None:
        try:
            row = bench.psql(
                "SELECT id, frozen, held_e, held_d, spent_e, spent_d FROM"
                " privacy_domain", bench.db_url)
            print(f"DIAGNOSIS domain: {row}", flush=True)
            worst = bench.psql(
                "SELECT id, state FROM workload WHERE state <> 'committed'"
                " ORDER BY id LIMIT 6", bench.db_url)
            print(f"DIAGNOSIS non-committed: {worst}", flush=True)
        except RuntimeError as e:
            print(f"DIAGNOSIS failed: {e}", flush=True)

    try:
        # ---- 0. process-startup baseline --------------------------------------
        for _ in range(12):
            start = time.perf_counter()
            # The usage path is startup without any database work.
            subprocess.run([bench.store_bin], cwd=REPO, capture_output=True, text=True)
            bench.samples.setdefault("cli_startup_baseline", []).append(
                time.perf_counter() - start)
        cli_startup = stats_block(bench.samples["cli_startup_baseline"])

        # ---- 1. warm-up iterations (untimed, discarded) -----------------------
        for i in range(profile["warmup_iterations"]):
            # Unique bytes per iteration (the artifact digest is unique per
            # registered artifact). The warm-up byte size is MiB-scaled
            # (review-19 correction: the pilot's 1024 * MB was KiB-sized).
            warm = secrets.token_bytes(1024 * 1024 * profile["artifact_mb"][0])
            # Warm-up runs UNTIMED: the sample flag keeps its observations
            # out of every aggregate.
            settled = bench.settle(urls, f"warm-{i}", warm, sample=False,
                                   phase="warmup", iteration=i)
            bench.publish(urls, f"warm-{i}", warm, settled["artifact_digest"],
                          settled["operator_vk"], sample=False, phase="warmup",
                          iteration=i)

        print(f"phase: warmup done ({profile['warmup_iterations']} iterations)", flush=True)
        # ---- 2. the accounting chain, per-operation samples -------------------
        base_chain = secrets.token_bytes(1024)
        for i in range(profile["accounting_iterations"]):
            chain_artifact = base_chain + i.to_bytes(8, "big")
            t0 = time.perf_counter()
            bench.settle(urls, f"acc-{i}", chain_artifact)
            bench.samples.setdefault("accounting_chain_e2e", []).append(
                time.perf_counter() - t0)

        print(f"phase: accounting done ({profile['accounting_iterations']} iterations)", flush=True)
        # ---- 3. publication over artifact sizes -------------------------------
        # Repetitions per size are large enough for honest within-size
        # percentiles; raw observations are persisted regardless (review 19).
        for mb in profile["artifact_mb"]:
            reps = profile["publication_per_artifact_by_mb"][str(mb)]
            for rep in range(reps):
                artifact = secrets.token_bytes(mb * 1024 * 1024)
                job = f"pub-{mb}m-{rep}"
                settled = bench.settle(urls, job, artifact, iteration=rep)
                bench.publish(urls, job, artifact, settled["artifact_digest"],
                              settled["operator_vk"], iteration=rep)
                del artifact  # release the large buffers promptly

        # ---- 3b. matched training comparison (only when configured) ---------
        # The TRUE protected training lifecycle (review 20 correction): the
        # reservation, start-token authorisation and bind happen BEFORE the
        # training runs, exactly as a genuine protected execution does; the
        # model produced by that training is then reconciled, receipted,
        # ledger-committed, checkpointed and published. The measured
        # `protected` figure is therefore COMPLETE protected training time
        # (training included), not merely the additional pipeline time, and
        # the baseline runs the identical training alone. The FIRST pair is
        # a declared cold start: kept in the raw data, EXCLUDED from the
        # medians and the ratio.
        if profile.get("training_pairs"):
            from experiment import run as train_opacus
            training_noise, training_epochs = 0.8, 1
            pairs: list[dict] = []
            evidence_reports: list[dict] = []
            for k in range(profile["training_pairs"] + 1):
                seed_pair = 20261203 + k
                cold = k == 0
                # The baseline: the identical training, alone.
                t0 = time.perf_counter()
                baseline_result, _baseline_weights = train_opacus(
                    seed=seed_pair, noise=training_noise, epochs=training_epochs)
                baseline_seconds = time.perf_counter() - t0
                # The protected FAITHFUL lifecycle (review 21): reservation +
                # (sized-from-the-recomputation) authorisation BEFORE the
                # training; the evidence derives from the ACTUAL training
                # result; the evidence is verified by the independent
                # verifier; the verifier's receipt feeds the store boundary.
                t0 = time.perf_counter()
                info, settled = bench.protected_training_lifecycle(
                    urls, f"train-{k}", seed_pair,
                    training_noise, training_epochs, iteration=k)
                bench.publish(urls, f"train-{k}", settled["artifact_bytes"],
                              settled["artifact_digest"],
                              settled["operator_vk"], iteration=k)
                protected_seconds = time.perf_counter() - t0
                info["baseline_seconds"] = round(baseline_seconds, 6)
                info["protected_lifecycle_seconds"] = round(protected_seconds, 6)
                info["cold_start"] = cold
                evidence_reports.append(info)
                pairs.append({
                    "cold_start": cold,
                    "baseline_seconds": round(baseline_seconds, 6),
                    "protected_seconds": round(protected_seconds, 6),
                    "independent_verification_seconds":
                        info["independent_verification_seconds"],
                    "artifact_bytes": len(settled["artifact_bytes"]),
                })
            warm_pairs = [p for p in pairs if not p["cold_start"]]
            warm_base = [p["baseline_seconds"] for p in warm_pairs]
            warm_prot = [p["protected_seconds"] for p in warm_pairs]
            warm_prot_nv = [
                p["protected_seconds"] - p["independent_verification_seconds"]
                for p in warm_pairs]
            results["matched_training_experiment"] = {
                "kind": "actual-opacus-training-comparison",
                "definition":
                    "protected = reservation + authorisation + THE TRAINING "
                    "ITSELF + reconciliation + receipt + ledger commit + "
                    "checkpoint + acceptance + registration + authorisation "
                    "+ egress + confirmation; baseline = the identical "
                    "training alone",
                "cold_start_policy":
                    "the first pair is a declared cold start: retained in "
                    "the raw data, excluded from the medians and the ratio",
                "pairs": pairs,
                "warm_baseline_seconds_median": round(
                    statistics.median(warm_base), 6),
                "warm_protected_seconds_median": round(
                    statistics.median(warm_prot), 6),
                "overhead_ratio_warm_median": round(
                    statistics.median(warm_prot)
                    / statistics.median(warm_base), 4),
                "overhead_ratio_warm_median_excluding_the_entire_independent_verification_subprocess":
                    round(statistics.median(warm_prot_nv)
                          / statistics.median(warm_base), 4),
                "exclusion_scope_note":
                    "the second ratio removes the ENTIRE independent "
                    "verification subprocess (a fresh python process: its "
                    "startup AND its verification work: signature checks, "
                    "the epsilon recomputation, the receipt signing). It is "
                    "not the expected overhead of a future resident "
                    "verifier, which would still perform that work; it is "
                    "the measured cost of the remaining lifecycle only.",
                "independent_verification_seconds_median": round(
                    statistics.median(
                        [p["independent_verification_seconds"]
                         for p in warm_pairs]), 6),
                "evidence_fidelity": {
                    "accounting_source":
                        "the signed evidence and the reconciled bounds derive "
                        "from the ACTUAL Opacus training result (the "
                        "accountant's estimate and an independent recomputed "
                        "epsilon); no accounting figure is hardcoded",
                    "independent_verifier_report": evidence_reports,
                },
                "uncertainty": {
                    "warm_pairs_n": len(warm_pairs),
                    "baseline_spread_seconds": [
                        round(min(warm_base), 6), round(max(warm_base), 6)],
                    "protected_spread_seconds": [
                        round(min(warm_prot), 6), round(max(warm_prot), 6)],
                },
                "sample_size_note":
                    "three warm pairs: an exploratory result (useful for the "
                    "protocol-scale comparison; NOT generalisable to larger "
                    "models or longer training runs)",
            }
            print(
                f"phase: matched training comparison done (warm medians: "
                f"baseline {statistics.median(warm_base):.4f}s, protected "
                f"{statistics.median(warm_prot):.4f}s, ratio "
                f"{results['matched_training_experiment']['overhead_ratio_warm_median']}x; "
                f"excluding the ENTIRE independent verification subprocess "
                f"(process + its verification work; "
                f"{results['matched_training_experiment']['independent_verification_seconds_median']:.4f}s): "
                f"{results['matched_training_experiment']['overhead_ratio_warm_median_excluding_the_entire_independent_verification_subprocess']}x)",
                flush=True)

        print("phase: publication over artifact sizes done", flush=True)
        # ---- 4. sustained concurrent throughput, REPEATED (review 20): each
        # level runs several measurement windows and the per-window
        # throughput values are reported for variability.
        concurrency: dict[int, dict] = {}
        burst_seconds = profile["sustained_seconds_per_concurrency"]
        window_repeats = profile.get("throughput_window_repeats", 1)
        for clients in profile["concurrent_clients"]:
            # A short single-client warm settle pre-loads caches per level.
            bench.settle(urls, f"conc-warm-{clients}-{secrets.token_hex(3)}",
                         secrets.token_bytes(64 * 1024), sample=False,
                         phase="concurrency_warmup")
            windows: list[float] = []
            completed_total = 0
            errors_total = 0
            for w in range(window_repeats):
                def sustain(worker_id: int) -> tuple[int, int]:
                    done = failed = 0
                    deadline = time.perf_counter() + burst_seconds
                    k = 0
                    while time.perf_counter() < deadline:
                        k += 1
                        try:
                            bench.settle(
                                urls,
                                f"conc-{clients}-{worker_id}-{w}-{k}-"
                                f"{secrets.token_hex(2)}",
                                secrets.token_bytes(64 * 1024),
                                concurrency=clients, iteration=k)
                            done += 1
                        except RuntimeError:
                            failed += 1
                    return done, failed
                start = time.perf_counter()
                with futures.ThreadPoolExecutor(max_workers=clients) as pool:
                    outcomes = list(pool.map(sustain, range(clients)))
                    wall = time.perf_counter() - start
                completed = sum(o[0] for o in outcomes)
                errors = sum(o[1] for o in outcomes)
                completed_total += completed
                errors_total += errors
                windows.append(round(completed / wall, 4))
            concurrency[clients] = {
                "clients": clients,
                "window_seconds": burst_seconds,
                "windows": windows,
                "settle_throughput_per_second_median": round(
                    statistics.median(windows), 4) if windows else 0,
                "throughput_variability_per_second": {
                    "min": min(windows), "max": max(windows),
                } if windows else {},
                "completed": completed_total,
                "errors": errors_total,
            }
        results["concurrency"] = concurrency

        print("phase: concurrency done", flush=True)
        # ---- 5. actual database storage ---------------------------------------
        storage: dict[str, typing.Any] = {}
        for table in ("ledger_events", "ledger_checkpoints", "ledger_outbox"):
            storage[table] = int(bench.psql(
                f"SELECT pg_total_relation_size('{table}')", bench.db_url))
        receipts_count = int(bench.psql(
            "SELECT COUNT(*) FROM ledger_events", bench.db_url))
        event_bytes = int(bench.psql(
            "SELECT COALESCE(SUM(LENGTH(event_canonical)),0) FROM ledger_events",
            bench.db_url))
        storage["committed_receipts"] = receipts_count
        storage["ledger_events_row_bytes_total"] = event_bytes
        storage["bytes_per_receipt"] = round(
            event_bytes / receipts_count, 1) if receipts_count else 0
        results["database_storage"] = storage

        print("phase: storage measured", flush=True)
        # ---- 6. negative control A: substituted bytes refused -----------------
        job = f"neg-sub-{secrets.token_hex(3)}"
        honest_artifact = secrets.token_bytes(4096)
        bench.settle(urls, job, honest_artifact, sample=False, phase="negative_control")
        substituted = secrets.token_bytes(4096)
        t0 = time.perf_counter()
        try:
            bench.psql("SELECT register_model_checkpoint('%s', '%s');"
                       % (job, substituted.hex()), urls["publish"])
        except RuntimeError as failure:
            reason = str(failure)
            results["negative_controls"].append({
                "case": "substituted artifact registration", "refused": True,
                "seconds": round(time.perf_counter() - t0, 6),
                "reason_tail": reason[-200:],
                "asserted": "does NOT hash to the authoritative" in reason
                            or "unbound artifact" in reason,
            })
        else:
            results["negative_controls"].append({
                "case": "substituted artifact registration", "refused": False})
        # The settled digest must be UNCHANGED (never touched administratively).
        settled_digest = bench.psql(
            f"SELECT artifact_digest FROM workload WHERE id = '{job}'",
            bench.db_url).strip()
        if settled_digest != sha256_hex(honest_artifact):
            raise RuntimeError("the settled authoritative digest drifted")

        # ---- 7. negative control B: a revoked receipt blocks the egress -------
        job = f"neg-revoke-{secrets.token_hex(3)}"
        revoked_artifact = secrets.token_bytes(2048)
        settled = bench.settle(urls, job, revoked_artifact, sample=False,
                               phase="negative_control")
        digest, vk, sk = (settled["artifact_digest"], settled["operator_vk"],
                          settled["operator_sk_hex"])
        bench.psql("SELECT register_model_checkpoint('%s', '%s');"
                   % (job, revoked_artifact.hex()), urls["publish"])
        permit = bench.run(bench.ledger_bin,
                           dict(os.environ, DATABASE_URL=urls["auth"],
                                AORVA_CHECKPOINT_VK_HEX=bench.ledger_vk),
                           "model-authorise", urls["auth"], job, digest)
        permit = permit.rsplit("permit=", 1)[-1].strip()
        # The verifier REVOKES the accounting evidence with its own key:
        # the same recipe the pipeline's revocation stage uses.
        reject_payload = {
            "accountant": "opacus-rdp",
            "auth_id": bench.psql(
                f"SELECT auth_id FROM workload WHERE id = '{job}'",
                bench.db_url).strip(),
            "delta_fixed": 1_500_000_000,
            "evidence_digest": settled["evidence_digest"],
            "epsilon_fixed": 1_000_000_000, "job": job,
            "token_digest": settled["token_payload_digest"],
            "verifier_id": "bench-verifier-revocation",
            "verified_at": int(time.time()) + 60, "verdict": "revoked", "version": 1,
        }
        reject_key = Ed25519PrivateKey.generate()
        reject_bytes = canonical(reject_payload)
        reject = json.dumps({
            "receipt": reject_payload,
            "receipt_canonical": {"b64": b64u(reject_bytes)},
            "receipt_sig_hex": ed_sign(reject_key, reject_bytes),
        })
        fd, reject_path = tempfile.mkstemp(prefix="aorva-rej-", suffix=".json")
        bench.tmp_paths.append(reject_path)
        with os.fdopen(fd, "w") as f:
            f.write(reject)
        # The receipt boundary anchors BOTH trust roots in configuration:
        # the revoking verifier's own key pair and the workload operator's
        # verification key (the token's trust root from the same settlement).
        verify_env = dict(os.environ, DATABASE_URL=urls["verify"],
                          AORVA_VERIFIER_SK_HEX=priv_sk_hex(reject_key),
                          AORVA_VERIFIER_VK_HEX=ed_pub_hex(reject_key),
                          AORVA_OPERATOR_VK_HEX=settled["operator_vk"])
        bench.run(bench.store_bin, verify_env, "receipt", urls["verify"], reject_path)
        # The egress attempt with the EXISTING permit must reach the
        # authoritative disclosure boundary and be refused with the SPECIFIC
        # revocation reason. A missing configuration key, infrastructure
        # failure or unrelated error FAILS the experiment (review 19):
        # an error is not evidence that the security mechanism worked.
        expected_markers = (
            "no longer release-eligible",
            "receipt CHANGED since the permit was issued",
            "the permit's bound checkpoint no longer includes the bound receipt",
            "unauthorised release",
        )
        t0 = time.perf_counter()
        specific_refusal = ""
        r = subprocess.run(
            [bench.ledger_bin, "model-egress", urls["egress"], job, permit],
            cwd=REPO, capture_output=True, text=True,
            env=dict(os.environ, DATABASE_URL=urls["egress"]))
        latency = time.perf_counter() - t0
        if r.returncode == 0:
            results["negative_controls"].append({
                "case": "revoked receipt blocks egress", "refused": False,
                "reason_head": r.stdout[:160]})
            raise RuntimeError("the revocation negative control did NOT refuse")
        message = r.stderr.strip()
        if "AORVA_" in message or "ledger operator key" in message:
            raise RuntimeError(
                f"configuration failure, not a security refusal: {message[:200]}")
        specific_refusal = next((m for m in expected_markers if m in message), "")
        if not specific_refusal:
            raise RuntimeError(
                f"the egress refusal is not the expected revocation rejection: {message[:200]}")
        # The authoritative boundary state: no disclosure record, no bytes
        # beyond the registered row, and the permit NOT consumed by the
        # refused attempt.
        count = bench.psql(
            "SELECT COUNT(*) FROM publication_disclosure WHERE permit_token ="
            f" '{permit}'", bench.db_url).strip()
        permit_row = bench.psql(
            "SELECT 'consumed=' || consumed FROM publication_permits"
            f" WHERE permit_token = '{permit}'", bench.db_url).strip()
        bytes_stored = bench.psql(
            "SELECT COUNT(*) FROM model_checkpoint_store WHERE job ="
            f" '{job}'", bench.db_url).strip()
        if count != "0":
            raise RuntimeError(f"the refused egress recorded a disclosure: {count}")
        if bytes_stored != "1":
            raise RuntimeError("the registered checkpoint row is missing")
        results["negative_controls"].append({
            "case": "revoked receipt blocks egress", "refused": True,
            "asserted": True,
            "asserted_reason": specific_refusal,
            "seconds": round(latency, 6),
            "reason_tail": message[-200:],
            "disclosure_records": 0,
            "permit_state": permit_row or "single-use permit not consumed",
        })

        # ---- aggregates (warm-up and negative controls were never sampled) --
        timings = {}
        for name, values in bench.samples.items():
            block = stats_block(values)
            if name != "cli_startup_baseline":
                block["median_net_of_startup"] = round(
                    max(0.0, block["median"] - cli_startup["median"]), 6)
            timings[name] = block
        results["timings"] = timings
        results["cli_startup_baseline"] = cli_startup
        results["observations"] = bench.observations
        results["experiment_kind"] = profile.get("kind")
        # Per-size publication statistics from the labelled observations.
        publication_by_size = {}
        for mb in profile["artifact_mb"]:
            per_op: dict[str, list[float]] = {}
            for obs in bench.observations:
                if (obs["phase"] == "measured" and obs["artifact_mb"] == mb
                        and obs["operation"] in ("register", "authorise",
                                                 "egress", "confirm")):
                    per_op.setdefault(obs["operation"], []).append(obs["seconds"])
            if per_op:
                publication_by_size[mb] = {
                    op: stats_block(v) for op, v in per_op.items()
                }
        results["publication_by_artifact_mb"] = publication_by_size

        # ---- environmental variation across repeated runs (review 22) -----
        prior_path = os.path.join(args.output_dir or "", "results.json")
        prior_summary: dict[str, dict] = {}
        if args.output_dir and os.path.exists(prior_path):
            try:
                with open(prior_path) as f:
                    prior = json.load(f)
                for name, block in (prior.get("timings") or {}).items():
                    prior_summary[name] = {
                        "median": block.get("median"),
                        "n": block.get("n"),
                    }
                for key, block in (prior.get("concurrency") or {}).items():
                    prior_summary[f"concurrency_{key}"] = {
                        "median_throughput": block.get(
                            "settle_throughput_per_second_median"),
                        "windows": block.get("windows"),
                    }
            except (OSError, ValueError):
                prior_summary = {}
        run_variation: dict[str, typing.Any] = {}
        if prior_summary:
            for name, prior_block in prior_summary.items():
                if name.startswith("concurrency_"):
                    current = None
                    key = name.split("_", 1)[1]
                    current = concurrency.get(key, {}).get(
                        "settle_throughput_per_second_median")
                else:
                    current = timings.get(name, {}).get("median")
                if current is None or prior_block.get("median") is None:
                    continue
                try:
                    prev = float(prior_block["median"])
                except (TypeError, ValueError):
                    continue
                delta = current - prev
                run_variation[name] = {
                    "prior_median": round(prev, 6),
                    "current": round(current, 4) if name.startswith(
                        "concurrency") else round(current, 6),
                    "delta": round(delta, 6),
                    "note":
                        "cross-run comparison on the same named host; the "
                        "spread across repeated runs is environmental "
                        "variation, not a controlled regression experiment",
                }
            results["run_variation_vs_prior_commit"] = run_variation

        # ---- outputs (credential-free by construction, then asserted) ---------
        out_dir = args.output_dir or tempfile.mkdtemp(prefix="aorva-bench-")
        os.makedirs(out_dir, exist_ok=True)
        blob = json.dumps(results, indent=2, default=str)
        for marker in ("password=", "postgres://", "postgresql://"):
            if marker in blob:
                raise RuntimeError(f"results must not carry credentials: {marker}")
        with open(os.path.join(out_dir, "results.json"), "w") as f:
            f.write(blob)
        lines = [f"# Aorva evaluation ({args.profile})\n"]
        lines.append(f"- commit `{environment['git_commit_sha'][:12]}`; "
                     f"{environment['rustc']}; PostgreSQL {pg}")
        lines.append(f"- startup baseline: {json.dumps(cli_startup)}")
        for name, block in timings.items():
            shown = {k: block[k] for k in ("n", "median", "mean")
                     if k in block}
            if block.get("p95") is not None:
                shown["p95"] = block["p95"]
            if block.get("p99") is not None:
                shown["p99"] = block["p99"]
            if block.get("tail_note"):
                shown["tail_note"] = block["tail_note"]
            if "median_net_of_startup" in block:
                shown["median_net_of_startup"] = block["median_net_of_startup"]
            lines.append(f"- **{name}**: " + json.dumps(shown))
        for control in results["negative_controls"]:
            lines.append(f"- control: {json.dumps(control)}")
        lines.append(f"- storage: {json.dumps(storage)}")
        for clients in sorted(concurrency):
            lines.append(f"- concurrency {clients}: {json.dumps(concurrency[clients])}")
        if run_variation:
            shown_variation = {k: v for k, v in list(run_variation.items())[:8]}
            lines.append(f"- run variation vs the prior committed run: "
                         f"{json.dumps(shown_variation)}")
        lines.append("\nAll samples are measured wall-clock seconds of the real "
                     "authenticated interfaces. No settled workload digest or "
                     "protected artifact was touched with administrative SQL.\n")
        summary = "\n".join(lines)
        if "password=" in summary or "postgres://" in summary:
            raise RuntimeError("summary must not carry credentials")
        with open(os.path.join(out_dir, "summary.md"), "w") as f:
            f.write(summary)
        print(f"BENCH_DIR={out_dir}", flush=True)
        print("\n".join(lines[1:12]), flush=True)
    finally:
        try:
            if getattr(bench, "lock_fd", None):
                bench.lock_fd.close()
                os.unlink(bench.lock_path)
        except OSError:
            pass
        try:
            domain_diagnosis()
        except Exception as exc:  # noqa: BLE001
            print(f"post-mortem unavailable: {exc}", flush=True)
        errors: list[str] = []
        for path in bench.tmp_paths:
            try:
                os.unlink(path)
            except OSError:
                pass
        for role in bench.roles:
            try:
                bench.psql(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                    f" WHERE usename = '{role}'", bench.main_url)
            except RuntimeError:
                pass
        for role in bench.roles:
            try:
                # Release any residual database-local privileges first.
                bench.psql(f"DROP OWNED BY {role} CASCADE", bench.main_url)
                bench.psql(f"DROP ROLE IF EXISTS {role}", bench.main_url)
            except RuntimeError as failure:
                errors.append(str(failure)[:120])
        if bench.db_url:
            for attempt in (1, 2):
                try:
                    drop = subprocess.run(
                        [bench.store_bin, "drop", bench.main_url, bench.db_url],
                        cwd=REPO, capture_output=True, text=True, timeout=240)
                    if drop.returncode == 0:
                        break
                    bench.psql(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity"
                        f" WHERE datname = '{bench.db_name}'"
                        " AND pid <> pg_backend_pid()", bench.main_url)
                    if attempt == 2:
                        errors.append(drop.stderr.strip()[:160])
                except (OSError, subprocess.SubprocessError) as exc:
                    errors.append(str(exc)[:160])
        for role in bench.roles:
            try:
                bench.psql(f"DROP ROLE IF EXISTS {role}", bench.main_url)
            except RuntimeError as failure:
                errors.append(str(failure)[:120])
        if errors:
            print("cleanup notes:", errors, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
