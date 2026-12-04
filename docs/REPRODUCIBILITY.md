# Reproducibility instructions

The repository contains Aorva's implementation and its experimental
harness. External dependencies and infrastructure remain the researcher's
responsibility: a disposable PostgreSQL 16 cluster (reached through a tunnel
in our measurements), Rust and a Python environment with torch/opacus. The
measured figures in `benchmarks/results/` were recorded on a SHARED-USE
laptop (everyday workloads running alongside) against PostgreSQL through a
tunnel: treat them as feasibility observations, not controlled capacity
figures, and expect your environment to differ.

## Prerequisites

- Linux, Rust (stable, rustc >= 1.85 tested with 1.100), `cargo` on PATH.
- Python 3.12+ in a virtualenv (`.venv/`) with `cryptography` and (for the
  training experiments) `torch` and `opacus`.
- PostgreSQL 16 on 127.0.0.1 with an admin URL (the harness and tests use
  `DATABASE_URL`), TLS or a local socket; the measured runs used a local
  tunnel to a disposable cluster on port 54329.

## The gate battery (every push runs it in CI)

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    DATABASE_URL=<admin-url> cargo test --workspace
    python3 proofs/check_model.py
    python3 examples/private-training/test_verifier.py
    DATABASE_URL=<admin-url> python3 examples/private-training/run_binding_pipeline.py

Expected: fmt/clippy clean; 14 test suites green; the model
checker reports 752768 states / 4277352 transitions / 227952 frozen-domain
states and a 10/10 mutation battery; the pipeline ends `PIPELINE PASS`.

## The research benchmark (NOT part of CI: optional, ~35 minutes)

The measured artifacts under `benchmarks/results/` were produced by the
research profile; that run is only worth re-executing when the MEASURED
implementation changes (not for unrelated test or documentation work):

    DATABASE_URL=<admin-url> AORVA_BENCH_TRAINING_PAIRS=3 .venv/bin/python benchmarks/run_evaluation.py --profile research --output-dir benchmarks/results/research

It ends with `BENCH_DIR=` and both negative controls asserted.

## The benchmark profiles

- `smoke`: a few minutes; one artifact size, one client, one training pair
  when `AORVA_BENCH_TRAINING_PAIRS` is set.
- `research`: ~35 minutes; three artifact sizes, three sustained-throughput
  window repeats per concurrency level, three warm training pairs.

The research profile refuses a dirty working tree (provenance: the recorded
`source_snapshot` carries the commit SHA, `tree_dirty=false` and empty
worktree fingerprints). Measured results are committed separately from the
implementation.

## The evaluation cluster and the resource lifecycle

The harness creates a disposable database, five restricted service roles
(application, verification, authentication, controlled egress and
controlled publication) and tears everything down afterwards. The
ownership-gated cleanup utility is the operator tool for the shared
cluster:

    ./target/release/aorva_test_cleanup <admin-url>          # read-only inventory
    ./target/release/aorva_test_cleanup <admin-url> --dry-run
    ./target/release/aorva_test_cleanup <admin-url> --emergency
    ./target/release/aorva_test_cleanup <admin-url> --adopt <existing-name>
    ./target/release/aorva_test_cleanup <admin-url> --preflight=<max-db-bytes>

Default (no flags) and `--dry-run` never write anything. Only
`--emergency` may destroy: it claims expired-lease-or-unregistered
resources atomically, never touches a live owner, and reports every
failure through typed outcomes and its exit status. Filesystem capacity is
only measured under an explicit `--assert-local-server` (a tunnel makes
client-side `df` meaningless).

## Environment

Hardware, OS, compiler, Python, PostgreSQL version and server settings and
the commit SHA are recorded in every `results.json` `environment` block.
Repeated runs on the same host still differ by environmental variation;
`results.json` records the previous run's medians alongside the new run
("run_variation") so a reader sees the spread without trusting one run.
