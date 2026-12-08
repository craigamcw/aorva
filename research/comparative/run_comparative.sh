#!/usr/bin/env bash
# The comparative failure-resilience ablation runner (research/comparative).
#
# FAIL-CLOSED: requires an explicitly confirmed disposable PostgreSQL
# environment (AORVA_CONFIRM_DISPOSABLE=YES + DATABASE_URL) and a fresh
# output directory OUTSIDE the checkout. The pilot executes exactly one run
# per (configuration, scenario) pair (35 pairs: 5 configurations x 7
# scenarios); the repetition campaign re-invokes this script against the
# SAME frozen revision with a new output directory.
#
# Review 39 corrections carried here:
# - H01: cluster-level inventories BEFORE any fixture exists and AFTER the
#   last fixture is torn down; `new-residual-resources.txt` is the diff and
#   a NON-EMPTY residual set FAILS the run (the harness itself tears every
#   fixture down and asserts zero residuals per pair).
# - L01: every manifest uses paths RELATIVE to the archive root; the final
#   provenance is written BEFORE SHA256SUMS; the pinned sources (oracle,
#   expectation table, overlays, harness, runner) are bundled in sources/
#   with their own checksums.
# - M05: the oracle's own negative-test suite (oracle_tests.py) must pass
#   before the matrix runs.
#
# Usage: AORVA_CONFIRM_DISPOSABLE=YES DATABASE_URL=... \
#        bash research/comparative/run_comparative.sh </abs/new/output/dir> [pilot|campaign]
set -euo pipefail
umask 077
export LC_ALL=C
[[ "${AORVA_CONFIRM_DISPOSABLE:-}" == YES ]] || { echo 'Confirm a dedicated disposable database with AORVA_CONFIRM_DISPOSABLE=YES' >&2; exit 2; }
: "${DATABASE_URL:?Set DATABASE_URL for the disposable PostgreSQL cluster}"
[[ $# == 2 && $1 == /* && ! -e $1 ]] || { echo 'Supply a new absolute output directory and a mode (pilot|campaign)' >&2; exit 2; }
mode=$2
case "$mode" in pilot|campaign) ;; *) echo "mode must be pilot or campaign" >&2; exit 2;; esac
repo=$(git rev-parse --show-toplevel)
cd "$repo"
[[ -z $(git status --porcelain) ]] || { echo 'Require a clean, committed checkout (the frozen research revision)' >&2; exit 2; }
revision=$(git rev-parse HEAD)
branch=$(git rev-parse --abbrev-ref HEAD)
export AORVA_COMPARATIVE_REVISION="$revision"

out_parent=$(realpath -e -- "$(dirname -- "$1")")
case "$out_parent/" in "$repo/"*) echo 'Output must be outside checkout' >&2; exit 2;; esac
out="$out_parent/$(basename -- "$1")"
mkdir -- "$out"

# H01 (lifecycle): the fresh disposable cluster is BOOTSTRAPPED ONCE before
# any fixture exists - the store's migration chain applied to the root
# database, which creates the NOLOGIN service-group identities (a
# per-cluster byproduct of install_schema, race-safe against re-runs). This
# keeps them OUT of the new-residual diff (they are pre-existing resources
# from the fixture lifetime onward, not per-pair leaks).
warmup=$(psql "$DATABASE_URL" -X -q -At -c \
  "SELECT COUNT(*) FROM pg_roles WHERE rolname = 'aorva_authenticator'")
if [[ "$warmup" == 0 ]]; then
  mkdir -p "$out/cluster-bootstrap"
  echo "bootstrap: one-time migration-chain warm-up on the root database" \
    > "$out/cluster-bootstrap/README.txt"
  for m in storage/migrations/0*.sql; do
    psql "$DATABASE_URL" -X -q -v ON_ERROR_STOP=1 --single-transaction -f "$m" \
      >> "$out/cluster-bootstrap/migrations.log" 2>&1 \
      || { echo "cluster bootstrap failed at $m" >&2; exit 2; }
  done
fi

# Environment + provenance headers.
psql "$DATABASE_URL" -X -q -At -c "SELECT version();" > "$out/postgresql-version.txt"
git rev-parse --show-toplevel > "$out/checkout.txt"
printf 'implementation-freeze-revision=da957f997765e32a163a5f7b95a5fa00a6159468\n%s\n%s\n' "$branch" "$revision" > "$out/source-provenance.txt"

# H01: the cluster inventory BEFORE any fixture exists (outside fixture
# lifetime). aorva_cmp_* (the harness) plus the long-standing fixture
# prefixes are counted; pre-existing resources are recorded as-is and are
# PRESERVED (the residual check only ever fails on NEW resources).
INVENTORY_SQL="SELECT 'database:'||datname FROM pg_database WHERE datname LIKE 'aorva_%' UNION ALL SELECT 'role:'||rolname FROM pg_roles WHERE (rolname LIKE 'aorva_it_%' OR rolname LIKE 'aorva_rt_%' OR rolname LIKE 'aorva_bench_%' OR rolname LIKE 'aorva_cmp_%' OR (rolname LIKE 'aorva_%' AND rolname <> 'aorva_owner' AND rolname <> 'aorva_main' AND rolname NOT LIKE 'aorva_app' AND rolname NOT LIKE 'aorva_%group%')) ORDER BY 1"
psql "$DATABASE_URL" -X -q -At -c "$INVENTORY_SQL" | LC_ALL=C sort > "$out/inventory-cluster-before.txt"

# M05/L01: the pinned sources bundle (oracle, expectations, overlays,
# harness, runner) with RELATIVE-path checksums.
mkdir -p "$out/sources"
cp research/comparative/verify_results.py "$out/sources/"
cp research/comparative/oracle_tests.py "$out/sources/"
cp research/comparative/EXPECTED_OUTCOMES.json "$out/sources/"
cp crates/aorva-ledger/tests/comparative.rs "$out/sources/"
cp research/comparative/run_comparative.sh "$out/sources/"
cp research/comparative/ablations/A1.sql research/comparative/ablations/A2.sql \
   research/comparative/ablations/A3.sql research/comparative/ablations/A4.sql "$out/sources/"
sha256sum research/comparative/ablations/A1.sql \
          research/comparative/ablations/A2.sql \
          research/comparative/ablations/A3.sql \
          research/comparative/ablations/A4.sql \
          research/comparative/EXPECTED_OUTCOMES.json \
          research/comparative/verify_results.py \
          research/comparative/oracle_tests.py \
          crates/aorva-ledger/tests/comparative.rs \
          > "$out/sources-manifest.txt"
cp research/comparative/EXPECTED_OUTCOMES.json "$out/EXPECTED_OUTCOMES-applied.json"

# M05: the oracle must pass its OWN negative verification suite first.
python3 research/comparative/oracle_tests.py | tee "$out/oracle-self-test.txt"
oracle_self_test=${PIPESTATUS[0]}
[[ "$oracle_self_test" == 0 ]] || { echo 'oracle self-test FAILED (fail closed)' >&2; exit 2; }

# Build ONCE with the research feature gate (the ablated harness only).
source ~/.cargo/env 2>/dev/null || cargo --version >/dev/null
cargo test -p aorva-ledger --features comparative --test comparative --no-run
echo "build: OK" > "$out/build.txt"

# The matched configuration/scenario matrix (pilot: one run per pair).
configs=(FULL A1 A2 A3 A4)
scenarios=(C00a C00b C01 C02 C03 C04 C05)
for cfg in "${configs[@]}"; do
  for scen in "${scenarios[@]}"; do
    echo "=== $cfg / $scen ===" | tee -a "$out/matrix.log"
    run_dir="$out/runs/$cfg/$scen"
    mkdir -p "$run_dir"
    set +e
    AORVA_COMPARATIVE_CONFIG="$cfg" \
    AORVA_COMPARATIVE_SCENARIO="$scen" \
    AORVA_COMPARATIVE_OUTPUT="$run_dir" \
    cargo test -p aorva-ledger --features comparative --test comparative \
      comparative_scenario -- --exact --nocapture 2>&1 | tee "$run_dir/test.log"
    statuses=("${PIPESTATUS[@]}")
    if [[ ${statuses[0]} != 0 ]]; then status=${statuses[0]}; else status=${statuses[1]:-0}; fi
    set -e
    printf '%s\n' "$status" > "$run_dir/test-exit-code.txt"
    # H01: the per-run inventory is taken AFTER the harness process exited
    # (the fixture lifetime is over: the harness asserted its own teardown
    # to zero and wrote teardown.json).
    psql "$DATABASE_URL" -X -q -At -c \
      "SELECT 'database:'||datname FROM pg_database WHERE datname LIKE 'aorva_%' UNION ALL SELECT 'role:'||rolname FROM pg_roles WHERE (rolname LIKE 'aorva_it_%' OR rolname LIKE 'aorva_cmp_%') ORDER BY 1" \
      | LC_ALL=C sort > "$run_dir/inventory-after.txt"
  done
done

# H01: the cluster inventory AFTER every fixture is torn down (outside
# fixture lifetime) and the NEW-RESIDUAL diff, which FAILS CLOSED.
psql "$DATABASE_URL" -X -q -At -c "$INVENTORY_SQL" | LC_ALL=C sort > "$out/inventory-cluster-after.txt"
comm -13 "$out/inventory-cluster-before.txt" "$out/inventory-cluster-after.txt" \
  > "$out/new-residual-resources.txt"
if [[ -s "$out/new-residual-resources.txt" ]]; then
  echo 'NEW RESIDUAL RESOURCES detected (fail closed; see new-residual-resources.txt)' >&2
  cat "$out/new-residual-resources.txt" >&2
fi

# The independent oracle.
python3 research/comparative/verify_results.py "$out" | tee "$out/oracle.txt"
oracle_exit=${PIPESTATUS[0]}

# L01: FINAL provenance BEFORE the checksums (full commit identity, clean
# tree, mode, oracle result); then the checksums, RELATIVE paths only.
dirty=$(git status --porcelain | wc -l | tr -d ' ')
printf 'mode=%s\nrevision=%s\nbranch=%s\nfreeze_revision=da957f997765e32a163a5f7b95a5fa00a6159468\ntree_dirty_files=%s\noracle_exit=%s\noracle_self_test=pass\n' \
  "$mode" "$revision" "$branch" "$dirty" "$oracle_exit" > "$out/provenance-final.txt"
cd "$out"
find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z \
  | xargs -0 sha256sum > SHA256SUMS
cd "$repo"
echo "comparative $mode complete: $out (oracle exit $oracle_exit)"
exit "$oracle_exit"
