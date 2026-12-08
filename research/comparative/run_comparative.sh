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

# Environment + provenance headers.
psql "$DATABASE_URL" -X -q -At -c "SELECT version();" > "$out/postgresql-version.txt"
git rev-parse --show-toplevel > "$out/checkout.txt"
printf 'implementation-freeze-revision=da957f997765e32a163a5f7b95a5fa00a6159468\n%s\n%s\n' "$branch" "$revision" > "$out/source-provenance.txt"
sha256sum research/comparative/ablations/A1.sql \
          research/comparative/ablations/A2.sql \
          research/comparative/ablations/A3.sql \
          research/comparative/ablations/A4.sql \
          research/comparative/EXPECTED_OUTCOMES.json > "$out/overlay-fingerprints.txt"
cp research/comparative/EXPECTED_OUTCOMES.json "$out/EXPECTED_OUTCOMES-applied.json"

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
    # Resource inventories around EVERY run (failures retained).
    psql "$DATABASE_URL" -X -q -At -c \
      "SELECT 'database:'||datname FROM pg_database WHERE datname LIKE 'aorva_%' UNION ALL SELECT 'role:'||rolname FROM pg_roles WHERE (rolname LIKE 'aorva_it_%' OR rolname LIKE 'aorva_cmp_%') ORDER BY 1" \
      | LC_ALL=C sort > "$run_dir/inventory-after.txt"
  done
done

# The independent oracle.
python3 research/comparative/verify_results.py "$out" | tee "$out/oracle.txt"
oracle_exit=${PIPESTATUS[0]}

# Checksums over everything recorded.
find "$out" -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z \
  | xargs -0 sha256sum > "$out/SHA256SUMS"
printf 'mode=%s\nrevision=%s\nbranch=%s\noracle_exit=%s\n' \
  "$mode" "$revision" "$branch" "$oracle_exit" > "$out/provenance-final.txt"
echo "comparative $mode complete: $out (oracle exit $oracle_exit)"
exit "$oracle_exit"
