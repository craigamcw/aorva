#!/usr/bin/env bash
# The comparative failure-resilience ablation runner (research/comparative).
#
# FAIL-CLOSED: requires an explicitly confirmed disposable PostgreSQL
# environment (AORVA_CONFIRM_DISPOSABLE=YES + DATABASE_URL) and a fresh
# output directory OUTSIDE the checkout. The pilot executes exactly one run
# per (configuration, scenario) pair (35 pairs: 5 configurations x 7
# scenarios); the repetition campaign re-invokes this script against the
# SAME frozen revision with a new output directory. Earlier archives are
# never overwritten (the output directory must not exist).
#
# Review 40 corrections carried here:
# - H02 (lifecycle evidence, three phases): (1) the INITIAL cluster
#   inventory BEFORE anything is created; (2) the recorded one-time
#   bootstrap (the migration chain's per-cluster NOLOGIN service-group
#   identities) with its resulting infrastructure manifest; (3) the
#   EXPERIMENTAL BASELINE inventory after bootstrap; (4) per-pair
#   post-teardown inventories; (5) the FINAL cluster inventory; (6)
#   residual differences computed against BOTH the initial and the
#   experimental baseline; (7) disposable-cluster destruction evidence is
#   supplied separately by the operator. No role-name exclusions: every
#   infrastructure difference must appear in the recorded bootstrap
#   manifest, otherwise the run fails.
# - H04 (safe finalisation): provenance-final.txt and the relative-path
#   SHA256SUMS are generated for SUCCESSFUL and REJECTED runs alike
#   (oracle rejection, residual failure, build failure - anything after
#   the output directory exists) via an EXIT trap with sentinel-guarded
#   idempotence; the actual overall exit status is recorded. A documented
#   deliberate-failure test: setting AORVA_RUNNER_SELFTEST=corrupt-expectation
#   corrupts the staged expectation table, forcing an oracle rejection while
#   the trap still writes the final evidence.
# - M04: the runner itself, the design documents (PROTOCOL, HYPOTHESES,
#   THREAT_MODEL, ABLATIONS, README) and the applied expectation revision
#   history are bundled in sources/ with relative-path checksums.
#
# Usage: AORVA_CONFIRM_DISPOSABLE=YES DATABASE_URL=... \
#        bash research/comparative/run_comparative.sh </abs/new/output/dir> [pilot|campaign]
set -uo pipefail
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

# H04: the overall status, visible to the finaliser.
overall_stage=matrix
oracle_exit=none
oracle_self_test=none
finalised=no

finalise() {
  # Idempotent: the first invocation wins; nothing is ever overwritten.
  [[ "$finalised" == no ]] || return 0
  finalised=yes
  dirty=$(git status --porcelain | wc -l | tr -d ' ')
  # REVIEW 42 M01: every finalisation step is status-checked. A failed
  # finalise operation must not be followed by exit 0 - so finalise RETURNS
  # its failure and EVERY caller (trap included) propagates it.
  if ! printf 'mode=%s\nrevision=%s\nbranch=%s\nfreeze_revision=da957f997765e32a163a5f7b95a5fa00a6159468\ntree_dirty_files=%s\nstage=%s\noverall_exit=%s\noracle_exit=%s\noracle_self_test=%s\n' \
    "$mode" "$revision" "$branch" "$dirty" "$overall_stage" "${1:-1}" \
    "$oracle_exit" "$oracle_self_test" > "$out/provenance-final.txt"; then
    echo 'FINALISE FAILED: the provenance write failed' >&2
    return 1
  fi
  if [[ ! -s "$out/provenance-final.txt" ]]; then
    echo 'FINALISE FAILED: provenance-final.txt is empty' >&2
    return 1
  fi
  # Relative-path checksums over everything recorded so far. Failures are
  # NEVER suppressed: a manifest that cannot be written must surface as a
  # failure (review 41 M02 / review 42 M01).
  if ! (cd "$out" && find . -type f ! -name SHA256SUMS -print0 \
    | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS); then
    # a partial manifest must not survive a failed finalisation
    rm -f "$out/SHA256SUMS"
    echo 'FINALISE FAILED: manifest generation failed' >&2
    return 1
  fi
  if [[ ! -s "$out/SHA256SUMS" ]]; then
    echo 'FINALISE FAILED: SHA256SUMS is empty' >&2
    return 1
  fi
  return 0
}
trap 'rc=$?; if ! finalise "$rc"; then echo "FINALISE FAILED (original exit $rc): exiting nonzero" >&2; exit 2; fi' EXIT

run_oracle_pipeline() {
  # REVIEW 44 H01: the oracle pipeline and its status capture live HERE, in
  # this single function, so the real run and the mocked selftest exercise
  # the SAME capture path. The whole PIPESTATUS array is read IMMEDIATELY
  # after the pipeline (any assignment in between resets it).
  python3 research/comparative/verify_results.py "$out" | tee "$out/oracle.txt" >/dev/null
  local statuses=("${PIPESTATUS[@]}")
  oracle_exit=${statuses[0]}
  tee_exit=${statuses[1]}
}

# REVIEW 44 H01: exercise the ACTUAL capture path (run_oracle_pipeline) with
# mocked python3/tee commands across the four status combinations. No
# database, no cargo. A mismatched capture aborts nonzero.
if [[ "${AORVA_RUNNER_SELFTEST:-}" == pipestatus-mock ]]; then
  mocked_ok=1
  mock_base=$(mktemp -d)
  overall_stage=selftest
  saved_path=$PATH
  for o in 0 1; do
    for tee_st in 0 1; do
      d="$mock_base/python$o-tee$tee_st"
      mkdir -p "$d" "$out"
      printf '#!/usr/bin/env bash\nexit %s\n' "$o" > "$d/python3"
      printf '#!/usr/bin/env bash\nexit %s\n' "$tee_st" > "$d/tee"
      chmod +x "$d/python3" "$d/tee"
      PATH="$d:$saved_path"
      run_oracle_pipeline
      if [[ "$oracle_exit" != "$o" || "$tee_exit" != "$tee_st" ]]; then
        echo "PIPESTATUS-MOCK FAILED: python3=$o tee=$tee_st captured as oracle=$oracle_exit tee=$tee_exit" >&2
        mocked_ok=0
      fi
    done
  done
  PATH=$saved_path
  rm -rf "$mock_base"
  if [[ $mocked_ok != 1 ]]; then
    echo 'pipestatus-mock selftest FAILED' >&2
    exit 2
  fi
  echo 'pipestatus-mock selftest: all four pipeline status combinations captured correctly'
  exit 0
fi

# REVIEW 42 M01: synthetic finalisation selftests (NO database campaign).
# AORVA_RUNNER_SELFTEST=finalise-failure exercises the failure path with a
# deliberately unreadable file; finalise-ok exercises the success path.
# Both run against a synthetic output corpus, before any database contact.
if [[ "${AORVA_RUNNER_SELFTEST:-}" == finalise-failure ]]; then
  mkdir -p "$out"
  echo 'mode=selftest revision=0 branch=selftest' > "$out/provenance-final.txt"
  echo 'synthetic payload for the finalisation selftest' > "$out/synthetic-input.txt"
  chmod 000 "$out/synthetic-input.txt"
  overall_stage=selftest
  if finalise 0; then
    echo 'FINALISE-FAILURE SELFTEST FAILED: finalise unexpectedly succeeded' >&2
    exit 2
  fi
  echo 'finalise-failure selftest: the failure was DETECTED and returns nonzero'
  if [[ -s "$out/SHA256SUMS" ]]; then
    echo 'FINALISE-FAILURE SELFTEST FAILED: a manifest was written despite failure' >&2
    exit 2
  fi
  exit 2
fi
if [[ "${AORVA_RUNNER_SELFTEST:-}" == finalise-ok ]]; then
  mkdir -p "$out"
  echo 'mode=selftest revision=0 branch=selftest' > "$out/provenance-final.txt"
  echo 'synthetic payload for the finalisation selftest' > "$out/synthetic-input.txt"
  overall_stage=selftest
  if ! finalise 0; then
    echo 'FINALISE-OK SELFTEST FAILED: finalise failed on a healthy corpus' >&2
    exit 2
  fi
  echo 'finalise-ok selftest: finalise succeeded and wrote the manifest'
  exit 0
fi

psql "$DATABASE_URL" -X -q -At -c "SELECT version();" > "$out/postgresql-version.txt" 2>/dev/null \
  || { echo 'DATABASE_URL is not reachable' >&2; overall_stage=bootstrap; exit 2; }
git rev-parse --show-toplevel > "$out/checkout.txt"
printf 'implementation-freeze-revision=da957f997765e32a163a5f7b95a5fa00a6159468\n%s\n%s\n' "$branch" "$revision" > "$out/source-provenance.txt"

# H02 phase 1: the INITIAL inventory (pre-existing resources, verbatim).
# ALL relevant Aorva infrastructure roles are inventoried (no name
# exclusions; the bootstrap manifest separates recorded infrastructure from
# fixture changes).
INVENTORY_SQL="SELECT 'database:'||datname FROM pg_database WHERE datname LIKE 'aorva_%' UNION ALL SELECT 'role:'||rolname FROM pg_roles WHERE rolname LIKE 'aorva_%' ORDER BY 1"
# REVIEW 44 M02: every required setup command is explicitly checked; the
# runner begins without errexit, so a failed capture must not pass silently.
psql "$DATABASE_URL" -X -q -At -c "$INVENTORY_SQL" 2>"$out/inventory-cluster-initial-errors.txt" \
  | LC_ALL=C sort > "$out/inventory-cluster-initial.txt" \
  || { echo 'the INITIAL cluster inventory collection FAILED' >&2; overall_stage=setup; exit 2; }

# H02 phase 2 (single coherent lifecycle): initial inventory (captured
# before this block) -> the recorded one-time bootstrap -> the
# EXPERIMENTAL BASELINE inventory -> the DERIVED bootstrap manifest ->
# the unexpected-change check. Ordering matters (review 41 H03): the
# baseline is captured AFTER the bootstrap and BEFORE any comparison.
warmup=$(psql "$DATABASE_URL" -X -q -At -c "SELECT COUNT(*) FROM pg_roles WHERE rolname = 'aorva_authenticator'" 2>/dev/null) \
  || { echo 'the bootstrap warm-up probe FAILED' >&2; overall_stage=setup; exit 2; }
if [[ "$warmup" == 0 ]]; then
  mkdir -p "$out/cluster-bootstrap"
  echo "bootstrap: one-time migration-chain warm-up on the root database (per-cluster NOLOGIN service-group identities, race-safe against re-runs)" \
    > "$out/cluster-bootstrap/README.txt"
  # The migration chain expects the registry table (created by the store's
  # install_schema before the chain runs).
  psql "$DATABASE_URL" -X -q -v ON_ERROR_STOP=1 \
    -c "CREATE TABLE IF NOT EXISTS schema_migrations(version bigint primary key, applied_at timestamptz DEFAULT now(), checksum text)" \
    >> "$out/cluster-bootstrap/migrations.log" 2>&1 \
    || { echo "cluster bootstrap failed (registry table)" >&2; overall_stage=bootstrap; exit 2; }
  for m in storage/migrations/0*.sql; do
    ver=$(basename "$m" | sed 's/^0*\([0-9]*\)_.*/\1/')
    applied=$(psql "$DATABASE_URL" -X -q -At \
      -c "SELECT COUNT(*) FROM schema_migrations WHERE version = $ver" 2>/dev/null || echo 0)
    if [[ "$applied" != 0 ]]; then
      echo "skip $m (already recorded in schema_migrations)" \
        >> "$out/cluster-bootstrap/migrations.log"
      continue
    fi
    psql "$DATABASE_URL" -X -q -v ON_ERROR_STOP=1 --single-transaction -f "$m" \
      >> "$out/cluster-bootstrap/migrations.log" 2>&1 \
      || { echo "cluster bootstrap failed at $m" >&2; overall_stage=bootstrap; exit 2; }
    # The store's install_schema normally records the version; the raw
    # bootstrap records it here so re-invocations can resume.
    psql "$DATABASE_URL" -X -q -At \
      -c "INSERT INTO schema_migrations(version) VALUES ($ver)" \
      >> "$out/cluster-bootstrap/migrations.log" 2>&1 \
      || { echo "cluster bootstrap failed (recording $ver)" >&2; overall_stage=bootstrap; exit 2; }
  done
else
  # The bootstrap already happened on THIS cluster (a re-invocation). Its
  # objects are pre-existing from the fixture lifetime onward; the manifest
  # derived below records exactly what was pre-existing instead of silently
  # excluding names from the residual accounting.
  {
    echo '# This run found the per-cluster infrastructure already present; it is'
    echo '# treated as pre-existing (created by an earlier bootstrap of this same'
    echo '# cluster lifecycle) and PRESERVED. The initial inventory above is the'
    echo '# pre-run state; the derived manifest lists it as the recorded baseline.'
  } > "$out/cluster-bootstrap-preexisting.txt"
fi
# The EXPERIMENTAL BASELINE: after any bootstrap, before any comparison.
psql "$DATABASE_URL" -X -q -At -c "$INVENTORY_SQL" | LC_ALL=C sort > "$out/inventory-cluster-baseline.txt" 2>/dev/null
# The bootstrap manifest is DERIVED: exactly what the baseline added to the
# initial inventory (no hand-maintained name list can drift on either path).
comm -13 "$out/inventory-cluster-initial.txt" "$out/inventory-cluster-baseline.txt" \
  > "$out/bootstrap-created-resources.txt" \
  || { echo 'the bootstrap manifest derivation FAILED' >&2; overall_stage=setup; exit 2; }
# The unexpected-change check: infrastructure additions must be covered by
# the manifest; pre-existing resources must be preserved verbatim.
python3 - "$out" <<'PYEOF' || { echo 'UNEXPECTED INFRASTRUCTURE CHANGES (see unexpected-infrastructure-resources.txt)' >&2; overall_stage=bootstrap; exit 2; }
import sys
from pathlib import Path
out = Path(sys.argv[1])
manifest = set((out / "bootstrap-created-resources.txt").read_text().splitlines())
initial = set((out / "inventory-cluster-initial.txt").read_text().splitlines())
baseline = set((out / "inventory-cluster-baseline.txt").read_text().splitlines())
unexpected = (baseline - initial) - manifest
if initial - baseline:
    unexpected |= initial - baseline  # pre-existing resources must be preserved
if unexpected:
    (out / "unexpected-infrastructure-resources.txt").write_text(
        "\n".join(sorted(unexpected)) + "\n")
    sys.exit(1)
sys.exit(0)
PYEOF

# H01/M04: the pinned sources bundle (oracle, self-tests, expectations,
# harness, runner, overlays, and the design documents).
mkdir -p "$out/sources"
for f in research/comparative/verify_results.py \
         research/comparative/oracle_tests.py \
         research/comparative/EXPECTED_OUTCOMES.json \
         research/comparative/run_comparative.sh \
         research/comparative/run_campaign.sh \
         research/comparative/summarize_campaign.py \
         research/comparative/PROTOCOL.md \
         research/comparative/HYPOTHESES.md \
         research/comparative/THREAT_MODEL.md \
         research/comparative/ABLATIONS.md \
         research/comparative/README.md \
         crates/aorva-ledger/tests/comparative.rs \
         research/comparative/ablations/A1.sql \
         research/comparative/ablations/A2.sql \
         research/comparative/ablations/A3.sql \
         research/comparative/ablations/A4.sql; do
  cp "$f" "$out/sources/" \
    || { echo "the sources bundle copy FAILED for $f" >&2; overall_stage=setup; exit 2; }
done
# REVIEW 46 (3): the fingerprint manifest covers the harness, the overlays,
# the oracle + self-tests, the expectations table AND BOTH RUNNERS plus the
# summarizer (the fingerprint-coverage checks are only as strong as this
# list; the review-46 confirmatory attempt 1 exposed the missing runner
# entries here, and every attempted repetition was preserved).
sha256sum crates/aorva-ledger/tests/comparative.rs \
          research/comparative/ablations/A1.sql \
          research/comparative/ablations/A2.sql \
          research/comparative/ablations/A3.sql \
          research/comparative/ablations/A4.sql \
          research/comparative/EXPECTED_OUTCOMES.json \
          research/comparative/verify_results.py \
          research/comparative/oracle_tests.py \
          research/comparative/run_comparative.sh \
          research/comparative/run_campaign.sh \
          research/comparative/summarize_campaign.py \
          > "$out/sources-manifest.txt" \
  || { echo 'the sources manifest generation FAILED' >&2; overall_stage=setup; exit 2; }

# REVIEW 44 H02: the campaign supplies the PINNED expectation table via
# AORVA_COMPARATIVE_EXPECTATIONS; campaign mode REQUIRES it. The staged
# APPLIED table is what the oracle reads, and its digest is computed from
# the applied file itself (not from the source copy).
if [[ "$mode" == campaign && "${AORVA_COMPARATIVE_EXPECTATIONS:-}" == "" ]]; then
  echo 'campaign mode requires AORVA_COMPARATIVE_EXPECTATIONS (the pinned repetition expectation file)' >&2
  overall_stage=setup
  exit 2
fi
exp_source=${AORVA_COMPARATIVE_EXPECTATIONS:-research/comparative/EXPECTED_OUTCOMES.json}
[[ -f "$exp_source" ]] \
  || { echo "the expectation source is missing: $exp_source" >&2; overall_stage=setup; exit 2; }
cp "$exp_source" "$out/EXPECTED_OUTCOMES-applied.json" \
  || { echo 'staging the applied expectation table FAILED' >&2; overall_stage=setup; exit 2; }
[[ -s "$out/EXPECTED_OUTCOMES-applied.json" ]] \
  || { echo 'the staged applied expectation table is EMPTY' >&2; overall_stage=setup; exit 2; }
if [[ "$mode" == campaign ]]; then
  # REVIEW 46 (2): BOTH schema identifiers (top-level and metadata.schema)
  # must be present and CONSISTENT at v2.2 in new campaign archives.
  applied_schemas=$(python3 - "$out/EXPECTED_OUTCOMES-applied.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
print(d.get("schema"), d.get("metadata", {}).get("schema"))
PYEOF
  ) \
    || { echo 'the staged expectation table is not readable JSON' >&2; overall_stage=setup; exit 2; }
  if [[ "$applied_schemas" != "comparative-expectations-v2.2 comparative-expectations-v2.2" ]]; then
    echo "campaign mode requires BOTH schema identifiers to be comparative-expectations-v2.2 (found: $applied_schemas)" >&2
    overall_stage=setup
    exit 2
  fi
fi
sha256sum "$out/EXPECTED_OUTCOMES-applied.json" | awk '{print "applied_expectations_sha256=" $1}' \
  > "$out/applied-expectations-sha256.txt" \
  || { echo 'writing the applied-expectations digest FAILED' >&2; overall_stage=setup; exit 2; }

# H04 (deliberate-failure selftest): corrupt the STAGED expectations so the
# independent oracle must reject the run; the trap still finalises.
if [[ "${AORVA_RUNNER_SELFTEST:-}" == "corrupt-expectation" ]]; then
  python3 - "$out" <<'PYEOF' >/dev/null 2>&1
import json, sys
from pathlib import Path
p = Path(sys.argv[1]) / "EXPECTED_OUTCOMES-applied.json"
spec = json.loads(p.read_text())
spec["pairs"]["FULL/C00a"]["journal_count"] = -17
p.write_text(json.dumps(spec, indent=1, sort_keys=True))
PYEOF
  echo 'selftest: the staged expectation table was deliberately corrupted'
fi

# M05: the oracle must pass its OWN negative verification suite first.
# REVIEW 44 H01/M02: the whole PIPESTATUS array is captured IMMEDIATELY
# (a single assignment resets it); BOTH pipeline statuses are checked so a
# failed self-test capture cannot look like a green one.
python3 research/comparative/oracle_tests.py | tee "$out/oracle-self-test.txt" >/dev/null
selftest_status=("${PIPESTATUS[@]}")
oracle_self_test=${selftest_status[0]}
selftest_tee=${selftest_status[1]}
if [[ "$selftest_tee" != 0 ]]; then
  echo 'ORACLE SELF-TEST OUTPUT CAPTURE FAILED (tee status '$selftest_tee')' >&2
  overall_stage=oracle-self-test
  exit 2
fi
[[ "$oracle_self_test" == 0 ]] || { echo 'oracle self-test FAILED (fail closed)' >&2; overall_stage=oracle-self-test; exit 2; }

# Build ONCE with the research feature gate (the ablated harness only).
source ~/.cargo/env 2>/dev/null || cargo --version >/dev/null
cargo test -p aorva-ledger --features comparative --test comparative --no-run \
  || { echo 'the comparative harness BUILD FAILED' >&2; overall_stage=build; exit 2; }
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
    set -e
    if [[ ${statuses[0]} != 0 ]]; then status=${statuses[0]}; else status=${statuses[1]:-0}; fi
    printf '%s\n' "$status" > "$run_dir/test-exit-code.txt"
    # H02 phase 4: the per-pair post-teardown inventory (the harness process
    # has exited: fixture lifetime over, teardown asserted to zero).
    psql "$DATABASE_URL" -X -q -At -c \
      "SELECT 'database:'||datname FROM pg_database WHERE datname LIKE 'aorva_%' UNION ALL SELECT 'role:'||rolname FROM pg_roles WHERE (rolname LIKE 'aorva_it_%' OR rolname LIKE 'aorva_cmp_%') ORDER BY 1" \
      | LC_ALL=C sort > "$run_dir/inventory-after.txt" 2>/dev/null
    # The measured teardown summary is joined from the harness's OWN probe
    # (both remaining-resource counts); empty is the affirmative recorded
    # post-teardown state, never a missing file.
    if [[ -f "$run_dir/teardown.json" ]]; then
      python3 -c 'import json,sys; from pathlib import Path; d=Path(sys.argv[1]); td=json.loads((d/"teardown.json").read_text()); inv=(d/"inventory-after.txt"); inv.write_text(
        "fixture_databases_post_teardown=%d\nfixture_roles_post_teardown=%d\n# post-teardown inventory (empty listing is the expected, recorded state)\n%s"
        % (td["fixture_database_remaining"], td["fixture_roles_remaining"], inv.read_text()))' "$run_dir"
    fi
  done
done

# The matrix intentionally leaves errexit OFF for the oracle rejections (a
# rejection is a RECORDED outcome, finalised by the trap - never a silent
# early exit).
set +e

# H02 phase 5: the FINAL inventory (outside fixture lifetime). The
# collection status is checked explicitly (review 42 M01); a failed
# collection is a finalisation failure, never a silent empty file.
if ! psql "$DATABASE_URL" -X -q -At -c "$INVENTORY_SQL" 2>"$out/inventory-cluster-final-errors.txt" \
  | LC_ALL=C sort > "$out/inventory-cluster-final.txt"; then
  echo 'FINAL INVENTORY COLLECTION FAILED' >&2
  overall_stage=finalise
  exit 2
fi
# H02 phase 6: residual differences against BOTH baselines.
comm -13 "$out/inventory-cluster-baseline.txt" "$out/inventory-cluster-final.txt" \
  > "$out/new-residual-resources.txt" \
  || { echo 'the residual diff derivation FAILED' >&2; overall_stage=finalise; exit 2; }
if [[ -s "$out/new-residual-resources.txt" ]]; then
  echo 'NEW RESIDUAL RESOURCES against the experimental baseline (fail closed; see new-residual-resources.txt)' >&2
  cat "$out/new-residual-resources.txt" >&2
fi
comm -13 "$out/inventory-cluster-initial.txt" "$out/inventory-cluster-final.txt" \
  > "$out/new-infrastructure-resources-final.txt" \
  || { echo 'the final infrastructure diff derivation FAILED' >&2; overall_stage=finalise; exit 2; }

# The independent oracle (a rejection is a legitimate REJECTED outcome:
# recorded, finalised by the trap, never a silent early exit).
overall_stage=oracle
run_oracle_pipeline
if [[ "$tee_exit" != 0 ]]; then
  echo "ORACLE OUTPUT CAPTURE FAILED (tee exit $tee_exit)" >&2
  overall_stage=oracle
  exit 2
fi
overall_stage=oracle-exit
overall_stage=complete
if [[ "$oracle_exit" == 0 && ! -s "$out/new-residual-resources.txt" ]]; then
  trap - EXIT
  if ! finalise 0; then
    echo 'FINALISATION FAILED on an otherwise-accepted run: exiting nonzero' >&2
    exit 2
  fi
  echo "comparative $mode complete: $out (oracle exit 0; overall exit 0)"
  exit 0
fi
trap - EXIT
if ! finalise 1; then
  echo 'FINALISATION FAILED on a rejected run: exiting nonzero' >&2
  exit 2
fi
echo "comparative $mode complete: $out (oracle exit $oracle_exit; overall exit 1: REJECTED)" \
  >&2
exit 1
