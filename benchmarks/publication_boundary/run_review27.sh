#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C
[[ "${AORVA_CONFIRM_DISPOSABLE:-}" == YES ]] || { echo 'Confirm a dedicated disposable database with AORVA_CONFIRM_DISPOSABLE=YES' >&2; exit 2; }
: "${DATABASE_URL:?Set DATABASE_URL for the disposable PostgreSQL cluster}"
[[ $# == 1 && $1 == /* && ! -e $1 ]] || { echo 'Supply a new absolute output directory' >&2; exit 2; }
repo=$(git rev-parse --show-toplevel)
cd "$repo"
[[ -z $(git status --porcelain) ]] || { echo 'Require clean, reviewed checkout' >&2; exit 2; }
baseline=c0db96b695ec0c9360d2b8df408cd17242be5009
historical=3b0ceb4b0b8f15c3a9e6654c694379d6c64ae194
review29=ce2327b5df0067034e91d5c11dd6515febfb0d72
git merge-base --is-ancestor "$historical" HEAD || { echo 'Research baseline is not an ancestor' >&2; exit 2; }
# Review-28 scope (from the review-27 baseline): the harness and this
# evidence directory only.
git diff --quiet "$baseline" "$review29" -- . ':(exclude)crates/aorva-ledger/tests/integration.rs' ':(exclude)benchmarks/publication_boundary/**' || { echo 'Review-28-era scope violation' >&2; exit 2; }
# Review-29 authorised write set (migration 034 + the store admission
# boundary + the formal model + docs + the review-29 research record).
if ! git diff --quiet "$review29" HEAD -- \
  . \
  ':(exclude)crates/aorva-ledger/tests/integration.rs' \
  ':(exclude)benchmarks/publication_boundary/**' \
  ':(exclude)storage/migrations/034_review29_receipt_ordering.sql' \
  ':(exclude)storage/migrations/035_review30_receipt_selection_and_currency.sql' \
  ':(exclude)storage/migrations/036_review32_retained_stale_adverse.sql' \
  ':(exclude)storage/migrations/037_review33_retained_refusal_architecture.sql' \
  ':(exclude)storage/migrations/038_review35_authoritative_admission.sql' \
  ':(exclude)storage/migrations/039_review36_legacy_admission_revoke.sql' \
  ':(exclude)storage/schema.sql' \
  ':(exclude)crates/aorva-store/src/lib.rs' \
  ':(exclude)crates/aorva-store/tests/store.rs' \
  ':(exclude)proofs/check_model.py' \
  ':(exclude)proofs/model-results.txt' \
  ':(exclude)docs/FORMAL_REFINEMENT.md' \
  ':(exclude)research/review29/**' \
  ':(exclude)research/review30/**' \
  ':(exclude)research/review32/**' \
  ':(exclude)research/review33/**' \
  ':(exclude)research/review35/**' \
  ':(exclude)proofs/check_temporal_model.py' \
  ':(exclude).github/workflows/checks.yml' \
  ':(exclude)research/review29/REVOCATION_POLICY.md' \
  ':(exclude)README.md' \
  ':(exclude)docs/RESEARCH_EVIDENCE_MATRIX.md' \
  ':(exclude)examples/private-training/run_binding_pipeline.py'; then
  echo 'Change outside the review-29 authorised write set' >&2
  exit 2
fi
# The authoritative SQL changed only by migration 034 (forward-only).
git diff --quiet "$review29" HEAD -- 'storage/migrations/*.sql' \
  ':(exclude)storage/migrations/034_review29_receipt_ordering.sql' \
  ':(exclude)storage/migrations/035_review30_receipt_selection_and_currency.sql' \
  ':(exclude)storage/migrations/036_review32_retained_stale_adverse.sql' \
  ':(exclude)storage/migrations/037_review33_retained_refusal_architecture.sql' \
  ':(exclude)storage/migrations/038_review35_authoritative_admission.sql' \
  ':(exclude)storage/migrations/039_review36_legacy_admission_revoke.sql' \
  || { echo 'Historical migrations edited' >&2; exit 2; }
# And the review-30 write set extends the research record only: docs, the
# evidence probes, the model and the corrected SQL boundary.
review30=1e74eba
git merge-base --is-ancestor "$review30" HEAD || { echo 'Review-30 baseline is not an ancestor' >&2; exit 2; }
git diff --quiet "$historical" HEAD -- benchmarks/publication_boundary/results.json || { echo 'Historical result changed' >&2; exit 2; }
parent=$(realpath -e -- "$(dirname -- "$1")")
case "$parent/" in "$repo/"*) echo 'Output must be outside checkout' >&2; exit 2;; esac
out="$parent/$(basename -- "$1")"
mkdir -- "$out"
# Inventory only: use PostgreSQL catalogs, no adoption or destructive cleanup.
inventory() {
  psql "$DATABASE_URL" -X -v ON_ERROR_STOP=1 -At -c "SELECT 'database:'||datname FROM pg_database WHERE starts_with(datname,'aorva_l_') OR starts_with(datname,'aorva_t_') OR starts_with(datname,'aorva_p_') OR starts_with(datname,'aorva_r_') OR starts_with(datname,'aorva_bench_') OR starts_with(datname,'aorva_e2e_') UNION ALL SELECT 'role:'||rolname FROM pg_roles WHERE starts_with(rolname,'aorva_it_') OR starts_with(rolname,'aorva_rt_') OR starts_with(rolname,'aorva_bench_') ORDER BY 1" | LC_ALL=C sort
}
inventory > "$out/inventory-before.txt"
git rev-parse HEAD > "$out/source-commit.txt"
sha256sum crates/aorva-ledger/tests/integration.rs > "$out/harness-sha256.txt"
set +e
AORVA_REQUIRE_DB=1 AORVA_PUBEX_OUTPUT="$out/observations" cargo test -p aorva-ledger --test integration publication_boundary_experiments -- --nocapture 2>&1 | tee "$out/test.log"
statuses=("${PIPESTATUS[@]}")
status=${statuses[0]}
if [[ ${statuses[1]} != 0 && $status == 0 ]]; then status=${statuses[1]}; fi
set -e
printf '%s\n' "$status" > "$out/test-exit-code.txt"
inventory > "$out/inventory-after.txt"
comm -13 "$out/inventory-before.txt" "$out/inventory-after.txt" > "$out/new-residual-resources.txt"
[[ $status == 0 ]] || { echo 'Test failed; retain partial evidence' >&2; exit "$status"; }
[[ ! -s "$out/new-residual-resources.txt" ]] || { echo 'New residual resources found; inspect inventory' >&2; exit 1; }
python3 - "$out" <<'PY'
import hashlib,json,pathlib,sys
p=pathlib.Path(sys.argv[1]); doc=json.loads((p/'observations/results.json').read_text())
assert doc['complete'] is True and doc['all_assertions_passed'] is True
assert doc['tree_dirty'] is False
assert doc['source_commit']==(p/'source-commit.txt').read_text().strip()
assert doc['harness_sha256']==(p/'harness-sha256.txt').read_text().split()[0]
ids=set(f'F{i}-{c}' for i in (11,12,13) for c in 'ABC') | {'F14-A','F14-B'}
assert set(doc['scenarios'])==ids
assert all(v['assertion_result']=='PASS' and v['source_commit']==doc['source_commit'] and v['harness_sha256']==doc['harness_sha256'] for v in doc['scenarios'].values())
files=sorted(f for f in p.rglob('*') if f.is_file())
(p/'SHA256SUMS').write_text(''.join(f'{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(p)}\n' for f in files))
print('Eleven fresh scenarios, provenance and residual inventory verified.')
PY
