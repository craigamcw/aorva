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
git merge-base --is-ancestor "$historical" HEAD || { echo 'Research baseline is not an ancestor' >&2; exit 2; }
git diff --quiet "$baseline" HEAD -- . ':(exclude)crates/aorva-ledger/tests/integration.rs' ':(exclude)benchmarks/publication_boundary/**' || { echo 'Core implementation or other frozen files changed' >&2; exit 2; }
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
ids={f'F{i}-{c}' for i in (11,12,13) for c in 'ABC'}
assert set(doc['scenarios'])==ids
assert all(v['assertion_result']=='PASS' and v['source_commit']==doc['source_commit'] and v['harness_sha256']==doc['harness_sha256'] for v in doc['scenarios'].values())
files=sorted(f for f in p.rglob('*') if f.is_file())
(p/'SHA256SUMS').write_text(''.join(f'{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(p)}\n' for f in files))
print('Nine fresh scenarios, provenance and residual inventory verified.')
PY
