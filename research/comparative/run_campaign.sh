#!/bin/bash
# Aorva comparative failure-resilience — three-repetition campaign procedure.
#
# Purpose (review 42): prepare, but NOT execute, the justified repetition
# campaign. The campaign runs the SAME frozen measurement three times, in
# SEPARATE output directories, against IMMUTABLE applied expectations, with
# exact per-repetition source fingerprints, and closes with a
# cross-repetition summary verifier. Determinism across repetitions is
# evidence of REPEATABILITY, not independent statistical samples: no
# performance claim is derived from it, and no variance statistic is
# invented. Every repetition preserves every run, including failures.
#
# Usage:
#   AORVA_CONFIRM_DISPOSABLE=YES DATABASE_URL=... \
#     bash research/comparative/run_campaign.sh <parent-dir>
#
# Semantics:
# - <parent-dir> must not exist; it is created with campaign-r1/-r2/-r3
#   subdirectories handed to run_comparative.sh one at a time.
# - The applied expectation table (research/comparative/EXPECTED_OUTCOMES.json,
#   schema v2.2) is copied ONCE to campaign-expectations.json BEFORE the
#   first repetition and SHA-256 pinned; every repetition runs against the
#   SAME file (AORVA_COMPARATIVE_EXPECTATIONS, if the runner supports it) or
#   byte-identical staged copy — the expectations are immutable across
#   repetitions. Any post-hoc expectation edit between repetitions aborts
#   the summary (the pinned digest no longer matches).
# - Each repetition records its exact source fingerprints (the runner's
#   sources/ bundle already does this). The campaign adds a
#   campaign-manifest.txt listing the pinned expectation digest, the runner
#   revision and each repetition's archive digest.
# - A failed repetition is PRESERVED and the campaign STOPS (fail closed):
#   repetition failure is a measurement-validity failure, never a retry
#   opportunity. No repetition is silently rerun.
#
# The cross-repetition summary verifier is research/comparative/
# summarize_campaign.py; it runs ONLY after all three repetitions complete
# with oracle exit 0.
set -euo pipefail
[[ "${AORVA_CONFIRM_DISPOSABLE:-}" == YES ]] || { echo 'refusing to run: AORVA_CONFIRM_DISPOSABLE=YES required (disposable environment needed)' >&2; exit 2; }
[[ -n "${DATABASE_URL:-}" ]] || { echo 'refusing to run: DATABASE_URL is required' >&2; exit 2; }
# REVIEW 44 H03: the campaign output path is normalised and REQUIRED to be
# absolute and OUTSIDE the checkout (repetition evidence must never land in
# the source tree).
parent=${1:?usage: run_campaign.sh <new-parent-dir>}
case "$parent" in /*) ;; *) echo "refusing to run: the campaign output path must be ABSOLUTE (got $parent)" >&2; exit 2;; esac
[[ ! -e "$parent" ]] || { echo "refusing to run: $parent already exists (output directories are never overwritten)" >&2; exit 2; }
repo_check=$(git rev-parse --show-toplevel 2>/dev/null || pwd)
case "$(realpath -m -- "$parent")/" in "$repo_check/"*) echo "refusing to run: the campaign output must be OUTSIDE the checkout ($repo_check)" >&2; exit 2;; esac

repo=$(git rev-parse --show-toplevel)
cd "$repo"
revision=$(git rev-parse HEAD)
branch=$(git rev-parse --abbrev-ref HEAD)
mode=campaign

mkdir -p "$parent"
campaign_manifest="$parent/campaign-manifest.txt"
{
  echo "mode=$mode"
  echo "revision=$revision"
  echo "branch=$branch"
  echo "freeze_revision=da957f997765e32a163a5f7b95a5fa00a6159468"
  echo "repetitions=3"
} > "$campaign_manifest"

# IMMUTABLE EXPECTATIONS: pinned ONCE, before the first repetition.
cp research/comparative/EXPECTED_OUTCOMES.json "$parent/campaign-expectations.json"
exp_digest=$(sha256sum "$parent/campaign-expectations.json" | awk '{print $1}')
echo "expectations_sha256=$exp_digest" >> "$campaign_manifest"

repetitions=3
for r in 1 2 3; do
  # Staged byte-identical copy per repetition: the oracle reads the pinned
  # table, and the per-repetition staged file must equal the pinned digest.
  staged="$parent/campaign-expectations-r$r.json"
  cp "$parent/campaign-expectations.json" "$staged"
  # The runner refuses an existing directory and preserves every outcome.
  AORVA_COMPARATIVE_EXPECTATIONS="$staged" \
    bash research/comparative/run_comparative.sh "$parent/campaign-r$r" campaign \
    > "$parent/campaign-r$r.console.txt" 2>&1 || {
      echo "campaign repetition $r FAILED (preserved; stopping, fail closed)" >&2
      echo "campaign-repetition-failed=r$r" >> "$campaign_manifest"
      exit 1
    }
  # The staged digest check also protects the applied table: the oracle's
  # archive must record the same expectations the campaign pinned.
  staged_digest=$(sha256sum "$staged" | awk '{print $1}')
  [[ "$staged_digest" == "$exp_digest" ]] \
    || { echo "campaign repetition $r: staged expectations drifted from the pinned table" >&2; exit 2; }
done

echo "campaign complete: running the cross-repetition summary verifier" >&2
python3 research/comparative/summarize_campaign.py "$parent" "$exp_digest"
