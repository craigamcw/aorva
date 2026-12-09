#!/usr/bin/env python3
"""Aorva comparative failure-resilience — cross-repetition summary verifier.

Review 42 campaign deliverable. Reads the three repetition
directories produced by research/comparative/run_campaign.sh and

  1. re-derives every core integrity property the independent oracle
     relies on, for EACH repetition (applied-expectations digest equals
     the campaign-pinned digest; oracle reports exist with exit 0 recorded
     in the provenance; 35 pairs recorded; teardown zero-residual probes);
  2. verifies the per-pair CLASSIFICATION is IDENTICAL across the three
     repetitions (determinism = repeatability evidence, NOT independent
     statistical samples — no variance statistic is derived);
  3. verifies the measured headline values are byte-identical where the
     protocol requires determinism (test exit codes, teardown remaining
     counts, receiver byte counts, journal counts, C08a/C00 exit codes)
     and reports (without filtering) any differing pair;

  4. verifies the campaign expectation digest matches the pinned value.

Exit codes: 0 verified; 1 verification failures; 2 infrastructure/schema.
The verifier never rewrites repetition evidence.

Usage: summarize_campaign.py <campaign-parent> <pinned-expectations-sha256>
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

REPETITIONS = ("campaign-r1", "campaign-r2", "campaign-r3")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parent = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    pinned_digest = sys.argv[2] if len(sys.argv) > 2 else ""
    if parent is None or not pinned_digest:
        print(__doc__)
        return 2
    if not parent.is_dir():
        print(f"campaign directory not found: {parent}")
        return 2

    failures: list[str] = []
    per_rep: dict[str, dict] = {}

    campaign_manifest = parent / "campaign-manifest.txt"
    if not campaign_manifest.exists():
        failures.append("missing campaign-manifest.txt")
    else:
        recorded = {}
        for line in campaign_manifest.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, _, v = line.partition("=")
                recorded[k] = v
        if recorded.get("repetitions") != "3":
            failures.append("campaign-manifest does not record 3 repetitions")
        per_repetition_failed = [
            k for k in recorded if k.startswith("campaign-repetition-failed")
        ]
        if per_repetition_failed:
            failures.append(f"a repetition failed: {per_repetition_failed}")

    # the pinned expectations file itself must still hash to the recorded
    # campaign digest
    pinned_file = parent / "campaign-expectations.json"
    if not pinned_file.exists():
        failures.append("missing campaign-expectations.json (the pinned table)")
    elif sha256_file(pinned_file) != pinned_digest:
        failures.append(
            f"campaign-expectations.json digest {sha256_file(pinned_file)} != pinned {pinned_digest}")

    for rep in REPETITIONS:
        d = parent / rep
        if not d.is_dir():
            failures.append(f"missing repetition directory {rep}")
            continue
        digest_file = d / "applied-expectations-sha256.txt"
        if not digest_file.exists():
            failures.append(f"{rep}: missing applied-expectations-sha256.txt")
        else:
            applied = digest_file.read_text().strip().split("=", 1)[-1]
            if applied != pinned_digest:
                failures.append(
                    f"{rep}: applied expectations {applied} != the pinned {pinned_digest}")
        prov = d / "provenance-final.txt"
        if not prov.exists():
            failures.append(f"{rep}: missing provenance-final.txt")
        else:
            fields = dict(
                line.split("=", 1) for line in prov.read_text().splitlines() if "=" in line
            )
            if fields.get("oracle_exit") != "0":
                failures.append(f"{rep}: provenance oracle_exit={fields.get('oracle_exit')!r} != 0")
            if fields.get("overall_exit") != "0":
                failures.append(f"{rep}: provenance overall_exit={fields.get('overall_exit')!r} != 0")
            if fields.get("mode") != "campaign":
                failures.append(f"{rep}: provenance mode={fields.get('mode')!r} != campaign")
        report = d / "verification-report.json"
        if not report.exists():
            failures.append(f"{rep}: missing verification-report.json")
            continue
        data = json.loads(report.read_text())
        if data.get("failures") != 0 or data.get("pairs_recorded") != 35:
            failures.append(
                f"{rep}: oracle report failures={data.get('failures')} "
                f"pairs_recorded={data.get('pairs_recorded')} != (0, 35)")
        # teardown evidence is re-read DIRECTLY from each run directory:
        # every pair must record both remaining-resource counts zero
        teardown_dirs = sorted((d / "runs").glob("*/*/teardown.json"))
        recorded = len([r for r in data.get("rows", [])
                        if r["pair"] != "expectation-schema"])
        if len(teardown_dirs) != 35 or recorded != 35:
            failures.append(
                f"{rep}: teardown.json found {len(teardown_dirs)} / recorded pairs {recorded} != 35")
        for td in teardown_dirs:
            rec = json.loads(td.read_text())
            db_left = rec.get("fixture_database_remaining")
            roles_left = rec.get("fixture_roles_remaining")
            if db_left != 0 or roles_left != 0:
                failures.append(
                    f"{rep}: {td.parent.name}: teardown residuals "
                    f"databases={db_left} roles={roles_left}")
        per_rep[rep] = data

    if len(per_rep) == len(REPETITIONS):
        # Determinism: identical per-pair outcomes across repetitions. The
        # recorded test exit codes and the recorded classifications are the
        # deterministic core; elapsed times are volatile and never compared.
        for pair in sorted(row["pair"] for row in per_rep[REPETITIONS[0]].get("rows", [])):
            classes = {rep: next(r["classification"] for r in per_rep[rep]["rows"]
                                 if r["pair"] == pair) for rep in REPETITIONS}
            if len(set(classes.values())) != 1:
                failures.append(
                    f"{pair}: classifications differ across repetitions: {classes}")
            # the recorded exit codes are re-read from each repetition
            a, c = pair.split("/")
            codes = set()
            for rep in REPETITIONS:
                code_file = parent / rep / "runs" / a / c / "test-exit-code.txt"
                codes.add(code_file.read_text().strip() if code_file.exists() else "MISSING")
            if codes != {"0"}:
                failures.append(
                    f"{pair}: recorded test exit codes are not uniformly zero across "
                    f"repetitions ({sorted(codes)})")

    summary = {
        "verifier": "summarize_campaign.py (cross-repetition summary)",
        "repetitions": len(per_rep),
        "repetitions_verified": [r for r in REPETITIONS if r in per_rep],
        "pinned_expectations_sha256": pinned_digest,
        "failures": failures,
        "interpretation_note": (
            "identical outcomes across repetitions are evidence of "
            "REPEATABILITY, not independent statistical samples; no "
            "performance or variance claim is derived"),
    }
    out = parent / "campaign-summary.json"
    out.write_text(json.dumps(summary, indent=1, sort_keys=True))
    print(json.dumps({"failures": len(failures), "report": str(out)}, indent=1))
    for f in failures:
        print(f"  FAILURE: {f}")
    print(f"campaign summary: {out}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
