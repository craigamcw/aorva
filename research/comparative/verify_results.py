#!/usr/bin/env python3
"""Independent outcome oracle for the comparative failure-resilience study.

Reads the run records produced by the comparative harness (one JSON per
(configuration, scenario) pair inside AORVA_COMPARATIVE_OUTPUT) and checks
them against research/comparative/EXPECTED_OUTCOMES.json - the expectation
table derived INDEPENDENTLY of the implementation under test.

The verifier:
  - treats a missing/crashed run as an INFRASTRUCTURE OR EXPERIMENTAL
    FAILURE (never a security outcome);
  - compares only RECORDED OBSERVATIONS (receiver bytes, counts, refusals,
    deltas) against the expectation table's predicate values;
  - reports, for every pair, the classification:
      invariant_preserved | expected_violation | observed_limitation
      plus infrastructure_or_experimental_failure;
  - exits non-zero when ANY pair is missing, crashed, or its observations
    disagree with the expectation table.

Usage: verify_results.py <output-dir>
"""
import hashlib
import json
import sys
from pathlib import Path


def main() -> int:
    out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    expectations_path = out_dir / "EXPECTED_OUTCOMES-applied.json"
    if not expectations_path.exists():
        expectations_path = Path(__file__).resolve().parent / "EXPECTED_OUTCOMES.json"
    expectations = json.loads(expectations_path.read_text())

    run_files = sorted(out_dir.rglob("run-*.json"))
    rows = []
    failures = 0
    for path in run_files:
        rec = json.loads(path.read_text())
        cfg, scen = rec["configuration_id"], rec["scenario_id"]
        key = f"{cfg}/{scen}"
        exp = expectations.get(key)
        row = {
            "pair": key,
            "classification": rec.get("classification", ""),
            "elapsed_ms": rec.get("elapsed_ms"),
        }
        if exp is None:
            row["discrepancy"] = "no expectation table entry (unexpected pair)"
            failures += 1
            rows.append(row)
            continue
        mismatches = []
        observed = rec.get("observed", {})
        # Only the recorded-observation keys are compared; 'classification'
        # and 'note' are metadata/documentation.
        comparable = ("e_o_sum", "journal_count", "permits_consumed",
                      "disclosure_count", "confirmed_disclosure_count",
                      "ledger_events_for_receipt", "outstanding_obligations",
                      "receiver_bytes", "refusal_expected", "eligible_after",
                      "charged_vs_executed_delta_e", "charged_vs_executed_delta_d",
                      "held_residue_e", "held_residue_d")
        for field, want in exp.items():
            if field in ("classification", "note"):
                continue
            assert field in comparable, f"expectation field {field!r} is not a recorded observation"
            got = observed.get(field, "<absent>")
            if got != want:
                mismatches.append({"field": field, "expected": want, "observed": got})
        if mismatches:
            row["discrepancy"] = mismatches
            row["classification"] = "expectation_mismatch"
            failures += 1
        else:
            row["classification"] = exp["classification"]
        rows.append(row)

    expected_pairs = set(expectations)
    seen_pairs = {f"{json.loads(p.read_text())['configuration_id']}/"
                  f"{json.loads(p.read_text())['scenario_id']}" for p in run_files}
    missing = sorted(expected_pairs - seen_pairs)
    for m in missing:
        failures += 1
        rows.append({"pair": m, "classification": "infrastructure_or_experimental_failure",
                     "discrepancy": "no run record"})

    report = {
        "runner": "verify_results.py (independent oracle)",
        "expectations_source": str(expectations_path),
        "pairs_recorded": len(run_files),
        "pairs_expected": len(expectations),
        "failures": failures,
        "classification_counts": {},
        "rows": rows,
    }
    for row in rows:
        c = row["classification"]
        report["classification_counts"][c] = report["classification_counts"].get(c, 0) + 1
    out = out_dir / "verification-report.json"
    out.write_text(json.dumps(report, indent=1, sort_keys=True))
    print(json.dumps({"pairs_recorded": report["pairs_recorded"],
                      "pairs_expected": report["pairs_expected"],
                      "failures": failures,
                      "classification_counts": report["classification_counts"]},
                     indent=1))
    print(f"verification report: {out}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
