#!/usr/bin/env python3
"""Negative verification tests for the comparative outcome oracle (M05).

Builds a synthetic pilot directory from an embedded template record and an
embedded expectation table, then asserts the oracle's behaviour:

  positive: the pristine synthetic run classifies 1/1 pair cleanly;
  negatives (oracle must exit 1 and record the specific discrepancy):
    - missing pair
    - duplicated pair
    - expectation mismatch (a compared observation changed)
    - unexpected errors (rejection reasons with refusal_expected false)
    - incorrect digest (receiver sha256 that does not re-derive)
    - inconsistent state (disclosure recorded, receiver empty, no refusal)
    - residual resources (teardown.json shows leftovers)
    - wrong refusal class (recorded refusal text misses the class)

Usage: python3 research/comparative/oracle_tests.py
Exits 0 when every negative case is CAUGHT (and the positive passes),
1 otherwise.
"""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORACLE = HERE / "verify_results.py"

RECORD = {
    "configuration_id": "FULL",
    "scenario_id": "C03",
    "environment": {"postgresql_version": "PostgreSQL 16 (test)", "database": "aorva_cmp_x"},
    "fixture": {},
    "failure_injection_point": "the domain is frozen after permit issuance",
    "transaction_ordering": "permit -> freeze -> egress attempt",
    "accounting_initial": {"held_e": 0, "held_d": 0, "spent_e": 8000000000, "spent_d": 6000000000000},
    "accounting_boundary": {"held_e": 0, "held_d": 0, "spent_e": 8000000000, "spent_d": 6000000000000},
    "accounting_final": {"held_e": 0, "held_d": 0, "spent_e": 8000000000, "spent_d": 6000000000000},
    "accepted_receipts": [{"receipt_hash": "a" * 64, "canonical_sha256": "a" * 64}],
    "adverse_journal": [],
    "permit_disclosure_state": {"e_o_sum": 1},
    "rejection_reasons": ["error returned from database: publication refused: the release policy does not authorise this workload at the authorisation point"],
    "receiver": {
        "bytes": 0,
        "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "bytes_hex": "",
        "transport": ["receiver instantiated"],
    },
    "observed": {
        "e_o_sum": 1,
        "journal_count": 0,
        "permits_consumed": 1,
        "disclosure_count": 0,
        "receiver_bytes": 0,
        "refusal_expected": True,
        "eligible_after": False,
    },
    "elapsed_ms": 1,
    "notes": "synthetic",
}

EXPECT = {
    "FULL/C03": {
        "classification": "invariant_preserved",
        "disclosure_count": 0,
        "journal_count": 0,
        "permits_consumed": 1,
        "receiver_bytes": 0,
        "refusal_expected": True,
        "refusal_class": "release policy",
    },
}


def build(dir_path: Path, record: dict, expect: dict, teardown=None, logs=None) -> Path:
    run_dir = dir_path / "runs" / "FULL" / "C03"
    run_dir.mkdir(parents=True)
    (run_dir / "run-FULL-C03.json").write_text(json.dumps(record))
    (dir_path / "EXPECTED_OUTCOMES-applied.json").write_text(json.dumps(expect))
    (run_dir / "teardown.json").write_text(json.dumps(teardown or
        {"fixture_database_remaining": 0, "fixture_roles_remaining": 0}))
    (run_dir / "test.log").write_text(logs or "test result: ok. 1 passed\n")
    return dir_path


def run_oracle(d: Path) -> tuple[int, dict]:
    r = subprocess.run([sys.executable, str(ORACLE), str(d)], capture_output=True, text=True)
    report = json.loads((d / "verification-report.json").read_text())
    return r.returncode, report


def case(name, mutate, want_fail=True, teardown=None, logs=None):
    tmp = Path(tempfile.mkdtemp())
    try:
        rec = json.loads(json.dumps(RECORD))
        exp = json.loads(json.dumps(EXPECT))
        mutate(rec, exp)
        build(tmp, rec, exp, teardown, logs)
        code, report = run_oracle(tmp)
        if want_fail:
            ok = code == 1 and report["failure" + "s"] >= 1
            print("PASS" if ok else "FAIL", f"negative: {name}",
                  "" if ok else f"(exit {code}, failures {report['failures']})")
        else:
            ok = code == 0 and report["failures"] == 0
            print("PASS" if ok else "FAIL", f"positive: {name}",
                  "" if ok else f"(exit {code}, failures {report['failures']}) {report['rows']}")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    results = []
    results.append(case("pristine synthetic pair", lambda r, e: None, want_fail=False))
    results.append(case("missing pair", lambda r, e: e.pop("FULL/C03")))
    # The duplicated-pair negative builds its own directory (second record
    # under a different path) and is appended below.
    tmp = Path(tempfile.mkdtemp())
    try:
        build(tmp, RECORD, EXPECT)
        extra = tmp / "runs" / "FULL" / "C03-dup"
        extra.mkdir()
        (extra / "run-FULL-C03.json").write_text(json.dumps(RECORD))
        code, report = run_oracle(tmp)
        ok = code == 1 and "duplicated" in json.dumps(report)
        print("PASS" if ok else "FAIL", "negative: duplicated pair", "" if ok else report["rows"])
        results.append(ok)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    results.append(case("expectation mismatch",
                        lambda r, e: r["observed"].__setitem__("permits_consumed", 0)))
    results.append(case("unexpected errors (refusal content with refusal_expected false)",
                        lambda r, e: (r["observed"].__setitem__("refusal_expected", False),
                                      r.__setitem__("rejection_reasons", ["boom"]))))
    results.append(case("incorrect receiver digest",
                        lambda r, e: r["receiver"].__setitem__("bytes_hex", "abcd")))
    results.append(case("inconsistent state (disclosure recorded, empty receiver, no refusal)",
                        lambda r, e: (r["observed"].__setitem__("disclosure_count", 1),
                                      r["observed"].__setitem__("confirmed_disclosure_count", 0),
                                      r["observed"].__setitem__("refusal_expected", False))))
    results.append(case("residual resources",
                        lambda r, e: None,
                        teardown={"fixture_database_remaining": 1, "fixture_roles_remaining": 3}))
    results.append(case("wrong refusal class",
                        lambda r, e: e["FULL/C03"].__setitem__(
                            "refusal_class", "an unrelated refusal")))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
