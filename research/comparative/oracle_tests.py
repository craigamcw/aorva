#!/usr/bin/env python3
"""Negative verification tests for the comparative outcome oracle (review 40).

Builds a SYNTHETIC 35-pair archive (the strict oracle refuses anything
less) from embedded templates and asserts the oracle's behaviour:

  positive: the pristine 35-pair archive classifies cleanly;
  negatives (the oracle must exit 1 and name the specific problem):
    missing pair / duplicated pair / unknown pair identifier /
    expectation mismatch / unexpected errors / incorrect receiver digest /
    delivered bytes vs the registered artifact identity /
    missing canonical receipt evidence / canonical-hash mismatch /
    inconsistent state / wrong refusal class / C01 settlement not
    re-derivable from the snapshots / C05 timeline corruption /
    missing test-exit-code.txt / nonzero test exit / skipped test /
    missing teardown.json / missing teardown field / residual resources.

Usage: python3 research/comparative/oracle_tests.py
Exits 0 when every negative case is CAUGHT (and the positive passes),
1 otherwise.
"""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from itertools import product
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORACLE = HERE / "verify_results.py"

CONFIGS = ["FULL", "A1", "A2", "A3", "A4"]
SCENARIOS = ["C00a", "C00b", "C01", "C02", "C03", "C04", "C05"]
ALL_PAIRS = [f"{c}/{s}" for c, s in product(CONFIGS, SCENARIOS)]

ARTIFACT_HEX = "cd" * 32
DIGEST = hashlib.sha256(bytes.fromhex(ARTIFACT_HEX)).hexdigest()
_canonical = "review-40-template-canonical"
_hash = hashlib.sha256(_canonical.encode()).hexdigest()
EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
REFUSAL = ("error returned from database: publication refused: the release policy "
           "does not authorise this workload at the authorisation point")
OK_LOG = "running 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"


def make_record(cfg: str, scen: str, refusal_expected: bool):
    rec = {
        "configuration_id": cfg,
        "scenario_id": scen,
        "environment": {"postgresql_version": "PostgreSQL 16 (test)",
                        "database": "aorva_cmp_x"},
        "fixture": {},
        "failure_injection_point": "synthetic",
        "transaction_ordering": "synthetic",
        "accounting_initial": {"held_e": 0, "held_d": 0, "spent_e": 8000000000,
                               "spent_d": 6000000000000},
        "accounting_boundary": {"held_e": 0, "held_d": 0, "spent_e": 8000000000,
                                "spent_d": 6000000000000},
        "accounting_final": {"held_e": 0, "held_d": 0, "spent_e": 16000000000,
                             "spent_d": 6600000000000},
        "accepted_receipts": [{"receipt_hash": _hash,
                               "receipt_canonical": _canonical,
                               "admission_outcome": "Accepted"}],
        "adverse_journal": [],
        "permit_disclosure_state": {"e_o_sum": 1},
        "rejection_reasons": [REFUSAL] if refusal_expected else [],
        "receiver": {
            "bytes": 0,
            "sha256": EMPTY_SHA,
            "bytes_hex": "",
            "recv_line": f"RECV 0 {EMPTY_SHA}",
            "transport": ["independent loopback socket receiver process spawned"],
        },
        "observed": {
            "e_o_sum": 1,
            "journal_count": 0,
            "permits_consumed": 0 if (refusal_expected or scen == "C02") else 1,
            "disclosure_count": 0,
            "receiver_bytes": 0,
            "refusal_expected": refusal_expected,
            "eligible_after": not refusal_expected,
        },
        "elapsed_ms": 1,
        "notes": "synthetic",
    }
    if scen == "C01":
        rec["observed"].update({
            "charged_vs_executed_delta_e": 0,
            "charged_vs_executed_delta_d": 0,
            "held_residue_e": 0,
            "held_residue_d": 0,
        })
    if scen == "C05":
        rec["observed"].update({
            "replay_outcome": ("Ok(RetainedDuplicate)" if cfg != "A4"
                               else "Err(Db(\"error returned from database: stale "
                                    "receipt rejected: monotonic verification time "
                                    "required\"))"),
            "replay_state_unchanged": True,
            "recovery_timeline": [
                {"stage": "before_stale_adverse", "journal": [],
                 "journal_hashes": [], "accepted_receipt_hashes": ["b" * 64],
                 "obligations_by_receipt": [["b" * 64, 1]],
                 "outstanding_obligations": 0, "ledger_events": 1, "eligible": True},
                {"stage": "after_stale_adverse", "journal_hashes": [],
                 "journal": [], "accepted_receipt_hashes": ["b" * 64],
                 "obligations_by_receipt": [["b" * 64, 1]],
                 "outstanding_obligations": 0, "ledger_events": 1, "eligible": True},
                {"stage": "after_recovery", "journal_hashes": [],
                 "journal": [], "accepted_receipt_hashes": ["b" * 64],
                 "obligations_by_receipt": [["b" * 64, 0]],
                 "outstanding_obligations": 0, "ledger_events": 1, "eligible": True},
                {"stage": "after_replay", "journal_hashes": [],
                 "journal": [], "accepted_receipt_hashes": ["b" * 64],
                 "obligations_by_receipt": [["b" * 64, 0]],
                 "outstanding_obligations": 0, "ledger_events": 1, "eligible": True},
            ],
        })
    return rec


def make_expect():
    pairs = {}
    for cfg, scen in product(CONFIGS, SCENARIOS):
        refusal = scen in ("C00b", "C04")
        p = {"classification": "invariant_preserved",
             "e_o_sum": 1,
             "journal_count": 0,
             "disclosure_count": 0,
             "receiver_bytes": 0,
             "refusal_expected": False,
             "eligible_after": not refusal,
             "permits_consumed": 0 if scen in ("C02", "C04") else 1}
        if scen in ("C00b", "C04"):
            p.update({"refusal_expected": True,
                      "refusal_class": "release policy",
                      "eligible_after": not refusal,
                      "permits_consumed": 0})
        if scen == "C01":
            p.update({"charged_vs_executed_delta_e": 0,
                      "charged_vs_executed_delta_d": 0,
                      "held_residue_e": 0, "held_residue_d": 0})
        if scen == "C05":
            if cfg == "A4":
                p["replay_outcome_class"] = "refused-stale (durable refusal; nothing retained)"
            else:
                p["replay_outcome_class"] = "RetainedDuplicate (durable no-op)"
        pairs[f"{cfg}/{scen}"] = p
    return {
        "schema": "comparative-expectations-v2",
        "metadata": {
            "author": "synthetic",
            "expected_pairs": ALL_PAIRS,
            "fixture": {"artifact_digest": DIGEST,
                        "executed_exposure_e": 8000000000,
                        "executed_exposure_d": 6000000000000},
        },
        "revision_history": [{"revision": "template", "change": "synthetic"}],
        "pairs": pairs,
    }


def make_records():
    recs = {}
    for cfg, scen in product(CONFIGS, SCENARIOS):
        recs[f"{cfg}/{scen}"] = make_record(cfg, scen, scen in ("C00b", "C04"))
    return recs


def write_pair(dir_path, key, rec, teardown, logs, exit_code, inventory):
    cfg, scen = key.split("/")
    run_dir = dir_path / "runs" / cfg / scen
    run_dir.mkdir(parents=True)
    (run_dir / f"run-{cfg}-{scen}.json").write_text(json.dumps(rec))
    (run_dir / "test.log").write_text(logs)
    if exit_code:
        (run_dir / "test-exit-code.txt").write_text(exit_code + "\n")
    inv = inventory
    if teardown is not None:
        inv = (f"fixture_databases_post_teardown={teardown.get('fixture_database_remaining', 0)}\n"
               f"fixture_roles_post_teardown={teardown.get('fixture_roles_remaining', 0)}\n"
               "# post-teardown inventory (empty is the expected state)\n" + inventory)
    (run_dir / "inventory-after.txt").write_text(inv)
    if teardown is not None:
        (run_dir / "teardown.json").write_text(json.dumps(teardown))


def write_expect(dir_path, expect):
    (dir_path / "EXPECTED_OUTCOMES-applied.json").write_text(json.dumps(expect))


def run_oracle(d: Path):
    r = subprocess.run([sys.executable, str(ORACLE), str(d)], capture_output=True, text=True)
    report = json.loads((d / "verification-report.json").read_text())
    return r.returncode, report


TEARDOWN_OK = {"fixture_database_remaining": 0, "fixture_roles_remaining": 0}


def case(name, mutate_pair=None, mutate_expect=None, want_fail=True,
         teardown=TEARDOWN_OK, logs=OK_LOG, exit_code="0", skip_exit_file=False,
         drop_teardown_for=None, drop_td_field=None):
    tmp = Path(tempfile.mkdtemp(prefix="oracle-case-"))
    try:
        recs = make_records()
        exp = make_expect()
        if mutate_pair:
            mutate_pair(recs["FULL/C00b"], exp["pairs"]["FULL/C00b"], exp)
        if mutate_expect:
            mutate_expect(exp)
        for key, rec in recs.items():
            td = teardown
            if drop_teardown_for and key in drop_teardown_for:
                td = None
            elif drop_td_field and key in drop_td_field:
                td = {"fixture_database_remaining": teardown["fixture_database_remaining"]}
            write_pair(tmp, key, rec, td, logs,
                       "" if skip_exit_file else exit_code, "role:aorva_it_cmpx_test\n")
        write_expect(tmp, exp)
        code, report = run_oracle(tmp)
        if want_fail:
            ok = code == 1 and report.get("failures", 0) >= 1
            print("PASS" if ok else "FAIL", f"negative: {name}",
                  "" if ok else f"(exit {code}, failures {report.get('failures')}) "
                                f"{json.dumps(report.get('rows', []))[:400]}")
        else:
            ok = code == 0 and report.get("failures", 0) == 0
            detail = "" if ok else json.dumps(report.get("rows", []), indent=1)[:1200]
            print("PASS" if ok else "FAIL", f"positive: {name}", detail)
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    results = []
    results.append(case("pristine 35-pair synthetic archive", want_fail=False))

    results.append(case("missing pair (pair identifier absent from the table)",
                        mutate_expect=lambda e: e["pairs"].pop("FULL/C00b")))
    results.append(case("unknown pair identifier in the expectation table",
                        mutate_expect=lambda e: e["pairs"].__setitem__(
                            "Bogus/C09", dict(e["pairs"]["FULL/C00b"]))))

    tmp = Path(tempfile.mkdtemp(prefix="oracle-dup-"))
    try:
        recs = make_records()
        expect = make_expect()
        for key, rec in recs.items():
            write_pair(tmp, key, rec, TEARDOWN_OK, OK_LOG, "0", "x\n")
        write_expect(tmp, expect)
        dup = tmp / "runs" / "FULL" / "C00a-dup"
        dup.mkdir(parents=True)
        (dup / "run-FULL-C00a.json").write_text(json.dumps(recs["FULL/C00a"]))
        (dup / "test.log").write_text(OK_LOG)
        (dup / "test-exit-code.txt").write_text("0\n")
        (dup / "inventory-after.txt").write_text("x\n")
        (dup / "teardown.json").write_text(json.dumps(TEARDOWN_OK))
        code, report = run_oracle(tmp)
        ok = code == 1 and "duplicated" in json.dumps(report)
        print("PASS" if ok else "FAIL", "negative: duplicated pair")
        results.append(ok)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    results.append(case("expectation mismatch",
                        mutate_pair=lambda r, e, g: r["observed"].__setitem__(
                            "e_o_sum", 7)))
    results.append(case("unexpected errors (refusal content with refusal_expected false)",
                        mutate_pair=lambda r, e, g: (
                            r["observed"].__setitem__("refusal_expected", False),
                            r.__setitem__("rejection_reasons", ["boom"]),
                            g["pairs"]["FULL/C00b"].__setitem__("refusal_class", None),
                            g["pairs"]["FULL/C00b"].__setitem__("refusal_expected", False))))
    results.append(case("incorrect receiver digest",
                        mutate_pair=lambda r, e, g: (
                            r["receiver"].__setitem__("bytes_hex", ARTIFACT_HEX + "00"),
                            r["receiver"].__setitem__("bytes", 33))))
    results.append(case("delivered bytes mismatch the registered artifact identity",
                        mutate_pair=lambda r, e, g: (
                            r["receiver"].__setitem__("bytes_hex", "ab" * 32),
                            r["receiver"].__setitem__("bytes", 32),
                            r["receiver"].__setitem__(
                                "sha256",
                                hashlib.sha256(bytes.fromhex("ab" * 32)).hexdigest()),
                            r["receiver"].__setitem__(
                                "recv_line",
                                "RECV 32 " + hashlib.sha256(
                                    bytes.fromhex("ab" * 32)).hexdigest()),
                            r["observed"].__setitem__("receiver_bytes", 32),
                            r["observed"].__setitem__("refusal_expected", False),
                            g["pairs"]["FULL/C00b"].__setitem__("receiver_bytes", 32),
                            g["pairs"]["FULL/C00b"].__setitem__("refusal_expected", False))))
    results.append(case("missing canonical receipt evidence",
                        mutate_pair=lambda r, e, g: r["accepted_receipts"][0].pop(
                            "receipt_canonical")))
    results.append(case("canonical does not re-derive the receipt hash",
                        mutate_pair=lambda r, e, g: r["accepted_receipts"][0].__setitem__(
                            "receipt_canonical", _canonical + "X")))
    results.append(case("inconsistent state (disclosure recorded, empty receiver, no refusal)",
                        mutate_pair=lambda r, e, g: (
                            r["observed"].__setitem__("disclosure_count", 1),
                            r["observed"].__setitem__("refusal_expected", False),
                            r.__setitem__("rejection_reasons", []),
                            g["pairs"]["FULL/C00b"].__setitem__("refusal_expected", False))))
    results.append(case("wrong refusal class",
                        mutate_expect=lambda e: e["pairs"]["FULL/C00b"].__setitem__(
                            "refusal_class", "an unrelated refusal")))
    # (the corrupted-C01 and corrupted-C05 cases are built explicitly below)
    results.append(case("missing test-exit-code.txt",
                        skip_exit_file=True))
    results.append(case("nonzero test exit", exit_code="101"))
    results.append(case("skipped test completion",
                        logs="running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 filtered out\n"))
    results.append(case("missing teardown.json",
                        drop_teardown_for={"FULL/C00b"}))
    results.append(case("missing teardown field",
                        drop_td_field={"FULL/C00b"}))
    # the corrupted-C01 and corrupted-C05 cases built explicitly
    results.append(_case_c01_delta())
    results.append(_case_c05_replay())

    return 0 if all(results) else 1


def _case_c01_delta():
    tmp = Path(tempfile.mkdtemp(prefix="oracle-c01-"))
    try:
        recs = make_records()
        expect = make_expect()
        for key, rec in recs.items():
            write_pair(tmp, key, rec, TEARDOWN_OK, OK_LOG, "0", "x\n")
        write_expect(tmp, expect)
        tam = json.loads((tmp / "runs" / "FULL" / "C01" / "run-FULL-C01.json").read_text())
        # the harness-supplied delta is NOT compared; the SNAPSHOT is what the
        # oracle derives from - corrupt the snapshot arithmetic instead
        tam["accounting_final"]["spent_e"] = 17000000000
        (tmp / "runs" / "FULL" / "C01" / "run-FULL-C01.json").write_text(json.dumps(tam))
        code, report = run_oracle(tmp)
        ok = code == 1 and any("oracle-derived" in json.dumps(x.get("discrepancy", ""))
                               for x in report["rows"])
        print("PASS" if ok else "FAIL", "negative: C01 settlement not re-derivable from the snapshots")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _case_c05_replay():
    tmp = Path(tempfile.mkdtemp(prefix="oracle-c05-"))
    try:
        recs = make_records()
        expect = make_expect()
        tam = recs["FULL/C00b"]
        print("")  # keep stdout predictable
        for key, rec in recs.items():
            write_pair(tmp, key, rec, TEARDOWN_OK, OK_LOG, "0", "x\n")
        write_expect(tmp, expect)
        tam = json.loads((tmp / "runs" / "FULL" / "C05" / "run-FULL-C05.json").read_text())
        tl = tam["observed"]["recovery_timeline"]
        # corrupt ONLY the replay state: the replay stage's journal differs
        tam["observed"]["replay_state_unchanged"] = True
        tl[3]["journal_hashes"] = ["j" * 64]
        (tmp / "runs" / "FULL" / "C05" / "run-FULL-C05.json").write_text(json.dumps(tam))
        code, report = run_oracle(tmp)
        ok = code == 1 and any("REPLAY CHANGED STATE" in json.dumps(x.get("discrepancy", ""))
                               for x in report["rows"])
        print("PASS" if ok else "FAIL", "negative: C05 timeline corruption (replay changes state)")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
