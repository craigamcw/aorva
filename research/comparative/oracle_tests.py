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
_canonical2 = "review-42-template-recovery-canonical"
_hash2 = hashlib.sha256(_canonical2.encode()).hexdigest()
_jcanonical = "retained-envelope-canonical"
_jhash = hashlib.sha256(_jcanonical.encode()).hexdigest()
EMPTY_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
REFUSAL = ("error returned from database: publication refused: the release policy "
           "does not authorise this workload at the authorisation point")
OK_LOG = "running 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"


def make_record(cfg: str, scen: str, refusal_expected: bool):
    retained = scen in ("C04", "C05") and cfg != "A4"
    if scen == "C05":
        stages = [
            {"stage": "before_stale_adverse", "journal": [],
             "journal_hashes": [], "accepted_receipt_hashes": [_hash],
             "accepted_receipts": [{"receipt_hash": _hash,
                                    "receipt_canonical": _canonical,
                                    "admission_outcome": "Accepted"}],
             "obligations_by_receipt": [[_hash, 0]],
             "outstanding_obligations": 0, "ledger_events": 1, "eligible": True},
            {"stage": "after_stale_adverse",
             "journal": ([{"receipt_hash": _jhash,
                           "receipt_canonical": _jcanonical,
                           "retention_sequence": 1}] if retained else []),
             "journal_hashes": ([_jhash] if retained else []),
             "accepted_receipt_hashes": [_hash],
             "accepted_receipts": [{"receipt_hash": _hash,
                                    "receipt_canonical": _canonical,
                                    "admission_outcome": "Accepted"}],
             "obligations_by_receipt": [[_hash, 0]],
             "outstanding_obligations": 0, "ledger_events": 1,
             "eligible": (False if cfg != "A4" else True)},
            {"stage": "after_recovery",
             "journal": ([{"receipt_hash": _jhash,
                           "receipt_canonical": _jcanonical,
                           "retention_sequence": 1}] if retained else []),
             "journal_hashes": ([_jhash] if retained else []),
             "accepted_receipt_hashes": [_hash, _hash2],
             "accepted_receipts": [{"receipt_hash": _hash,
                                    "receipt_canonical": _canonical,
                                    "admission_outcome": "Accepted"},
                                   {"receipt_hash": _hash2,
                                    "receipt_canonical": _canonical2,
                                    "admission_outcome": "Accepted"}],
             "obligations_by_receipt": [[_hash, 0], [_hash2, 0 if cfg == "A2" else 1]],
             "outstanding_obligations": 0 if cfg == "A2" else 1,
             "ledger_events": 1, "eligible": True},
            {"stage": "after_replay",
             "journal": ([{"receipt_hash": _jhash,
                           "receipt_canonical": _jcanonical,
                           "retention_sequence": 1}] if retained else []),
             "journal_hashes": ([_jhash] if retained else []),
             "accepted_receipt_hashes": [_hash, _hash2],
             "accepted_receipts": [{"receipt_hash": _hash,
                                    "receipt_canonical": _canonical,
                                    "admission_outcome": "Accepted"},
                                   {"receipt_hash": _hash2,
                                    "receipt_canonical": _canonical2,
                                    "admission_outcome": "Accepted"}],
             "obligations_by_receipt": [[_hash, 0], [_hash2, 0 if cfg == "A2" else 1]],
             "outstanding_obligations": 0 if cfg == "A2" else 1, "ledger_events": 1,
             "eligible": True},
        ]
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
        "accounting_final": ({"held_e": (7000000000 if cfg == "A1" else 0),
                              "held_d": (5000000000000 if cfg == "A1" else 0),
                              "spent_e": (9000000000 if cfg == "A1" else 16000000000),
                              "spent_d": (7000000000000 if cfg == "A1" else 12000000000000)}),
        "accepted_receipts": ([] if scen == "C01" else
                              ([{"receipt_hash": _hash,
                                 "receipt_canonical": _canonical,
                                 "admission_outcome": "Accepted"}] if scen != "C00b" and scen != "C05" else
                               [{"receipt_hash": _hash,
                                 "receipt_canonical": _canonical,
                                 "admission_outcome": "Accepted"},
                                {"receipt_hash": _hash2,
                                 "receipt_canonical": _canonical2,
                                 "admission_outcome": "Accepted"}])),
        "adverse_journal": ([{"retention_sequence": 1,
                              "receipt_hash": _jhash,
                              "receipt_canonical": _jcanonical,
                              "frame_max_seq_at_retention": 0}] if retained else []),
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
            "journal_count": 1 if retained else 0,
            "permits_consumed": 0 if (refusal_expected or scen == "C02") else 1,
            "disclosure_count": 0,
            "receiver_bytes": 0,
            "refusal_expected": refusal_expected,
            "eligible_after": not refusal_expected,
            "charged_vs_executed_delta_e": (-7000000000 if cfg == "A1" and scen == "C01" else 0),
            "charged_vs_executed_delta_d": (-5000000000000 if cfg == "A1" and scen == "C01" else 0),
            "held_residue_e": (7000000000 if cfg == "A1" and scen == "C01" else 0),
            "held_residue_d": (5000000000000 if cfg == "A1" and scen == "C01" else 0),
        },
        "admission_outcome": (
            (f"replay: {'Ok(RetainedDuplicate)' if cfg != 'A4' else 'refused: stale receipt rejected: monotonic verification time required'}; "
             "recovery: Accepted; initial: Accepted") if scen == "C05" else None),
        "elapsed_ms": 1,
        "notes": "synthetic",
    }
    if scen == "C05":
        rec["observed"].update({
            "replay_outcome": ("Ok(RetainedDuplicate)" if cfg != "A4"
                               else "Err(Db(\"error returned from database: stale "
                                    "receipt rejected: monotonic verification time "
                                    "required\"))"),
            "replay_state_unchanged": True,
            "recovery_timeline": stages,
        })
    return rec

def make_records():
    recs = {}
    for cfg, scen in product(CONFIGS, SCENARIOS):
        recs[f"{cfg}/{scen}"] = make_record(cfg, scen, scen in ("C00b", "C04"))
    return recs


def make_expect():
    def timeline(cfg):
        return {
            "stage_eligibility": {
                "before_stale_adverse": True,
                "after_stale_adverse": False if cfg != "A4" else True,
                "after_recovery": True,
                "after_replay": True,
            },
            "adverse_admission": "RetainedNew" if cfg != "A4" else "refused",
            "recovery_admission": "Accepted",
            "required_adverse_journal_hashes": 0 if cfg == "A4" else 1,
            # review 42 H03: the required state progression at every stage
            "stage_inventories": {
                "before_stale_adverse": {"accepted": 1, "journal": 0},
                "after_stale_adverse": {"accepted": 1, "journal": 0 if cfg == "A4" else 1},
                "after_recovery": {"accepted": 2, "journal": 0 if cfg == "A4" else 1,
                                   "outstanding": 0 if cfg == "A2" else 1},
                "after_replay": {"accepted": 2, "journal": 0 if cfg == "A4" else 1,
                                 "outstanding": 0 if cfg == "A2" else 1},
            },
        }
    pairs = {}
    for cfg, scen in product(CONFIGS, SCENARIOS):
        refusal = scen in ("C00b", "C04")
        p = {"classification": "invariant_preserved",
             "e_o_sum": 1,
             "journal_count": ((0 if cfg == "A4" else 1) if scen in ("C04", "C05") else 0),
             "disclosure_count": 0,
             "receiver_bytes": 0,
             "refusal_expected": refusal,
             "eligible_after": not refusal,
             "permits_consumed": 0 if (refusal or scen == "C02") else 1}
        if scen == "C01":
            if cfg == "A1":
                p.update({"charged_vs_executed_delta_e": -7000000000,
                          "charged_vs_executed_delta_d": -5000000000000,
                          "held_residue_e": 7000000000,
                          "held_residue_d": 5000000000000})
            else:
                p.update({"charged_vs_executed_delta_e": 0,
                          "charged_vs_executed_delta_d": 0,
                          "held_residue_e": 0,
                          "held_residue_d": 0})
        if scen == "C05":
            p["replay_outcome_class"] = ("refused-stale (durable refusal; nothing retained)"
                                         if cfg == "A4" else
                                         "RetainedDuplicate (durable no-op)")
            p["timeline"] = timeline(cfg)
        p["receipts"] = {"accepted": (0 if scen == "C01" else 2 if scen == "C05"
                                      else 2 if scen == "C00b" else 1),
                         "journal": ((0 if cfg == "A4" else 1) if scen in ("C04", "C05")
                                     else 0)}
        pairs[f"{cfg}/{scen}"] = p
    return {
        "schema": "comparative-expectations-v2.2",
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


def write_pair(dir_path, key, rec, teardown, logs, exit_code, inventory):
    cfg, scen = key.split("/")
    run_dir = dir_path / "runs" / cfg / scen
    run_dir.mkdir(parents=True)
    (run_dir / f"run-{cfg}-{scen}.json").write_text(json.dumps(rec))
    (run_dir / "test.log").write_text(logs)
    if exit_code:
        (run_dir / "test-exit-code.txt").write_text(exit_code + "\n")
    (run_dir / "receiver").mkdir(exist_ok=True)
    # every scenario's receiver retains a binary (empty = the measured
    # zero-byte observation)
    (run_dir / "receiver" / "received.bin").write_bytes(b"")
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
        # the cluster-level evidence the oracle requires
        (tmp / "inventory-cluster-initial.txt").write_text("")
        (tmp / "inventory-cluster-baseline.txt").write_text("")
        (tmp / "inventory-cluster-final.txt").write_text("")
        (tmp / "new-residual-resources.txt").write_text("")
        (tmp / "bootstrap-created-resources.txt").write_text("")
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
        (tmp / "inventory-cluster-initial.txt").write_text("")
        (tmp / "inventory-cluster-baseline.txt").write_text("")
        (tmp / "inventory-cluster-final.txt").write_text("")
        (tmp / "new-residual-resources.txt").write_text("")
        (tmp / "bootstrap-created-resources.txt").write_text("")
        (tmp / "inventory-cluster-initial.txt").write_text("")
        (tmp / "inventory-cluster-baseline.txt").write_text("")
        (tmp / "inventory-cluster-final.txt").write_text("")
        (tmp / "new-residual-resources.txt").write_text("")
        (tmp / "bootstrap-created-resources.txt").write_text("")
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

    # ---------------- review 41: the six reviewer corruptions ----------------
    results.append(case("C05 after_stale_adverse.eligible tampered to true",
                        mutate_pair=None,
                        want_fail=True,
                        mutate_expect=None) if False else _case_c05_eligible_tamper())
    results.append(case("C05 after_replay accepted receipts replaced by an empty list",
                        mutate_pair=None) if False else _case_c05_replay_receipts())
    results.append(case("accepted_receipts removed from the record",
                        mutate_pair=lambda r, e, g: r.pop("accepted_receipts")))
    results.append(case("received.bin corrupted with the JSON left unchanged",
                        mutate_pair=None) if False else _case_received_bin()
                        )
    results.append(case("residual summary removed and a leak added to the final inventory",
                        mutate_pair=None) if False else _case_leak_inventory())
    results.append(case("A1/C01 accounting_final.spent_d corrupted to zero",
                        mutate_pair=None) if False else _case_spent_d())

    # ---------------- review 42: the three reviewer corruptions ----------------
    results.append(_case_h01_consistent_nonempty_residuals())
    results.append(_case_h02_timeline_canonical())
    results.append(_case_h03_recovery_replay_emptied())

    # ---------------- review 44 M01: focused recovery invariants ----------------
    results.append(_case_m01_recovery_drops_original())
    results.append(_case_m01_recovery_adds_two())
    results.append(_case_m01_journal_sequence_drift())
    results.append(_case_m01_journal_hashes_mismatch())
    results.append(_case_m01_duplicate_obligation_identity())
    return 0 if all(results) else 1


def _corrupt(dir_path, record_path, fn):
    rec = json.loads(Path(dir_path / record_path).read_text())
    fn(rec)
    Path(dir_path / record_path).write_text(json.dumps(rec))


def _build(tmp):
    recs, expect = make_records(), make_expect()
    for key, rec in recs.items():
        write_pair(tmp, key, rec, TEARDOWN_OK, OK_LOG, "0", "x\n")
    write_expect(tmp, expect)
    for name in ("inventory-cluster-initial.txt", "inventory-cluster-baseline.txt",
                 "inventory-cluster-final.txt", "new-residual-resources.txt",
                 "bootstrap-created-resources.txt"):
        (tmp / name).write_text("")
    return recs, expect


def _bootstrap_manifest(tmp, lines):
    (tmp / "inventory-cluster-initial.txt").write_text("")
    (tmp / "inventory-cluster-baseline.txt").write_text("\n".join(lines) + "\n")
    (tmp / "bootstrap-created-resources.txt").write_text("\n".join(lines) + "\n")


def _case_c05_eligible_tamper():
    tmp = Path(tempfile.mkdtemp(prefix="r41-c05eligible-"))
    try:
        recs, expect = make_records(), make_expect()
        for key, rec in recs.items():
            write_pair(tmp, key, rec, TEARDOWN_OK, OK_LOG, "0", "x\n")
        write_expect(tmp, expect)
        (tmp / "inventory-cluster-initial.txt").write_text("")
        (tmp / "inventory-cluster-baseline.txt").write_text("")
        (tmp / "inventory-cluster-final.txt").write_text("")
        (tmp / "new-residual-resources.txt").write_text("")
        (tmp / "bootstrap-created-resources.txt").write_text("")
        d = tmp / "runs" / "FULL" / "C05" / "run-FULL-C05.json"
        rec = json.loads(d.read_text())
        rec["observed"]["recovery_timeline"][1]["eligible"] = True
        d.write_text(json.dumps(rec))
        code, report = run_oracle(tmp)
        ok = code == 1 and any("timeline[after_stale_adverse].eligible"
                               in json.dumps(x.get("discrepancy", ""))
                               for x in report["rows"])
        print("PASS" if ok else "FAIL", "negative: reviewer case 1 (C05 stage eligibility)")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _case_c05_replay_receipts():
    tmp = Path(tempfile.mkdtemp(prefix="r41-c05replay-"))
    try:
        recs, expect = make_records(), make_expect()
        for key, rec in recs.items():
            write_pair(tmp, key, rec, TEARDOWN_OK, OK_LOG, "0", "x\n")
        write_expect(tmp, expect)
        (tmp / "inventory-cluster-initial.txt").write_text("")
        (tmp / "inventory-cluster-baseline.txt").write_text("")
        (tmp / "inventory-cluster-final.txt").write_text("")
        (tmp / "new-residual-resources.txt").write_text("")
        (tmp / "bootstrap-created-resources.txt").write_text("")
        d = tmp / "runs" / "FULL" / "C05" / "run-FULL-C05.json"
        rec = json.loads(d.read_text())
        rec["observed"]["recovery_timeline"][3]["accepted_receipt_hashes"] = []
        d.write_text(json.dumps(rec))
        code, report = run_oracle(tmp)
        ok = code == 1 and "REPLAY CHANGED STATE" in json.dumps(report["rows"])
        print("PASS" if ok else "FAIL", "negative: reviewer case 2 (C05 replay receipt identities)")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _case_received_bin():
    tmp = Path(tempfile.mkdtemp(prefix="r41-recvbin-"))
    try:
        recs, expect = make_records(), make_expect()
        for key, rec in recs.items():
            write_pair(tmp, key, rec, TEARDOWN_OK, OK_LOG, "0", "x\n")
        write_expect(tmp, expect)
        (tmp / "inventory-cluster-initial.txt").write_text("")
        (tmp / "inventory-cluster-baseline.txt").write_text("")
        (tmp / "inventory-cluster-final.txt").write_text("")
        (tmp / "new-residual-resources.txt").write_text("")
        (tmp / "bootstrap-created-resources.txt").write_text("")
        # the JSON stays unchanged; the FILE is corrupted
        open(tmp / "runs" / "FULL" / "C00a" / "receiver" / "received.bin", "wb").write(b"CORRUPTED!")
        code, report = run_oracle(tmp)
        ok = code == 1 and any("received.bin" in json.dumps(x.get("discrepancy", ""))
                               for x in report["rows"])
        print("PASS" if ok else "FAIL", "negative: reviewer case 4 (received.bin corruption)")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _case_leak_inventory():
    tmp = Path(tempfile.mkdtemp(prefix="r41-leak-"))
    try:
        recs, expect = make_records(), make_expect()
        for key, rec in recs.items():
            write_pair(tmp, key, rec, TEARDOWN_OK, OK_LOG, "0", "x\n")
        write_expect(tmp, expect)
        (tmp / "inventory-cluster-initial.txt").write_text("")
        (tmp / "inventory-cluster-baseline.txt").write_text("")
        (tmp / "inventory-cluster-final.txt").write_text("")
        (tmp / "new-residual-resources.txt").write_text("")
        (tmp / "bootstrap-created-resources.txt").write_text("")
        (tmp / "new-residual-resources.txt").unlink()
        inv = tmp / "inventory-cluster-final.txt"
        inv.write_text(inv.read_text() + "role:aorva_cmp_leaked\n")
        code, report = run_oracle(tmp)
        blob = json.dumps(report)
        ok = code == 1 and (
            ("derived baseline->final additions" in blob)
            or ("missing the residual summary" in blob))
        print("PASS" if ok else "FAIL", "negative: reviewer case 5 (removed residual file + leaked role)")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _case_spent_d():
    tmp = Path(tempfile.mkdtemp(prefix="r41-spentd-"))
    try:
        recs, expect = make_records(), make_expect()
        # corrupt the A1/C01 final snapshot's delta dimension
        d = None
        for key, rec in recs.items():
            write_pair(tmp, key, rec, TEARDOWN_OK, OK_LOG, "0", "x\n")
        write_expect(tmp, expect)
        (tmp / "inventory-cluster-initial.txt").write_text("")
        (tmp / "inventory-cluster-baseline.txt").write_text("")
        (tmp / "inventory-cluster-final.txt").write_text("")
        (tmp / "new-residual-resources.txt").write_text("")
        (tmp / "bootstrap-created-resources.txt").write_text("")
        d = tmp / "runs" / "A1" / "C01" / "run-A1-C01.json"
        rec = json.loads(d.read_text())
        rec["accounting_final"]["spent_d"] = 0
        d.write_text(json.dumps(rec))
        code, report = run_oracle(tmp)
        ok = code == 1 and any("charged_vs_executed_delta_d (oracle-derived)"
                               in json.dumps(x.get("discrepancy", ""))
                               for x in report["rows"])
        print("PASS" if ok else "FAIL", "negative: reviewer case 6 (spent_d corruption)")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)




def _case_c01_delta():
    tmp = Path(tempfile.mkdtemp(prefix="oracle-c01-"))
    try:
        recs = make_records()
        expect = make_expect()
        for key, rec in recs.items():
            write_pair(tmp, key, rec, TEARDOWN_OK, OK_LOG, "0", "x\n")
        write_expect(tmp, expect)
        (tmp / "inventory-cluster-initial.txt").write_text("")
        (tmp / "inventory-cluster-baseline.txt").write_text("")
        (tmp / "inventory-cluster-final.txt").write_text("")
        (tmp / "new-residual-resources.txt").write_text("")
        (tmp / "bootstrap-created-resources.txt").write_text("")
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
        (tmp / "inventory-cluster-initial.txt").write_text("")
        (tmp / "inventory-cluster-baseline.txt").write_text("")
        (tmp / "inventory-cluster-final.txt").write_text("")
        (tmp / "new-residual-resources.txt").write_text("")
        (tmp / "bootstrap-created-resources.txt").write_text("")
        tam = json.loads((tmp / "runs" / "FULL" / "C05" / "run-FULL-C05.json").read_text())
        tl = tam["observed"]["recovery_timeline"]
        # corrupt ONLY the replay state: the replay stage's journal differs
        tam["observed"]["replay_state_unchanged"] = True
        tl[3]["journal_hashes"] = ["k" * 64]
        tl[3]["journal"] = [{"receipt_hash": "k" * 64,
                             "receipt_canonical": _canonical,
                             "retention_sequence": 1}]
        (tmp / "runs" / "FULL" / "C05" / "run-FULL-C05.json").write_text(json.dumps(tam))
        code, report = run_oracle(tmp)
        ok = code == 1 and any("REPLAY CHANGED STATE" in json.dumps(x.get("discrepancy", ""))
                               for x in report["rows"])
        print("PASS" if ok else "FAIL", "negative: C05 timeline corruption (replay changes state)")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _case_h01_consistent_nonempty_residuals() -> bool:
    """Review 42 H01: derived additions EQUAL the supplied summary but are
    NONEMPTY. Consistent bookkeeping is not a zero-residual state: the
    oracle must reject because additions must ALSO be empty, and the
    bootstrap manifest must equal the derived infrastructure additions."""
    tmp = Path(tempfile.mkdtemp(prefix="r42-h01-"))
    try:
        _build(tmp)
        _bootstrap_manifest(tmp, ["role:aorva_app", "role:aorva_cmp_infra"])
        # a leak is INVENTORIED AND self-consistently reported
        (tmp / "inventory-cluster-final.txt").write_text("role:aorva_cmp_leaked\n")
        (tmp / "new-residual-resources.txt").write_text("role:aorva_cmp_leaked\n")
        code, report = run_oracle(tmp)
        ok = code == 1 and "NONEMPTY" in json.dumps(report)
        print("PASS" if ok else "FAIL",
              "negative (r42 H01): consistent but nonempty residual inventories")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return ok


def _case_h02_timeline_canonical() -> bool:
    """Review 42 H02: the canonical evidence of a C05 timeline accepted
    receipt is corrupted while its recorded hash stays unchanged. The
    reusable identity verifier must catch it at every inventory level."""
    tmp = Path(tempfile.mkdtemp(prefix="r42-h02-"))
    try:
        _build(tmp)
        _corrupt(tmp, "runs/FULL/C05/run-FULL-C05.json",
                 lambda r: r["observed"]["recovery_timeline"][1]
                 ["accepted_receipts"][0].__setitem__(
                     "receipt_canonical",
                     r["observed"]["recovery_timeline"][1]["accepted_receipts"][0]
                     ["receipt_canonical"] + " "))
        code, report = run_oracle(tmp)
        ok = code == 1 and "canonical" in json.dumps(report)
        print("PASS" if ok else "FAIL",
              "negative (r42 H02): corrupt intermediate canonical evidence")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _case_h03_recovery_replay_emptied() -> bool:
    """Review 42 H03: the AFTER-RECOVERY and AFTER-REPLAY accepted
    inventories are BOTH emptied. Replay equality alone would accept it;
    the expected state progression must reject it first."""
    tmp = Path(tempfile.mkdtemp(prefix="r42-h03-"))
    try:
        _build(tmp)
        _corrupt(tmp, "runs/FULL/C05/run-FULL-C05.json",
                 lambda r: (r["observed"]["recovery_timeline"][2].__setitem__(
                     "accepted_receipts", []),
                     r["observed"]["recovery_timeline"][2].__setitem__(
                         "accepted_receipt_hashes", []),
                     r["observed"]["recovery_timeline"][3].__setitem__(
                         "accepted_receipts", []),
                     r["observed"]["recovery_timeline"][3].__setitem__(
                         "accepted_receipt_hashes", [])))
        code, report = run_oracle(tmp)
        ok = code == 1 and "progression" in json.dumps(report)
        print("PASS" if ok else "FAIL",
              "negative (r42 H03): simultaneous recovery and replay corruption")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)




def _expect_reject(tmp, label, needle) -> bool:
    try:
        code, report = run_oracle(tmp)
        ok = code == 1 and needle in json.dumps(report)
        print("PASS" if ok else "FAIL", f"negative (r44 M01): {label}")
        return ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _case_m01_recovery_drops_original() -> bool:
    tmp = Path(tempfile.mkdtemp(prefix="r44-m01a-"))
    _build(tmp)
    def m(r):
        tl = r["observed"]["recovery_timeline"]
        tl[2]["accepted_receipt_hashes"] = [h for h in tl[2]["accepted_receipt_hashes"] if h != _hash]
        tl[2]["accepted_receipts"] = [e for e in tl[2]["accepted_receipts"] if e["receipt_hash"] != _hash]
    _corrupt(tmp, "runs/FULL/C05/run-FULL-C05.json", m)
    return _expect_reject(tmp, "recovery drops the original receipt identity",
                          "ORIGINAL accepted receipt identities")


def _case_m01_recovery_adds_two() -> bool:
    tmp = Path(tempfile.mkdtemp(prefix="r44-m01b-"))
    _build(tmp)
    _canonical3 = "r44-illegitimate-second-recovery-receipt"
    _hash3 = hashlib.sha256(_canonical3.encode()).hexdigest()
    def m(r):
        tl = r["observed"]["recovery_timeline"]
        tl[2]["accepted_receipt_hashes"].append(_hash3)
        tl[2]["accepted_receipts"].append({"receipt_hash": _hash3,
                                           "receipt_canonical": _canonical3,
                                           "admission_outcome": "Accepted"})
        tl[2]["obligations_by_receipt"].append([_hash3, 0])
        tl[2]["outstanding_obligations"] = 1
    _corrupt(tmp, "runs/FULL/C05/run-FULL-C05.json", m)
    return _expect_reject(tmp, "recovery adds TWO additional receipts",
                          "EXACTLY ONE additional accepted receipt")


def _case_m01_journal_sequence_drift() -> bool:
    tmp = Path(tempfile.mkdtemp(prefix="r44-m01c-"))
    _build(tmp)
    def m(r):
        r["observed"]["recovery_timeline"][2]["journal"][0]["retention_sequence"] = 9
    _corrupt(tmp, "runs/FULL/C05/run-FULL-C05.json", m)
    return _expect_reject(tmp, "journal retention sequence drifts at recovery",
                          "retention journal identity/sequence set CHANGES")


def _case_m01_journal_hashes_mismatch() -> bool:
    tmp = Path(tempfile.mkdtemp(prefix="r44-m01d-"))
    _build(tmp)
    def m(r):
        r["observed"]["recovery_timeline"][1]["journal_hashes"] = ["f" * 64]
    _corrupt(tmp, "runs/FULL/C05/run-FULL-C05.json", m)
    return _expect_reject(tmp, "journal_hashes stops matching the canonical journal inventory",
                          "do not reconcile with the journal_hashes")


def _case_m01_duplicate_obligation_identity() -> bool:
    tmp = Path(tempfile.mkdtemp(prefix="r44-m01e-"))
    _build(tmp)
    def m(r):
        tl = r["observed"]["recovery_timeline"]
        tl[2]["obligations_by_receipt"][0] = list(tl[2]["obligations_by_receipt"][1])
        tl[2]["obligations_by_receipt"][1] = list(tl[2]["obligations_by_receipt"][1])
    _corrupt(tmp, "runs/FULL/C05/run-FULL-C05.json", m)
    return _expect_reject(tmp, "duplicate per-receipt obligation identities at recovery",
                          "duplicate per-receipt obligation identities")


if __name__ == "__main__":
    sys.exit(main())
