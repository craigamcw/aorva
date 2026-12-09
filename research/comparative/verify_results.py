#!/usr/bin/env python3
"""Independent outcome oracle for the comparative failure-resilience study
(review 40: final harness closure).

Reads the run records produced by the comparative harness (one JSON per
(configuration, scenario) pair inside AORVA_COMPARATIVE_OUTPUT) and checks
them against research/comparative/EXPECTED_OUTCOMES.json, the strict
expectation schema (comparative-expectations-v2).

The verifier:
  - enforces the schema: metadata (with the explicit 35-pair identifier
    set), revision history and pair records are separate; unknown pair
    identifiers, missing pairs and duplicated pairs all fail;
  - compares only RECORDED OBSERVATIONS against the pair records;
  - asserts the EXACT refusal class at the expected gate;
  - re-derives evidence INDEPENDENTLY:
      * receiver sha256 from the receiver's RAW recorded bytes;
      * successful delivery against the metadata's registered artifact
        digest (not a supplied digest string);
      * receipt identity from the recorded canonical evidence:
        sha256(canonical bytes) must equal the receipt hash;
      * C01 settlement differences from the accounting snapshots and the
        metadata's fixture constants (never from harness-supplied deltas);
      * the C05 replay no-op property from the recorded stage timeline
        (never from a harness-supplied boolean), with exact journal
        identities, retention sequence, per-receipt obligations and
        eligibility at each stage;
  - enforces lifecycle + test completion (H02/H03): every expected pair
    carries teardown.json with BOTH remaining-resource counts, inventory
    evidence and test-exit-code.txt containing zero for an ACTUALLY
    executed test; post-run inventories must show zero fixture residuals;
  - classifies and exits non-zero on any failure:
      invariant_preserved | expected_violation | observed_limitation
      plus infrastructure_or_experimental_failure.

Usage: verify_results.py <output-dir>
"""
import hashlib
import json
import sys
from itertools import product
from pathlib import Path

CONFIGS = ["FULL", "A1", "A2", "A3", "A4"]
SCENARIOS = ["C00a", "C00b", "C01", "C02", "C03", "C04", "C05"]
REQUIRED_PAIRS = {f"{c}/{s}" for c in CONFIGS for s in SCENARIOS}


def fail(rows, failures, pair, problem):
    failures += 1
    rows.append({
        "pair": pair,
        "classification": "infrastructure_or_experimental_failure",
        "discrepancy": problem,
    })
    return failures


def schema_fail(rows, failures, message):
    failures += 1
    rows.append({
        "pair": "expectation-schema",
        "classification": "infrastructure_or_experimental_failure",
        "discrepancy": message,
    })
    return failures


def main() -> int:
    out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    expectations_path = out_dir / "EXPECTED_OUTCOMES-applied.json"
    if not expectations_path.exists():
        expectations_path = Path(__file__).resolve().parent / "EXPECTED_OUTCOMES.json"
    spec = json.loads(expectations_path.read_text())
    rows = []
    failures = 0

    # ---- schema (review 40 H01): metadata / history / pairs separated ----
    if spec.get("schema") != "comparative-expectations-v2":
        print(f"expectation schema mismatch: {spec.get('schema')!r} != comparative-expectations-v2")
        return 2
    meta = spec.get("metadata")
    if not isinstance(meta, dict) or "expected_pairs" not in meta:
        failures = schema_fail(rows, failures,
                               "the metadata block with expected_pairs is required")
        meta = {}
    declared = set(meta.get("expected_pairs", []))
    if declared != REQUIRED_PAIRS:
        failures = schema_fail(
            rows, failures,
            "expected_pairs must be exactly the 5x7 configuration/scenario matrix")
    pairs = spec.get("pairs")
    if not isinstance(pairs, dict):
        failures = schema_fail(rows, failures, "the pairs block is required")
        pairs = {}
    unknown = sorted(set(pairs) - REQUIRED_PAIRS)
    missing_exp = sorted(REQUIRED_PAIRS - set(pairs))
    for key in unknown:
        failures = schema_fail(
            rows, failures,
            f"unknown configuration/scenario identifier in the expectation table: {key}")
    for key in missing_exp:
        failures = schema_fail(
            rows, failures, f"missing expected pair identifier: {key}")
    # A schema failure cannot anchor per-pair classification; report and stop.
    if unknown or missing_exp or failures:
        report = {
            "runner": "verify_results.py (independent oracle)",
            "schema": spec.get("schema"),
            "pairs_recorded": 0,
            "pairs_expected": len(REQUIRED_PAIRS),
            "failures": failures,
            "classification_counts": {"infrastructure_or_experimental_failure": failures},
            "rows": rows,
        }
        out = out_dir / "verification-report.json"
        out.write_text(json.dumps(report, indent=1, sort_keys=True))
        print(json.dumps({"pairs_recorded": 0, "pairs_expected": len(REQUIRED_PAIRS),
                          "failures": failures}, indent=1))
        return 1
    fixture = meta.get("fixture", {})
    artifact_digest = fixture.get("artifact_digest")

    # ---- per-pair evidence ----
    run_files = sorted(out_dir.rglob("run-*.json"))
    seen: dict[str, list[str]] = {}
    for path in run_files:
        rel = str(path.relative_to(out_dir))
        rec = json.loads(path.read_text())
        key = f"{rec['configuration_id']}/{rec['scenario_id']}"
        seen.setdefault(key, []).append(rel)
        pair_dir = path.parent
        exp = pairs[key]
        observed = rec.get("observed", {})
        reasons = [str(r) for r in rec.get("rejection_reasons", [])]
        refusal_expected = observed.get("refusal_expected")
        row = {"pair": key, "classification": rec.get("classification", ""),
               "elapsed_ms": rec.get("elapsed_ms")}
        mismatches: list[dict] = []
        problems: list[str] = []

        # ---- H03: the fixture's test actually ran and finished clean ----
        exit_file = pair_dir / "test-exit-code.txt"
        log_file = pair_dir / "test.log"
        if not exit_file.exists():
            problems.append("missing test-exit-code.txt")
        else:
            code_text = exit_file.read_text().strip()
            try:
                if int(code_text) != 0:
                    problems.append(f"test-exit-code.txt is {code_text!r}, not zero")
            except ValueError:
                problems.append(f"test-exit-code.txt is not an integer: {code_text!r}")
        if not log_file.exists():
            problems.append("missing test.log")
        else:
            text = log_file.read_text(errors="ignore")
            if "running 1 test" not in text:
                problems.append("the test did not launch a scenario run")
            if "test result: ok. 1 passed" not in text:
                problems.append("the test did not PASS one live scenario run")
            if "panicked at" in text:
                problems.append("harness panic recorded in test.log")
            if "test result: 0 passed" in text:
                problems.append("the scenario test was skipped or filtered out")

        # ---- H02: complete per-fixture teardown + inventory evidence ----
        td_file = pair_dir / "teardown.json"
        if not td_file.exists():
            problems.append("missing teardown.json")
        else:
            td = json.loads(td_file.read_text())
            for field in ("fixture_database_remaining", "fixture_roles_remaining"):
                value = td.get(field)
                if value is None:
                    problems.append(f"teardown.json has no {field} count")
                elif value != 0:
                    problems.append(f"{field} is {value}, not zero")
        inv = pair_dir / "inventory-after.txt"
        if not inv.exists():
            problems.append("missing the per-pair post-teardown inventory evidence")
        else:
            text = inv.read_text()
            if not text.strip():
                problems.append("the per-pair post-teardown inventory is empty")
            else:
                for field in ("fixture_databases_post_teardown",
                              "fixture_roles_post_teardown"):
                    marker = field + "=0"
                    if marker not in text:
                        problems.append(
                            f"the per-pair post-teardown inventory does not record {marker}")

        # ---- M03/M05: receiver evidence, digests re-derived from RAW bytes ----
        receiver = rec.get("receiver")
        if not isinstance(receiver, dict) or receiver.get("bytes") is None:
            problems.append("missing receiver evidence (byte count)")
        else:
            rb = receiver["bytes"]
            hex_text = receiver.get("bytes_hex")
            if hex_text is None:
                problems.append("receiver evidence lacks the RAW received bytes")
            else:
                raw = bytes.fromhex(hex_text)
                recalced = hashlib.sha256(raw).hexdigest()
                if rb != len(raw):
                    problems.append(f"receiver bytes {rb} != decoded byte count {len(raw)}")
                if receiver.get("sha256") != recalced:
                    problems.append(
                        f"receiver sha256 does not re-derive from the raw bytes ({recalced})")
                got = observed.get("receiver_bytes")
                if got is not None and got != rb:
                    problems.append(f"observed receiver_bytes {got} != receiver.bytes {rb}")
                # M03: a successful, unconfirmed disclosure must have delivered bytes.
                if observed.get("disclosure_count") == 1 and \
                        observed.get("confirmed_disclosure_count") == 0 and rb == 0:
                    problems.append("disclosure recorded but the receiver retained nothing")
                if refusal_expected is True and rb != 0:
                    problems.append("a refused attempt must leave the receiver EMPTY")
                # M03: compare against the INDEPENDENTLY REGISTERED artifact identity.
                if artifact_digest and rb > 0 and recalced != artifact_digest:
                    problems.append(
                        "the delivered bytes do not match the registered artifact digest")
                recv_line = receiver.get("recv_line")
                if not isinstance(recv_line, str) or not recv_line.startswith("RECV "):
                    problems.append("receiver evidence lacks the independent process's RECV line")
                elif recv_line != f"RECV {rb} {recalced}":
                    problems.append(
                        f"the recorded RECV line {recv_line!r} does not match the recorded bytes")
        if refusal_expected is False and reasons:
            problems.append("refusal_expected is false but rejection reasons are recorded")
        if refusal_expected is True and not reasons:
            problems.append("refusal_expected is true but no rejection reason is recorded")
        refusal_class = exp.get("refusal_class")
        if refusal_class is not None:
            hit = any(refusal_class in r for r in reasons)
            if refusal_expected and not hit:
                mismatches.append({
                    "field": "refusal_class", "expected": refusal_class,
                    "observed": reasons or "<no recorded refusal>"})

        # ---- M03: receipt identity from canonical evidence (digests alone
        # are never accepted) ----
        for item in rec.get("accepted_receipts", []):
            hash_value = item.get("receipt_hash")
            canonical = item.get("receipt_canonical")
            if not canonical:
                problems.append("an accepted receipt record lacks its canonical evidence")
                continue
            rederived = hashlib.sha256(canonical.encode()).hexdigest()
            if rederived != hash_value:
                problems.append(
                    f"receipt identity: sha256(canonical) {rederived} != receipt hash {hash_value}")
        for item in rec.get("adverse_journal", []):
            if not isinstance(item, dict):
                continue
            hash_value = item.get("receipt_hash")
            canonical = item.get("receipt_canonical")
            seq = item.get("retention_sequence")
            if seq is None:
                problems.append("a journal entry lacks its retention sequence")
            if canonical:
                if hashlib.sha256(canonical.encode()).hexdigest() != hash_value:
                    problems.append(
                        f"journal identity: sha256(canonical) != receipt hash for {hash_value}")
            else:
                problems.append("a journal entry lacks its canonical evidence")

        # ---- M03: C01 settlements derived from snapshots + constants ----
        if key.endswith("/C01"):
            initial = rec.get("accounting_initial")
            boundary = rec.get("accounting_boundary")
            final = rec.get("accounting_final")
            for name, snap in (("initial", initial), ("boundary", boundary), ("final", final)):
                if not isinstance(snap, dict) or any(
                        snap.get(f) is None
                        for f in ("held_e", "held_d", "spent_e", "spent_d")):
                    problems.append(
                        f"the {name} accounting snapshot is not a complete numeric snapshot")
            if isinstance(initial, dict) and isinstance(final, dict) \
                    and initial.get("spent_e") is not None \
                    and final.get("spent_e") is not None:
                charged_e = final["spent_e"] - initial["spent_e"]
                want_delta_e = exp.get("charged_vs_executed_delta_e")
                if want_delta_e is not None:
                    derived = charged_e - fixture.get("executed_exposure_e", 0)
                    if derived != want_delta_e:
                        mismatches.append({
                            "field": "charged_vs_executed_delta_e (oracle-derived)",
                            "expected": want_delta_e, "observed": derived})
                residue_e = final.get("held_e")
                if residue_e is not None and exp.get("held_residue_e") is not None \
                        and residue_e != exp.get("held_residue_e"):
                    mismatches.append({
                        "field": "held_residue_e (oracle-derived)",
                        "expected": exp.get("held_residue_e"), "observed": residue_e})

        # ---- M02: the C05 timeline, independently re-derived ----
        if key.endswith("/C05"):
            stages = observed.get("recovery_timeline")
            if not isinstance(stages, list) or len(stages) != 4:
                problems.append("the C05 stage timeline must contain exactly four stages")
            else:
                names = [s.get("stage") for s in stages]
                want = ["before_stale_adverse", "after_stale_adverse",
                        "after_recovery", "after_replay"]
                if names != want:
                    problems.append(f"unexpected stage sequence: {names}")
                idx = {s.get("stage"): s for s in stages}
                before = idx.get("before_stale_adverse", {})
                after_adv = idx.get("after_stale_adverse", {})
                after_rec = idx.get("after_recovery", {})
                after_replay = idx.get("after_replay", {})
                if before.get("journal") not in ([], None):
                    problems.append("the pre-admission stage must not retain anything")
                if after_adv.get("journal_hashes") and \
                        len(after_adv["journal_hashes"]) != 1:
                    problems.append(
                        "the after-adverse stage must retain at most one envelope")
                # the oracle re-derives the replay no-op property
                unchanged = (after_rec.get("journal_hashes") == after_replay.get("journal_hashes")
                             and after_rec.get("journal") == after_replay.get("journal")
                             and after_rec.get("obligations_by_receipt")
                             == after_replay.get("obligations_by_receipt")
                             and after_rec.get("outstanding_obligations")
                             == after_replay.get("outstanding_obligations")
                             and after_rec.get("ledger_events")
                             == after_replay.get("ledger_events"))
                if not unchanged:
                    problems.append(
                        "REPLAY CHANGED STATE: journal identities, retention sequence, "
                        "obligations or ledger events differ between recovery and replay")
                if observed.get("replay_state_unchanged") is not unchanged:
                    mismatches.append({
                        "field": "replay_state_unchanged (oracle-derived)",
                        "expected": unchanged,
                        "observed": observed.get("replay_state_unchanged")})
                # the replay outcome classes (A4 refusal vs FULL RetainedDuplicate)
                want_class = exp.get("replay_outcome_class", "")
                got_class = str(observed.get("replay_outcome", ""))
                if want_class:
                    if want_class.startswith("refused"):
                        marker = "stale receipt rejected"
                    else:
                        marker = "RetainedDuplicate"
                    if marker not in got_class:
                        mismatches.append({
                            "field": "replay_outcome_class", "expected": want_class,
                            "observed": got_class})

        # ---- expectation comparisons (recorded whitelist only) ----
        comparable = ("e_o_sum", "journal_count", "permits_consumed",
                      "disclosure_count", "confirmed_disclosure_count",
                      "ledger_events_for_receipt", "outstanding_obligations",
                      "receiver_bytes", "refusal_expected", "eligible_after",
                      "charged_vs_executed_delta_e", "charged_vs_executed_delta_d",
                      "held_residue_e", "held_residue_d")
        for field, want in exp.items():
            if field in ("classification", "note", "refusal_class",
                         "independent_derivation", "replay_outcome_class"):
                continue
            assert field in comparable, f"expectation field {field!r} is not a recorded observation"
            got = observed.get(field, "<absent>")
            if got != want:
                mismatches.append({"field": field, "expected": want, "observed": got})

        for problem in problems:
            mismatches.append({"field": "evidence_consistency", "problem": problem})
        if mismatches:
            row["discrepancy"] = mismatches
            row["classification"] = "expectation_mismatch"
            failures += 1
        else:
            row["classification"] = exp["classification"]
        rows.append(row)

    # ---- missing / duplicated pairs ----
    seen_pairs = set(seen)
    for pair, paths in sorted(seen.items()):
        if len(paths) > 1:
            failures = fail(rows, failures, pair, f"duplicated pairs recorded: {paths}")
    for m in sorted(REQUIRED_PAIRS - seen_pairs):
        failures = fail(rows, failures, m, "no run record")

    # ---- H01: cluster residuals against BOTH baselines ----
    final_residuals = out_dir / "new-residual-resources.txt"
    if final_residuals.exists() and final_residuals.read_text().strip():
        failures = fail(rows, failures, "cluster",
                        "new residual resources against the experimental baseline "
                        "(see new-residual-resources.txt)")
    infra_residuals = out_dir / "new-infrastructure-resources.txt"
    if infra_residuals.exists():
        entry_set = set(infra_residuals.read_text().split())
        bootstrap_file = out_dir / "bootstrap-created-resources.txt"
        if not bootstrap_file.exists():
            failures = fail(rows, failures, "cluster",
                            "infrastructure-level resources recorded without a bootstrap manifest")
        else:
            bootstrap_set = set(bootstrap_file.read_text().split())
            if entry_set - bootstrap_set:
                failures = fail(rows, failures, "cluster",
                                "cluster-level resources NOT listed in the recorded bootstrap manifest: "
                                + " ".join(sorted(entry_set - bootstrap_set)))

    report = {
        "runner": "verify_results.py (independent oracle)",
        "schema": spec.get("schema"),
        "expectations_source": str(expectations_path),
        "pairs_recorded": len(seen_pairs),
        "pairs_expected": len(REQUIRED_PAIRS),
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
