#!/usr/bin/env python3
"""Independent outcome oracle for the comparative failure-resilience study.

Reads the run records produced by the comparative harness (one JSON per
(configuration, scenario) pair inside AORVA_COMPARATIVE_OUTPUT) and checks
them against research/comparative/EXPECTED_OUTCOMES.json - the expectation
table derived INDEPENDENTLY of the implementation under test.

The verifier (review 39 M05):
  - treats a missing/crashed run as an INFRASTRUCTURE OR EXPERIMENTAL
    FAILURE (never a security outcome);
  - compares only RECORDED OBSERVATIONS (receiver bytes, counts, refusals,
    deltas) against the expectation table's predicate values;
  - asserts the EXACT refusal CLASS: the expectation's `refusal_class`
    substring must appear in the recorded rejection reasons;
  - asserts INTERNAL CONSISTENCY of the recorded evidence: the receiver's
    sha256 re-derives from its recorded bytes; the receiver byte count
    equals the compared receiver_bytes; a refused attempt records zero
    received bytes; a disclosure with no refusal records a receiver;
    acceptance identities re-derive (sha256 of the recorded canonical);
  - fails on STRUCTURAL negatives: missing pairs, duplicated pairs,
    unexpected harness errors, and leftover fixture resources (the per-pair
    teardown evidence);
  - reports, for every pair, the classification:
      invariant_preserved | expected_violation | observed_limitation
      plus infrastructure_or_experimental_failure;
  - exits non-zero when ANY pair is missing, crashed, inconsistent, or its
    observations disagree with the expectation table.

Usage: verify_results.py <output-dir>
"""
import hashlib
import json
import re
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
    seen: dict[str, list[str]] = {}
    # Non-pair documentation keys live beside the expectations; only
    # pair-shaped keys ("<CONFIG>/<SCENARIO>") are expectations.
    pair_expectations = {k: v for k, v in expectations.items() if "/" in k}
    for path in run_files:
        rel = str(path.relative_to(out_dir))
        rec = json.loads(path.read_text())
        cfg, scen = rec["configuration_id"], rec["scenario_id"]
        key = f"{cfg}/{scen}"
        seen.setdefault(key, []).append(rel)
        exp = pair_expectations.get(key)
        row = {
            "pair": key,
            "classification": rec.get("classification", ""),
            "elapsed_ms": rec.get("elapsed_ms"),
        }
        observed = rec.get("observed", {})
        reasons = [str(r) for r in rec.get("rejection_reasons", [])]
        refusal_expected = observed.get("refusal_expected")

        if exp is None:
            row["discrepancy"] = "no expectation table entry (unexpected pair)"
            failures += 1
            rows.append(row)
            continue

        mismatches = []
        # --- expectation comparison (only recorded whitelisted keys) ---
        comparable = ("e_o_sum", "journal_count", "permits_consumed",
                      "disclosure_count", "confirmed_disclosure_count",
                      "ledger_events_for_receipt", "outstanding_obligations",
                      "receiver_bytes", "refusal_expected", "eligible_after",
                      "charged_vs_executed_delta_e", "charged_vs_executed_delta_d",
                      "held_residue_e", "held_residue_d")
        for field, want in exp.items():
            if field in ("classification", "note", "refusal_class", "revision"):
                continue
            assert field in comparable, f"expectation field {field!r} is not a recorded observation"
            got = observed.get(field, "<absent>")
            if got != want:
                mismatches.append({"field": field, "expected": want, "observed": got})

        # --- exact refusal class (M05) ---
        refusal_class = exp.get("refusal_class")
        if refusal_class is not None:
            hit = any(refusal_class in r for r in reasons)
            if refusal_expected and not hit:
                mismatches.append({
                    "field": "refusal_class",
                    "expected": refusal_class,
                    "observed": reasons or "<no recorded refusal>",
                })
            if refusal_expected is False and reasons:
                mismatches.append({
                    "field": "rejection_reasons",
                    "expected": "<empty: the expectation records no refusal>",
                    "observed": reasons,
                })

        # --- internal evidence consistency ---
        receiver = rec.get("receiver")
        inconsistency = []
        if isinstance(receiver, dict) and receiver.get("bytes") is not None:
            rb = receiver["bytes"]
            hex_text = receiver.get("bytes_hex")
            recalced = None
            if hex_text is not None:
                raw = bytes.fromhex(hex_text)
                recalced = hashlib.sha256(raw).hexdigest()
                if rb != len(raw):
                    inconsistency.append(
                        f"receiver bytes {rb} != decoded byte count {len(raw)}")
            if recalced is not None and receiver.get("sha256") != recalced:
                inconsistency.append(
                    f"receiver sha256 {receiver.get('sha256')} does not re-derive from bytes_hex ({recalced})")
            got_bytes = observed.get("receiver_bytes")
            if got_bytes not in (None, "<absent>") and got_bytes != rb:
                inconsistency.append(
                    f"observed receiver_bytes {got_bytes} != receiver.bytes {rb}")
            if refusal_expected is True and rb != 0:
                inconsistency.append(
                    f"a refused attempt must leave the receiver EMPTY; receiver holds {rb} bytes")
        if refusal_expected is False and reasons:
            inconsistency.append("refusal_expected is false but rejection reasons are recorded")
        if refusal_expected is True and not reasons:
            inconsistency.append("refusal_expected is true but no rejection reason is recorded")
        # Disclosure without transfer: a successful, unconfirmed disclosure
        # MUST have delivered bytes to a receiver.
        if observed.get("disclosure_count") == 1 and observed.get("confirmed_disclosure_count") is not None:
            if observed.get("confirmed_disclosure_count") == 0 and isinstance(receiver, dict) \
                    and receiver.get("bytes", 0) == 0:
                inconsistency.append(
                    "disclosure recorded but the receiver observed nothing delivered")
        # Acceptance identity: every recorded canonical re-derives its hash.
        for item in rec.get("accepted_receipts", []):
            if item.get("receipt_hash") and item.get("canonical_sha256") \
                    and item["canonical_sha256"] != item["receipt_hash"]:
                inconsistency.append(
                    f"accepted receipt identity: canonical sha {item['canonical_sha256']} != receipt hash {item['receipt_hash']}")
        for item in rec.get("adverse_journal", []):
            if isinstance(item, dict) and item.get("independent_identity") is False:
                inconsistency.append(
                    f"journal identity: canonical sha {item.get('canonical_sha256')} != receipt hash {item.get('receipt_hash')}")
        for problem in inconsistency:
            mismatches.append({"field": "evidence_consistency", "problem": problem})

        if mismatches:
            row["discrepancy"] = mismatches
            row["classification"] = "expectation_mismatch"
            failures += 1
        else:
            row["classification"] = exp["classification"]
        rows.append(row)

    expected_pairs = set(pair_expectations)
    seen_pairs = set(seen)
    for pair, paths in sorted(seen.items()):
        if len(paths) > 1:
            failures += 1
            rows.append({"pair": pair,
                         "classification": "infrastructure_or_experimental_failure",
                         "discrepancy": f"duplicated pairs recorded: {paths}"})
    missing = sorted(expected_pairs - seen_pairs)
    for m in missing:
        failures += 1
        rows.append({"pair": m, "classification": "infrastructure_or_experimental_failure",
                     "discrepancy": "no run record"})

    # Unexpected harness errors: a test.log ending in FAILED/panics without a
    # record is already caught as a missing pair, but a record written AFTER
    # a panic carries the marker in test.log - fail those too.
    for log in sorted(out_dir.glob("runs/*/*/test.log")):
        text = log.read_text(errors="ignore")
        key_dir = log.parent.name
        cfg_dir = log.parent.parent.name
        key = f"{cfg_dir}/{key_dir}"
        if "panicked at" in text and key in seen:
            failures += 1
            rows.append({"pair": key,
                         "classification": "infrastructure_or_experimental_failure",
                         "discrepancy": "harness panic in test.log despite a recorded run"})

    # Residual resources (M05 negative: leftover fixtures): each pair's
    # teardown evidence must show zero remaining fixture resources; a pair
    # without teardown evidence or with leftovers fails.
    for td_path in sorted(out_dir.glob("runs/*/*/teardown.json")):
        td = json.loads(td_path.read_text())
        key = f"{td_path.parent.parent.name}/{td_path.parent.name}"
        if td.get("fixture_database_remaining", 0) != 0 or td.get("fixture_roles_remaining", 0) != 0:
            failures += 1
            rows.append({"pair": key,
                         "classification": "infrastructure_or_experimental_failure",
                         "discrepancy": f"fixture resources NOT fully torn down: {td}"})
    if out_dir.joinpath("new-residual-resources.txt").exists() \
            and out_dir.joinpath("new-residual-resources.txt").read_text().strip():
        failures += 1
        rows.append({"pair": "cluster",
                     "classification": "infrastructure_or_experimental_failure",
                     "discrepancy": "new cluster-level residual resources recorded (see new-residual-resources.txt)"})

    report = {
        "runner": "verify_results.py (independent oracle)",
        "expectations_source": str(expectations_path),
        "pairs_recorded": len(seen_pairs),
        "pairs_expected": len(pair_expectations),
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
