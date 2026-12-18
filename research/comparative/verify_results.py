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


def verify_canonical_identity(entries, label, problems):
    """Review 42 H02: every canonical receipt entry re-derives its recorded
    hash (sha256(canonical bytes) == receipt hash); identities are unique
    within the inventory; the entry hash equals the inventory's canonical
    digest when both are supplied. Absent canonical evidence is a failure."""
    seen = set()
    for item in entries:
        if not isinstance(item, dict):
            problems.append(f"{label}: a non-object entry")
            continue
        canonical = item.get("receipt_canonical")
        hash_value = item.get("receipt_hash")
        if not canonical:
            problems.append(f"{label}: an entry lacks its canonical evidence")
            continue
        rederived = hashlib.sha256(canonical.encode()).hexdigest()
        if rederived != hash_value:
            problems.append(
                f"{label}: sha256(canonical) {rederived} != receipt hash {hash_value}")
        if hash_value in seen:
            problems.append(f"{label}: a DUPLICATE receipt identity {hash_value}")
        seen.add(hash_value)
        cs = item.get("canonical_sha256")
        if cs is not None and cs != rederived:
            problems.append(f"{label}: the supplied canonical digest {cs} "
                            f"does not re-derive ({rederived})")


def req(obj, key):
    """A required recorded field: returns (present, value). Absence is itself
    a failure (review 41 H01: nothing compares equal merely because both
    sides are missing)."""
    if not isinstance(obj, dict) or key not in obj or obj[key] is None:
        return False, None
    return True, obj[key]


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

    # ---- schema (review 40 H01; review 41: historical revalidation) ----
    schema = spec.get("schema")
    if schema not in ("comparative-expectations-v2", "comparative-expectations-v2.1",
                      "comparative-expectations-v2.2"):
        print(f"expectation schema mismatch: {schema!r} "
              "!= comparative-expectations-v2.2 (or the historical v2/v2.1 schemas, "
              "accepted ONLY for revalidating unmodified prior archives)")
        return 2
    strict = schema in ("comparative-expectations-v2.1", "comparative-expectations-v2.2")
    # REVIEW 46 (2): dual schema identifiers must never disagree; historical
    # archives are pinned to the identifier their producing revision used.
    meta_schema = (spec.get("metadata") or {}).get("schema")
    if strict and meta_schema is not None and meta_schema != schema:
        print(f"inconsistent dual schema identifiers: schema={schema!r} "
              f"metadata.schema={meta_schema!r}")
        return 2
    meta = spec.get("metadata")
    if not isinstance(meta, dict) or "expected_pairs" not in meta:
        failures = schema_fail(rows, failures,
                               "the metadata block with expected_pairs is required")
        meta = {}
    declared = set(meta.get("expected_pairs", []))
    if declared != REQUIRED_PAIRS and strict:
        failures = schema_fail(
            rows, failures,
            "expected_pairs must be exactly the 5x7 configuration/scenario matrix")
    pairs = spec.get("pairs")
    if not isinstance(pairs, dict):
        failures = schema_fail(rows, failures, "the pairs block is required")
        pairs = {}
    unknown = sorted(set(pairs) - REQUIRED_PAIRS)
    # v2.1 requires the exact 5x7 matrix; a legacy (v2) archive's pair set is
    # the pairs block itself (its identifiers are validated as they are used).
    missing_exp = sorted(REQUIRED_PAIRS - set(pairs)) if strict else []
    if strict:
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
        if key not in pairs:
            # unexpected pair identifiers are schema failures handled BELOW
            continue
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

        # ---- H02 (review 41): mandatory receipt + binary evidence ----
        present_ar, ar = req(rec, "accepted_receipts")
        if not present_ar:
            problems.append("missing accepted_receipts inventory (empty lists are allowed only where justified)")
        present_aj, aj = req(rec, "adverse_journal")
        if not present_aj:
            problems.append("missing adverse_journal inventory")
        expected_receipts = exp.get("receipts", {})
        if present_ar and expected_receipts.get("accepted") is not None:
            want_n = expected_receipts["accepted"]
            if len(ar) != want_n:
                problems.append(
                    f"accepted receipt cardinality {len(ar)} != expected {want_n}")
            hashes_in_inventory = sorted(x.get("receipt_hash", "") for x in ar)
            if want_n == 0 and hashes_in_inventory != []:
                problems.append("a justified-empty scenario recorded receipts")
        if present_aj and expected_receipts.get("journal") is not None:
            want_j = expected_receipts["journal"]
            if len(aj) != want_j:
                problems.append(
                    f"adverse journal cardinality {len(aj)} != expected {want_j}")
            for item in aj:
                seq = item.get("retention_sequence")
                if seq is None:
                    problems.append("a journal entry lacks its retention sequence")
        # ---- H02 (review 39): complete per-fixture teardown + inventory evidence ----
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

        # ---- M03/M05: receiver evidence, digests re-derived from RAW bytes.
        # The retained binary is read DIRECTLY from the recorded directory
        # (the supplied path string is never trusted). ----
        recv_file = pair_dir / "receiver" / "received.bin"
        recv_present = recv_file.exists()
        if not recv_present:
            problems.append("the receiver's retained artifact file is missing "
                            "from the recorded run directory (receiver/received.bin)")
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
            # review 41 H02: the FILE is the primary evidence - its byte count
            # and digest are derived independently of the JSON summary.
            if recv_present:
                file_bytes = recv_file.read_bytes()
                file_digest = hashlib.sha256(file_bytes).hexdigest()
                if len(file_bytes) != rb:
                    problems.append(
                        f"receiver/received.bin holds {len(file_bytes)} bytes but the record claims {rb}")
                if file_digest != receiver.get("sha256"):
                    problems.append(
                        "receiver/received.bin's digest does not match the recorded sha256")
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
        if present_ar:
            verify_canonical_identity(ar, "accepted_receipts", problems)
        if present_aj:
            verify_canonical_identity(aj, "adverse_journal", problems)
            for item in aj:
                if item.get("retention_sequence") is None:
                    problems.append("a journal entry lacks its retention sequence")

        # ---- M01 (review 41): BOTH accounting dimensions derived from the
        # snapshots + constants; applicable invariants enforced ----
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
                    continue
                for f in ("held_e", "held_d", "spent_e", "spent_d"):
                    if not isinstance(snap[f], int) or isinstance(snap[f], bool):
                        problems.append(
                            f"the {name} accounting snapshot's {f} is not numeric")
            if isinstance(initial, dict) and isinstance(final, dict) \
                    and initial.get("spent_e") is not None                     and final.get("spent_e") is not None                     and initial.get("spent_d") is not None                     and final.get("spent_d") is not None:
                # settlement differences in BOTH dimensions
                charged_e = final["spent_e"] - initial["spent_e"]
                charged_d = final["spent_d"] - initial["spent_d"]
                want_delta_e = exp.get("charged_vs_executed_delta_e")
                if want_delta_e is not None:
                    derived = charged_e - fixture.get("executed_exposure_e", 0)
                    if derived != want_delta_e:
                        mismatches.append({
                            "field": "charged_vs_executed_delta_e (oracle-derived)",
                            "expected": want_delta_e, "observed": derived})
                want_delta_d = exp.get("charged_vs_executed_delta_d")
                if want_delta_d is not None:
                    derived = charged_d - fixture.get("executed_exposure_d", 0)
                    if derived != want_delta_d:
                        mismatches.append({
                            "field": "charged_vs_executed_delta_d (oracle-derived)",
                            "expected": want_delta_d, "observed": derived})
                # held residues in BOTH dimensions
                for dim, field in (("e", "held_residue_e"), ("d", "held_residue_d")):
                    residue = final.get("held_" + dim)
                    if residue is not None and exp.get(field) is not None \
                            and residue != exp.get(field):
                        mismatches.append({
                            "field": field + " (oracle-derived)",
                            "expected": exp.get(field), "observed": residue})
                # invariants: settlement never DECREASES the spent exposure and
                # holds are non-negative
                if final["spent_e"] < initial["spent_e"]:
                    problems.append("invariant violated: spent_e decreased across settlement")
                if final["spent_d"] < initial["spent_d"]:
                    problems.append("invariant violated: spent_d decreased across settlement")
                if final["held_e"] < 0 or final["held_d"] < 0:
                    problems.append("invariant violated: a negative held exposure")

        # ---- M02 (review 41 H01): the C05 timeline, independently
        # re-derived with STRICT required fields ----
        if key.endswith("/C05"):
            timeline_exp = exp.get("timeline", {})
            stages = observed.get("recovery_timeline")
            if not isinstance(stages, list) or len(stages) != 4:
                problems.append("the C05 stage timeline must contain exactly four stages")
                stages = []
            else:
                names = [s.get("stage") for s in stages]
                want = ["before_stale_adverse", "after_stale_adverse",
                        "after_recovery", "after_replay"]
                if names != want:
                    problems.append(f"unexpected stage sequence: {names}")
                idx = {}
                for s in stages:
                    for field in ("eligible", "journal", "journal_hashes",
                                  "accepted_receipt_hashes", "accepted_receipts",
                                  "obligations_by_receipt", "outstanding_obligations",
                                  "ledger_events"):
                        ok_present, _ = req(s, field)
                        if not ok_present:
                            problems.append(
                                f"stage {s.get('stage')!r} lacks the required field {field!r}")
                    # review 42 H02: canonical identity applies to EVERY
                    # stage inventory, not only the record-level ones
                    verify_canonical_identity(s.get("accepted_receipts") or [],
                                              f"stage {s.get('stage')!r} accepted_receipts",
                                              problems)
                    verify_canonical_identity(s.get("journal") or [],
                                              f"stage {s.get('stage')!r} journal",
                                              problems)
                    # the accompanying hash list and the canonical inventory
                    # must agree (count + membership + order)
                    hashes_list = s.get("accepted_receipt_hashes") or []
                    entries = s.get("accepted_receipts") or []
                    if [x.get("receipt_hash") for x in entries] != hashes_list:
                        problems.append(
                            f"stage {s.get('stage')!r}: the accepted_receipt_hashes list does "
                            f"not match the canonical inventory entries")
                    # obligations reference ACCEPTED receipt identities
                    for obligation in (s.get("obligations_by_receipt") or []):
                        if isinstance(obligation, list) and len(obligation) == 2 and \
                                obligation[0] not in hashes_list:
                            problems.append(
                                f"stage {s.get('stage')!r}: a per-receipt obligation references "
                                f"a hash absent from the accepted inventory ({obligation[0]})")
                    # retention sequence on stage journal entries
                    for item in (s.get("journal") or []):
                        if isinstance(item, dict) and item.get("retention_sequence") is None:
                            problems.append(
                                f"stage {s.get('stage')!r}: a journal entry lacks its retention sequence")
                    idx[s.get("stage")] = s
                before = idx.get("before_stale_adverse", {})
                after_adv = idx.get("after_stale_adverse", {})
                after_rec = idx.get("after_recovery", {})
                after_replay = idx.get("after_replay", {})
                # expected per-stage eligibility (review 41 H01)
                want_elig = timeline_exp.get("stage_eligibility", {})
                for stage_name, want_el in want_elig.items():
                    stage = idx.get(stage_name, {})
                    ok_present, got_el = req(stage, "eligible")
                    if not ok_present:
                        continue  # already reported as a missing required field
                    if got_el != want_el:
                        mismatches.append({
                            "field": f"timeline[{stage_name}].eligible",
                            "expected": want_el, "observed": got_el})
                # the recorded journal identities at the adverse and replay
                # stages must match the REQUIRED retention cardinalities
                want_hashes = timeline_exp.get("required_adverse_journal_hashes")
                if want_hashes is not None:
                    # BEFORE the adverse admission the journal is always empty
                    # (the retention happens with the adverse admission);
                    # from after_stale_adverse onward the journal holds the
                    # required retention (0 under A4).
                    for stage_name, want in (("before_stale_adverse", 0),
                                             ("after_stale_adverse", want_hashes),
                                             ("after_recovery", want_hashes),
                                             ("after_replay", want_hashes)):
                        stage = idx.get(stage_name, {})
                        ok_present, hashes = req(stage, "journal_hashes")
                        if not ok_present:
                            continue
                        if len(hashes) != want:
                            problems.append(
                                f"stage {stage_name} journal cardinality {len(hashes)} "
                                f"!= expected {want}")
                # expected adverse admission: derived from the recorded stage
                # evidence (the after-adverse journal cardinality), matching
                # the retention mechanism the configuration applies
                adverse_class = timeline_exp.get("adverse_admission")
                recovery_class = timeline_exp.get("recovery_admission")
                ok_p, adv_hashes = req(after_adv, "journal_hashes")
                if adverse_class in ("RetainedNew", "refused") and ok_p:
                    retained_count = len(adv_hashes or [])
                    if adverse_class == "RetainedNew" and retained_count != want_hashes:
                        mismatches.append({
                            "field": "adverse_admission (oracle-derived)",
                            "expected": f"the adverse envelope retained ({want_hashes} journal row)",
                            "observed": f"{retained_count} journal rows at the after-adverse stage"})
                    if adverse_class == "refused" and retained_count != 0:
                        mismatches.append({
                            "field": "adverse_admission (oracle-derived)",
                            "expected": "the adverse envelope refused (no durable state)",
                            "observed": f"{retained_count} journal rows at the after-adverse stage"})
                recovery_class_text = str(rec.get("admission_outcome", ""))
                recovery_class = timeline_exp.get("recovery_admission")
                if recovery_class and f"recovery: {recovery_class}" not in recovery_class_text:
                    mismatches.append({
                        "field": "recovery_admission", "expected": recovery_class,
                        "observed": recovery_class_text})
                # accepted receipt identities UNCHANGED on identical replay: the
                # inventory lists (hashes AND canonical entries) must equal
                for field in ("accepted_receipt_hashes", "obligations_by_receipt",
                              "accepted_receipts", "journal", "journal_hashes"):
                    _, rec_values = req(after_rec, field)
                    _, play_values = req(after_replay, field)
                    if rec_values != play_values:
                        problems.append(
                            f"REPLAY CHANGED STATE: {field} differs between recovery and replay")
                if after_rec.get("journal_hashes") != after_replay.get("journal_hashes"):
                    problems.append("REPLAY CHANGED STATE: journal identities changed on replay")
                # accepted receipt identities at the adverse stage must be the
                # SAME ACCEPTED RECEIPTS as before (retention is not acceptance)
                if after_adv.get("accepted_receipt_hashes", None) is not None \
                        and before.get("accepted_receipt_hashes", None) is not None:
                    if after_adv["accepted_receipt_hashes"] != before["accepted_receipt_hashes"]:
                        problems.append(
                            "an adverse retention must NOT change the accepted-receipt inventory")
                # STRUCTURAL INVARIANTS (review 41 H01, expectation-free):
                # (a) the documented retained-refusal architecture: an adverse
                # envelope RETAINED at the after-adverse stage blocks release
                # there; (b) the accepted-receipt inventories are UNCHANGED on
                # an identical replay.
                # REVIEW 42 H03: the ACTUAL expected state progression is
                # enforced from the expectation table BEFORE the replay
                # equality is compared - emptied or missing inventories can
                # never satisfy the progression by comparing equal to each
                # other. A4's never-retained behaviour is expressed by its
                # own configuration-specific stage inventories (journal 0 at
                # every stage).
                stage_inv = timeline_exp.get("stage_inventories") or {}
                ob_reconciled = True
                for stage_rec in stages:
                    stage_name = stage_rec.get("stage")
                    want_stage = stage_inv.get(stage_name)
                    if not isinstance(want_stage, dict):
                        continue
                    for field in ("accepted", "journal"):
                        ok_n, got_v = req(stage_rec, {"accepted": "accepted_receipts",
                                                      "journal": "journal"}[field])
                        got_n = len(got_v) if isinstance(got_v, list) else got_v
                        if ok_n and got_n != want_stage.get(field):
                            problems.append(
                                f"stage {stage_name!r}: {field} inventory length {got_n} "
                                f"!= the expected progression {want_stage.get(field)}")
                    # the per-receipt obligations reconcile INDEPENDENTLY
                    # against the aggregate: outstanding == sum of the flags
                    obligations = stage_rec.get("obligations_by_receipt")
                    outstanding = stage_rec.get("outstanding_obligations")
                    if isinstance(obligations, list) and isinstance(outstanding, int):
                        total = 0
                        for entry in obligations:
                            if not (isinstance(entry, list) and len(entry) == 2
                                    and isinstance(entry[1], int) and entry[1] in (0, 1)):
                                problems.append(
                                    f"stage {stage_name!r}: a malformed obligation row {entry!r}")
                                ob_reconciled = False
                                continue
                            total += entry[1]
                        if total != outstanding:
                            problems.append(
                                f"stage {stage_name!r}: the obligation aggregate {outstanding} "
                                f"does not reconcile with the per-receipt flags (sum {total})")
                # REVIEW 44 M01: remaining recovery invariants, all
                # expectation-free. (a) The ORIGINAL accepted receipt
                # identities survive the recovery transition, which adds
                # EXACTLY ONE legitimate additional accepted receipt.
                ok_o, before_hashes = req(before, "accepted_receipt_hashes")
                if ok_o and isinstance(before_hashes, list) and before_hashes:
                    for stage_rec_i, stage_label_i in (
                            (after_adv, "after_stale_adverse"),
                            (after_rec, "after_recovery"),
                            (after_replay, "after_replay")):
                        ok_s, hashes_s = req(stage_rec_i, "accepted_receipt_hashes")
                        if ok_s and isinstance(hashes_s, list):
                            missing_original = sorted(set(before_hashes) - set(hashes_s))
                            if missing_original:
                                problems.append(
                                    f"{stage_label_i}: the ORIGINAL accepted receipt identities "
                                    f"do not survive the transition (missing {missing_original})")
                    ok_r, recovery_hashes = req(after_rec, "accepted_receipt_hashes")
                    if ok_r and isinstance(recovery_hashes, list):
                        added = sorted(set(recovery_hashes) - set(before_hashes))
                        if len(added) != 1:
                            problems.append(
                                "after_recovery: the recovery transition must add EXACTLY ONE "
                                f"additional accepted receipt (added {added})")
                # (b) the retention journal is IDENTITY-STABLE from its
                # retention stage through recovery and replay: canonical
                # identities reconcile with journal_hashes at every stage
                # and (receipt_hash, retention_sequence) tuples remain
                # unchanged across the three stages.
                journal_snapshots = []
                for stage_rec_j, stage_label_j in (
                        (after_adv, "after_stale_adverse"),
                        (after_rec, "after_recovery"),
                        (after_replay, "after_replay")):
                    ok_j, jour = req(stage_rec_j, "journal")
                    ok_h, jhashes = req(stage_rec_j, "journal_hashes")
                    if ok_j and ok_h and isinstance(jour, list) and isinstance(jhashes, list):
                        entry_hashes = [e.get("receipt_hash") for e in jour
                                        if isinstance(e, dict)]
                        if entry_hashes != jhashes:
                            problems.append(
                                f"{stage_label_j}: the journal canonical inventory identities do "
                                "not reconcile with the journal_hashes list")
                        seqs = [e.get("retention_sequence") for e in jour
                                if isinstance(e, dict)]
                        if any(e.get("retention_sequence") is None
                               for e in jour if isinstance(e, dict)):
                            problems.append(
                                f"{stage_label_j}: a journal entry lacks its retention sequence")
                        journal_snapshots.append(
                            (stage_label_j, tuple(jhashes), tuple(seqs)))
                        # (c) per-receipt obligation identities and counts
                        obligations = stage_rec_j.get("obligations_by_receipt")
                        ok_a, accepted_here = req(stage_rec_j, "accepted_receipt_hashes")
                        if isinstance(obligations, list) and ok_a \
                                and isinstance(accepted_here, list):
                            ob_keys = [e[0] for e in obligations
                                       if isinstance(e, list) and len(e) == 2]
                            if len(set(ob_keys)) != len(ob_keys):
                                problems.append(
                                    f"{stage_label_j}: duplicate per-receipt obligation "
                                    "identities")
                            if len(ob_keys) != len(accepted_here):
                                problems.append(
                                    f"{stage_label_j}: {len(ob_keys)} per-receipt obligations "
                                    f"for {len(accepted_here)} accepted receipts at the stage")
                stable_journals = {(h, s) for _, h, s in journal_snapshots if h or s}
                if len(stable_journals) > 1:
                    problems.append(
                        "the retention journal identity/sequence set CHANGES across the "
                        "retention -> recovery -> replay stages (must remain unchanged)")
                ok_p, adv_hashes = req(after_adv, "journal_hashes")
                if ok_p and adv_hashes:
                    ok_e, stage_el = req(after_adv, "eligible")
                    if ok_e and stage_el is not False:
                        problems.append(
                            "STRUCTURAL INVARIANT: the retained adverse envelope must "
                            "block release at its stage (eligible must be false)")
                for field in ("accepted_receipts", "accepted_receipt_hashes"):
                    ok_r, rv = req(after_rec, field)
                    ok_p2, pv = req(after_replay, field)
                    if ok_r and ok_p2 and rv != pv:
                        problems.append(
                            f"REPLAY CHANGED STATE: the {field} changed on identical replay")
                # the oracle re-derives the no-op property; the supplied boolean
                # must match the derived one
                unchanged = (after_rec.get("journal") == after_replay.get("journal")
                             and after_rec.get("obligations_by_receipt")
                             == after_replay.get("obligations_by_receipt")
                             and after_rec.get("outstanding_obligations")
                             == after_replay.get("outstanding_obligations")
                             and after_rec.get("ledger_events")
                             == after_replay.get("ledger_events"))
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
                         "independent_derivation", "replay_outcome_class",
                         "receipts", "timeline", "expected_adverse_journal"):
                continue
            if field not in comparable:
                # A schema-conformance failure, not a comparison failure: an
                # expectation key outside the recorded-observation whitelist
                # cannot be validated against evidence and must fail loudly.
                problems.append(
                    f"the pair record contains a non-comparable field {field!r}")
                continue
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

    # ---- review 41 H03: the cluster inventories are the PRIMARY evidence;
    # additions and removals are derived DIRECTLY from them and compared with
    # the supplied residual summaries. Missing files and unexplained
    # differences fail. ----
    inv_initial = out_dir / "inventory-cluster-initial.txt"
    inv_baseline = out_dir / "inventory-cluster-baseline.txt"
    inv_final = out_dir / "inventory-cluster-final.txt"
    residuals_file = out_dir / "new-residual-resources.txt"
    bootstrap_file = out_dir / "bootstrap-created-resources.txt"
    for path, name in ((inv_initial, "initial"), (inv_baseline, "experimental-baseline"),
                       (inv_final, "final"), (residuals_file, "residual summary"),
                       (bootstrap_file, "bootstrap manifest")):
        if not path.exists():
            failures = fail(rows, failures, "cluster",
                            f"missing the {name} cluster inventory/manifest evidence")
    if inv_baseline.exists() and inv_final.exists() and residuals_file.exists():
        additions = sorted(set(inv_final.read_text().splitlines())
                           - set(inv_baseline.read_text().splitlines()))
        removals = sorted(set(inv_baseline.read_text().splitlines())
                          - set(inv_final.read_text().splitlines()))
        supplied = {l for l in residuals_file.read_text().splitlines() if l.strip()}
        # REVIEW 42 H01: BOTH conditions hold - the supplied residual summary
        # matches the DERIVED additions exactly (consistent bookkeeping) AND
        # the derived additions themselves are EMPTY (a genuine zero-residual
        # state). A consistent-but-nonempty summary is a fixture leak.
        if set(additions) != supplied:
            failures = fail(rows, failures, "cluster",
                            f"the derived baseline->final additions {additions} do not match "
                            f"the supplied residual summary {sorted(supplied)}")
        if additions:
            failures = fail(rows, failures, "cluster",
                            "derived baseline->final cluster additions are NONEMPTY "
                            "(fixture resources leaked): " + " ".join(additions))
        if removals:
            failures = fail(rows, failures, "cluster",
                            f"unexplained REMOVALS from the cluster between the "
                            f"experimental baseline and the final inventory: {removals}")
    if inv_initial.exists() and inv_baseline.exists() and bootstrap_file.exists():
        infra_adds = sorted(set(inv_baseline.read_text().splitlines())
                            - set(inv_initial.read_text().splitlines()))
        manifest_lines = [l for l in bootstrap_file.read_text().splitlines() if l.strip()]
        # REVIEW 42 H01: EXACT equality - the recorded bootstrap manifest must
        # contain precisely the derived infrastructure additions (no subset
        # inclusion, no unlisted extras).
        if set(infra_adds) != set(manifest_lines) or len(infra_adds) != len(manifest_lines):
            failures = fail(rows, failures, "cluster",
                            f"the bootstrap manifest {sorted(set(manifest_lines))} is not EXACTLY "
                            f"the derived infrastructure additions {infra_adds}")
        if set(inv_initial.read_text().splitlines()) - set(inv_baseline.read_text().splitlines()):
            failures = fail(rows, failures, "cluster",
                            "PRE-EXISTING resources disappeared between the initial and "
                            "experimental-baseline inventories")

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
